//! A small blocking HTTP/1.1 client with hard time limits. Over HTTPS the server's certificate
//! chain is read from the same connection that carried the response.

use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant};

use crypto_witness::Refusal;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub type Result<T> = std::result::Result<T, Refusal>;

const USER_AGENT: &str = "lean-policy-demo/0.1";
const MAX_HEAD: usize = 64 * 1024;

/// Time and size limits for one request.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub connect: Duration,
    pub io: Duration,
    pub total: Duration,
    pub max_body: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            connect: Duration::from_secs(5),
            io: Duration::from_secs(10),
            total: Duration::from_secs(20),
            max_body: 4 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    pub status: u16,
    /// Header names in lowercase, in the order received.
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// The server's certificate chain, leaf first (HTTPS only).
    pub chain: Vec<Vec<u8>>,
    pub protocol: String,
    pub cipher: String,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn net(code: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal::new(code, detail)
}

/// A client configuration with the Mozilla roots and no session resumption, so that every
/// connection performs a full handshake and presents its certificates.
pub fn tls_config() -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| net("tls_config", e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn left(deadline: Instant, host: &str) -> Result<Duration> {
    let now = Instant::now();
    if now >= deadline {
        return Err(net("net_timeout", format!("{host}: out of time")));
    }
    Ok(deadline - now)
}

/// Name resolution has no timeout of its own, so it runs on a helper thread.
fn resolve(host: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>> {
    let (tx, rx) = mpsc::channel();
    let target = format!("{host}:{port}");
    thread::Builder::new()
        .name("resolve".into())
        .spawn(move || {
            let _ = tx.send(target.to_socket_addrs().map(Iterator::collect::<Vec<_>>));
        })
        .map_err(|e| net("net_resolve", e.to_string()))?;
    match rx.recv_timeout(timeout) {
        Ok(Ok(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(_)) => Err(net("net_resolve", format!("{host}: no addresses"))),
        Ok(Err(e)) => Err(net("net_resolve", format!("{host}: {e}"))),
        Err(_) => Err(net(
            "net_timeout",
            format!("{host}: name resolution timed out"),
        )),
    }
}

fn connect(host: &str, port: u16, limits: &Limits, deadline: Instant) -> Result<TcpStream> {
    let addrs = resolve(host, port, limits.connect.min(left(deadline, host)?))?;
    let mut last = String::new();
    for addr in addrs {
        let budget = limits.connect.min(left(deadline, host)?);
        match TcpStream::connect_timeout(&addr, budget) {
            Ok(stream) => {
                stream
                    .set_write_timeout(Some(limits.io))
                    .and_then(|()| stream.set_read_timeout(Some(limits.io)))
                    .map_err(|e| net("net_connect", e.to_string()))?;
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(e) => last = format!("{addr}: {e}"),
        }
    }
    Err(net("net_connect", format!("{host}: {last}")))
}

/// Shuts the socket down at `deadline`, which ends any read or write in progress, including
/// the TLS handshake. Dropping the guard cancels it.
struct Watchdog {
    cancel: mpsc::Sender<()>,
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        let _ = self.cancel.send(());
    }
}

fn watchdog(socket: &TcpStream, deadline: Instant) -> Result<Watchdog> {
    let socket = socket
        .try_clone()
        .map_err(|e| net("net_connect", e.to_string()))?;
    let (cancel, cancelled) = mpsc::channel::<()>();
    thread::Builder::new()
        .name("deadline".into())
        .spawn(move || {
            let wait = deadline.saturating_duration_since(Instant::now());
            if let Err(RecvTimeoutError::Timeout) = cancelled.recv_timeout(wait) {
                let _ = socket.shutdown(Shutdown::Both);
            }
        })
        .map_err(|e| net("net_connect", e.to_string()))?;
    Ok(Watchdog { cancel })
}

fn request_bytes(host: &str, method: &str, path: &str, body: Option<(&str, &[u8])>) -> Vec<u8> {
    let mut head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {USER_AGENT}\r\nAccept: */*\r\nConnection: close\r\n"
    );
    if let Some((content_type, bytes)) = body {
        head.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            bytes.len()
        ));
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if let Some((_, bytes)) = body {
        out.extend_from_slice(bytes);
    }
    out
}

/// Sends `request` and reads one response, never past `deadline`.
fn exchange<S: Read + Write>(
    stream: &mut S,
    socket: impl Fn(&mut S) -> &TcpStream,
    host: &str,
    request: &[u8],
    limits: &Limits,
    deadline: Instant,
) -> Result<Parsed> {
    let io_err = |e: io::Error| match e.kind() {
        _ if Instant::now() >= deadline => net("net_timeout", format!("{host}: out of time")),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
            net("net_timeout", format!("{host}: {e}"))
        }
        _ => net("net_io", format!("{host}: {e}")),
    };
    stream.write_all(request).map_err(io_err)?;
    stream.flush().map_err(io_err)?;
    let cap = limits.max_body.saturating_add(MAX_HEAD);
    let mut data = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    // Whether the peer ended the stream cleanly (for TLS: with close_notify).
    let mut clean_end = false;
    loop {
        if let Some(done) = complete(&data, limits.max_body)? {
            return Ok(done);
        }
        let wait = limits.io.min(left(deadline, host)?);
        socket(stream)
            .set_read_timeout(Some(wait))
            .map_err(io_err)?;
        match stream.read(&mut chunk) {
            Ok(0) => {
                clean_end = true;
                break;
            }
            Ok(n) => {
                data.extend_from_slice(chunk.get(..n).unwrap_or_default());
                if data.len() > cap {
                    return Err(net("http_too_large", format!("{host}: over {cap} bytes")));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // A TLS peer that closes without close_notify: only a length-framed body counts.
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(io_err(e)),
        }
    }
    if Instant::now() >= deadline {
        return Err(net("net_timeout", format!("{host}: out of time")));
    }
    complete(&data, limits.max_body)?
        .or_else(|| clean_end.then(|| until_eof(&data)).flatten())
        .ok_or_else(|| {
            net(
                "http_malformed",
                format!("{host}: the response ended early"),
            )
        })
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

type Parsed = (u16, Vec<(String, String)>, Vec<u8>);

fn parse_head(head: &[u8]) -> Result<(u16, Vec<(String, String)>)> {
    let text = std::str::from_utf8(head).map_err(|_| net("http_malformed", "non-UTF-8 head"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or_default();
    let code = parts.next().unwrap_or_default();
    if !version.starts_with("HTTP/1.") || code.len() != 3 {
        return Err(net(
            "http_malformed",
            format!("status line {status_line:?}"),
        ));
    }
    let status = code
        .parse()
        .map_err(|_| net("http_malformed", format!("status {code:?}")))?;
    let mut headers = Vec::new();
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| net("http_malformed", format!("header {line:?}")))?;
        headers.push((name.trim().to_ascii_lowercase(), value.trim().to_owned()));
    }
    Ok((status, headers))
}

fn header<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// The response, once `data` holds all of it by its framing; None while more is needed.
fn complete(data: &[u8], max_body: usize) -> Result<Option<Parsed>> {
    let Some(end) = find(data, b"\r\n\r\n", 0) else {
        if data.len() > MAX_HEAD {
            return Err(net("http_too_large", "header block"));
        }
        return Ok(None);
    };
    let (status, headers) = parse_head(data.get(..end).unwrap_or_default())?;
    let body = data.get(end + 4..).unwrap_or_default();
    let chunked = header(&headers, "transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    if chunked {
        return Ok(dechunk(body, max_body)?.map(|b| (status, headers, b)));
    }
    if let Some(len) = header(&headers, "content-length") {
        let len: usize = len
            .parse()
            .map_err(|_| net("http_malformed", format!("content-length {len:?}")))?;
        if len > max_body {
            return Err(net("http_too_large", format!("content-length {len}")));
        }
        return Ok(body.get(..len).map(|b| (status, headers, b.to_vec())));
    }
    Ok(None)
}

/// A response without length framing ends at end of stream.
fn until_eof(data: &[u8]) -> Option<Parsed> {
    let end = find(data, b"\r\n\r\n", 0)?;
    let (status, headers) = parse_head(data.get(..end)?).ok()?;
    if header(&headers, "transfer-encoding").is_some()
        || header(&headers, "content-length").is_some()
    {
        return None;
    }
    Some((status, headers, data.get(end + 4..)?.to_vec()))
}

/// Decodes a chunked body; None while it is incomplete.
fn dechunk(data: &[u8], max_body: usize) -> Result<Option<Vec<u8>>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(line_end) = find(data, b"\r\n", pos) else {
            return Ok(None);
        };
        let line = std::str::from_utf8(data.get(pos..line_end).unwrap_or_default())
            .map_err(|_| net("http_malformed", "chunk size"))?;
        let size_text = line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| net("http_malformed", format!("chunk size {size_text:?}")))?;
        pos = line_end + 2;
        if size == 0 {
            // Trailer fields, then an empty line.
            loop {
                let Some(end) = find(data, b"\r\n", pos) else {
                    return Ok(None);
                };
                if end == pos {
                    return Ok(Some(out));
                }
                pos = end + 2;
            }
        }
        if out.len().saturating_add(size) > max_body {
            return Err(net("http_too_large", "chunked body"));
        }
        let end = pos
            .checked_add(size)
            .ok_or_else(|| net("http_malformed", "chunk size"))?;
        let Some(piece) = data.get(pos..end) else {
            return Ok(None);
        };
        match data.get(end..end + 2) {
            None | Some([_]) => return Ok(None),
            Some(b"\r\n") => {}
            Some(_) => return Err(net("http_malformed", "chunk terminator")),
        }
        out.extend_from_slice(piece);
        pos = end + 2;
    }
}

/// One HTTPS request; the response carries the chain from this connection.
pub fn https(
    config: &Arc<ClientConfig>,
    host: &str,
    method: &str,
    path: &str,
    body: Option<(&str, &[u8])>,
    limits: &Limits,
) -> Result<Response> {
    let deadline = Instant::now() + limits.total;
    let tcp = connect(host, 443, limits, deadline)?;
    let _watchdog = watchdog(&tcp, deadline)?;
    let name = ServerName::try_from(host.to_owned())
        .map_err(|e| net("net_connect", format!("{host}: {e}")))?;
    let conn = ClientConnection::new(Arc::clone(config), name)
        .map_err(|e| net("tls_handshake", format!("{host}: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);
    let request = request_bytes(host, method, path, body);
    let (status, headers, body) =
        exchange(&mut tls, |s| &s.sock, host, &request, limits, deadline)?;
    let chain = tls
        .conn
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect())
        .unwrap_or_default();
    let protocol = tls
        .conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_default();
    let cipher = tls
        .conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_default();
    Ok(Response {
        status,
        headers,
        body,
        chain,
        protocol,
        cipher,
    })
}

/// One plain HTTP request.
pub fn http(
    host: &str,
    method: &str,
    path: &str,
    body: Option<(&str, &[u8])>,
    limits: &Limits,
) -> Result<Response> {
    let deadline = Instant::now() + limits.total;
    let mut tcp = connect(host, 80, limits, deadline)?;
    let _watchdog = watchdog(&tcp, deadline)?;
    let request = request_bytes(host, method, path, body);
    let (status, headers, body) = exchange(&mut tcp, |s| &*s, host, &request, limits, deadline)?;
    Ok(Response {
        status,
        headers,
        body,
        chain: Vec::new(),
        protocol: "HTTP/1.1".to_owned(),
        cipher: String::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_by_length_chunks_and_end_of_stream() {
        let fixed = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nDate: x\r\n\r\nhello";
        let (status, headers, body) = complete(fixed, 100).unwrap().unwrap();
        assert_eq!((status, body.as_slice()), (200, b"hello".as_slice()));
        assert_eq!(header(&headers, "date"), Some("x"));
        assert!(complete(&fixed[..fixed.len() - 1], 100).unwrap().is_none());

        let chunked = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nhel\r\n2;x=y\r\nlo\r\n0\r\n\r\n";
        assert_eq!(complete(chunked, 100).unwrap().unwrap().2, b"hello");
        assert!(
            complete(&chunked[..chunked.len() - 2], 100)
                .unwrap()
                .is_none()
        );
        assert!(complete(chunked, 4).is_err());

        let open = b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\nhello";
        assert!(complete(open, 100).unwrap().is_none());
        assert_eq!(until_eof(open).unwrap().2, b"hello");
        assert!(until_eof(&fixed[..fixed.len() - 1]).is_none());
    }

    #[test]
    fn malformed_heads_are_refused() {
        for bad in [
            b"HTTP/2 200 OK\r\n\r\n".as_slice(),
            b"HTTP/1.1 20 OK\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nno-colon\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n",
        ] {
            assert!(
                complete(bad, 100).is_err(),
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
    }
}
