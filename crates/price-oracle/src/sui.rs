//! The latest Sui checkpoint and the summary naming its committee, from Sui's GraphQL service:
//! the checkpoint's certificate is verified, the committee is taken as served.

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use crypto_witness::{Refusal, sui};
use rustls::ClientConfig;
use serde_json::{Value, json};

use crate::net::{self, Limits};
use crate::witness::SuiEvidence;

pub const HOST: &str = "graphql.mainnet.sui.io";
const PATH: &str = "/graphql";
const LATEST: &str =
    "{ checkpoint { summaryBcs validatorSignatures { epoch { epochId } signature signersMap } } }";

fn unavailable(detail: impl Into<String>) -> Refusal {
    Refusal::new("sui_unavailable", detail)
}

fn query(config: &Arc<ClientConfig>, limits: &Limits, query: &str) -> Result<Value, Refusal> {
    let body =
        serde_json::to_vec(&json!({ "query": query })).map_err(|e| unavailable(e.to_string()))?;
    let resp = net::https(
        config,
        HOST,
        "POST",
        PATH,
        Some(("application/json", &body)),
        limits,
    )?;
    if resp.status != 200 {
        return Err(unavailable(format!("HTTP {}", resp.status)));
    }
    let value: Value =
        serde_json::from_slice(&resp.body).map_err(|e| unavailable(format!("response: {e}")))?;
    if let Some(errors) = value.get("errors") {
        return Err(unavailable(format!("GraphQL errors: {errors}")));
    }
    value
        .get("data")
        .cloned()
        .ok_or_else(|| unavailable("no data"))
}

fn text<'v>(value: &'v Value, pointer: &str) -> Result<&'v str, Refusal> {
    value
        .pointer(pointer)
        .and_then(Value::as_str)
        .ok_or_else(|| unavailable(format!("missing {pointer}")))
}

/// The latest checkpoint and the summary that publishes its epoch's committee.
pub fn fetch(config: &Arc<ClientConfig>, limits: &Limits) -> Result<SuiEvidence, Refusal> {
    let data = query(config, limits, LATEST)?;
    let summary_bcs = text(&data, "/checkpoint/summaryBcs")?.to_owned();
    let signature = text(&data, "/checkpoint/validatorSignatures/signature")?.to_owned();
    let signature_epoch = data
        .pointer("/checkpoint/validatorSignatures/epoch/epochId")
        .and_then(Value::as_u64)
        .ok_or_else(|| unavailable("missing signature epoch"))?;
    let signers = data
        .pointer("/checkpoint/validatorSignatures/signersMap")
        .and_then(Value::as_array)
        .ok_or_else(|| unavailable("missing signersMap"))?
        .iter()
        .map(|v| v.as_u64().ok_or_else(|| unavailable("signer index")))
        .collect::<Result<Vec<u64>, Refusal>>()?;
    let summary = sui::decode_summary(
        &B64.decode(&summary_bcs)
            .map_err(|e| unavailable(format!("summaryBcs: {e}")))?,
    )?;
    let previous = summary
        .epoch
        .checked_sub(1)
        .ok_or_else(|| unavailable("the first epoch has no previous epoch"))?;
    let end = query(
        config,
        limits,
        &format!(
            "{{ epoch(epochId: {previous}) {{ checkpoints(last: 1) {{ nodes {{ summaryBcs }} }} }} }}"
        ),
    )?;
    let nodes = end
        .pointer("/epoch/checkpoints/nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| unavailable("missing epoch checkpoints"))?;
    let [node] = nodes.as_slice() else {
        return Err(unavailable("expected one epoch-end checkpoint"));
    };
    Ok(SuiEvidence {
        endpoint: HOST.to_owned(),
        summary_bcs,
        signature_epoch,
        signature,
        signers,
        epoch_end_bcs: text(node, "/summaryBcs")?.to_owned(),
    })
}
