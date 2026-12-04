//! Sui checkpoint certificates: a BLS12-381 min-sig aggregate over intent, summary and epoch by a
//! quorum (6,667 of 10,000) of the committee named in the previous epoch's last summary.

use blst::BLST_ERROR;
use blst::min_sig::{PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::{Refusal, Result};

/// Domain separation tag of Sui's BLS12-381 min-sig scheme.
pub const DST: &[u8] = b"BLS_SIG_BLS12381G1_XMD:SHA-256_SSWU_RO_NUL_";
/// Voting power of a whole committee.
pub const TOTAL_POWER: u64 = 10_000;
/// Voting power that certifies a checkpoint.
pub const QUORUM: u64 = 6_667;
/// Intent scope CheckpointSummary (2), intent version 0, app id Sui (0).
const INTENT: [u8; 3] = [2, 0, 0];
const KEY_LEN: usize = 96;
const SIGNATURE_LEN: usize = 48;
const DIGEST_LEN: usize = 32;
const MAX_MEMBERS: usize = 1_000;
const MAX_COMMITMENTS: usize = 64;

/// One committee member: a BLS public key and its voting power.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    pub key: [u8; KEY_LEN],
    pub power: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Committee {
    pub epoch: u64,
    /// Sorted by key bytes; a signer index refers to this order.
    pub members: Vec<Member>,
}

/// The fields of a checkpoint summary this crate reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub epoch: u64,
    pub sequence: u64,
    pub network_total_transactions: u64,
    pub content_digest: [u8; DIGEST_LEN],
    pub previous_digest: Option<[u8; DIGEST_LEN]>,
    pub timestamp_ms: u64,
    /// Present on the last checkpoint of an epoch: the committee of the next epoch.
    pub next_committee: Option<Vec<Member>>,
}

/// What a verified certificate establishes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CertifiedCheckpoint {
    pub epoch: u64,
    pub sequence: u64,
    pub timestamp_ms: u64,
    pub signers: u64,
    pub committee_size: u64,
    pub signed_power: u64,
    pub total_power: u64,
    pub quorum: u64,
}

fn bad(detail: impl Into<String>) -> Refusal {
    Refusal::new("sui_bad_summary", detail)
}

/// A strict BCS reader: bounded lengths, canonical ULEB128, no trailing bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| bad("length overflow"))?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or_else(|| bad("truncated"))?;
        self.pos = end;
        Ok(slice)
    }

    fn u8(&mut self) -> Result<u8> {
        self.take(1)?
            .first()
            .copied()
            .ok_or_else(|| bad("truncated"))
    }

    fn u64(&mut self) -> Result<u64> {
        let bytes: [u8; 8] = self.take(8)?.try_into().map_err(|_| bad("truncated u64"))?;
        Ok(u64::from_le_bytes(bytes))
    }

    /// A ULEB128 length or variant index, at most u32::MAX and minimally encoded.
    fn uleb(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                if shift > 0 && byte == 0 {
                    return Err(bad("non-canonical ULEB128"));
                }
                if value > u64::from(u32::MAX) {
                    return Err(bad("ULEB128 out of range"));
                }
                return Ok(value);
            }
            shift += 7;
            if shift > 28 {
                return Err(bad("ULEB128 too long"));
            }
        }
    }

    fn len(&mut self, max: usize) -> Result<usize> {
        let n = usize::try_from(self.uleb()?).map_err(|_| bad("length out of range"))?;
        if n > max {
            return Err(bad(format!("length {n} exceeds {max}")));
        }
        Ok(n)
    }

    /// A length-prefixed byte array that must be exactly `N` bytes long.
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N]> {
        let n = self.len(N)?;
        if n != N {
            return Err(bad(format!("expected {N} bytes, found {n}")));
        }
        self.take(N)?.try_into().map_err(|_| bad("truncated array"))
    }

    fn option(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            tag => Err(bad(format!("option tag {tag}"))),
        }
    }

    /// Checkpoint commitments: both known variants hold one 32-byte digest.
    fn commitments(&mut self) -> Result<()> {
        let n = self.len(MAX_COMMITMENTS)?;
        for _ in 0..n {
            let variant = self.uleb()?;
            if variant > 1 {
                return Err(bad(format!("unknown commitment variant {variant}")));
            }
            self.fixed::<DIGEST_LEN>()?;
        }
        Ok(())
    }

    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.pos)
    }

    fn finish(&self) -> Result<()> {
        if self.pos != self.bytes.len() {
            return Err(bad(format!("{} trailing bytes", self.remaining())));
        }
        Ok(())
    }
}

/// Decodes a BCS `CheckpointSummary` completely; any unread byte is refused.
pub fn decode_summary(bcs: &[u8]) -> Result<Summary> {
    let mut r = Reader { bytes: bcs, pos: 0 };
    let epoch = r.u64()?;
    let sequence = r.u64()?;
    let network_total_transactions = r.u64()?;
    let content_digest = r.fixed::<DIGEST_LEN>()?;
    let previous_digest = if r.option()? {
        Some(r.fixed::<DIGEST_LEN>()?)
    } else {
        None
    };
    // epoch_rolling_gas_cost_summary: four u64 values
    for _ in 0..4 {
        r.u64()?;
    }
    let timestamp_ms = r.u64()?;
    r.commitments()?;
    let next_committee = if r.option()? {
        let n = r.len(MAX_MEMBERS)?;
        let mut members = Vec::with_capacity(n);
        for _ in 0..n {
            let key = r.fixed::<KEY_LEN>()?;
            let power = r.u64()?;
            members.push(Member { key, power });
        }
        r.u64()?; // next_epoch_protocol_version
        r.commitments()?; // epoch_commitments
        Some(members)
    } else {
        None
    };
    let rest = r.remaining();
    let n = r.len(rest)?; // version_specific_data
    r.take(n)?;
    r.finish()?;
    Ok(Summary {
        epoch,
        sequence,
        network_total_transactions,
        content_digest,
        previous_digest,
        timestamp_ms,
        next_committee,
    })
}

/// The committee of epoch `e + 1`, read from the last checkpoint summary of epoch `e`.
pub fn committee_from_epoch_end(summary_bcs: &[u8]) -> Result<Committee> {
    let summary = decode_summary(summary_bcs)?;
    let members = summary.next_committee.ok_or_else(|| {
        Refusal::new(
            "sui_not_epoch_end",
            format!(
                "checkpoint {} does not end epoch {}",
                summary.sequence, summary.epoch
            ),
        )
    })?;
    let epoch = summary
        .epoch
        .checked_add(1)
        .ok_or_else(|| bad("epoch overflow"))?;
    let total = members
        .iter()
        .try_fold(0u64, |sum, m| sum.checked_add(m.power))
        .ok_or_else(|| bad("voting power overflow"))?;
    if members.is_empty() || total != TOTAL_POWER {
        return Err(Refusal::new(
            "sui_bad_committee",
            format!(
                "{} members with total power {total}, expected {TOTAL_POWER}",
                members.len()
            ),
        ));
    }
    if !members.windows(2).all(|w| match w {
        [a, b] => a.key < b.key,
        _ => true,
    }) {
        return Err(Refusal::new(
            "sui_bad_committee",
            "members are not sorted by key",
        ));
    }
    Ok(Committee { epoch, members })
}

/// The bytes validators sign for a checkpoint: intent, summary, epoch.
pub fn signing_message(summary_bcs: &[u8], epoch: u64) -> Vec<u8> {
    let mut message = Vec::with_capacity(INTENT.len() + summary_bcs.len() + 8);
    message.extend_from_slice(&INTENT);
    message.extend_from_slice(summary_bcs);
    message.extend_from_slice(&epoch.to_le_bytes());
    message
}

/// Verifies that a quorum of `committee` signed the summary; `signers` are indices into the
/// committee, strictly increasing.
pub fn verify_checkpoint(
    summary_bcs: &[u8],
    signature_epoch: u64,
    signature: &[u8],
    signers: &[u64],
    committee: &Committee,
) -> Result<CertifiedCheckpoint> {
    let summary = decode_summary(summary_bcs)?;
    if summary.epoch != signature_epoch || summary.epoch != committee.epoch {
        return Err(Refusal::new(
            "sui_epoch_mismatch",
            format!(
                "summary epoch {}, signature epoch {signature_epoch}, committee epoch {}",
                summary.epoch, committee.epoch
            ),
        ));
    }
    if signature.len() != SIGNATURE_LEN {
        return Err(Refusal::new(
            "sui_bad_signature",
            format!("{} signature bytes", signature.len()),
        ));
    }
    let mut keys = Vec::with_capacity(signers.len());
    let mut power = 0u64;
    let mut previous: Option<u64> = None;
    for &index in signers {
        if previous.is_some_and(|p| index <= p) {
            return Err(Refusal::new(
                "sui_bad_signers",
                "signer indices must be strictly increasing",
            ));
        }
        previous = Some(index);
        let member = usize::try_from(index)
            .ok()
            .and_then(|i| committee.members.get(i))
            .ok_or_else(|| {
                Refusal::new(
                    "sui_bad_signers",
                    format!("signer {index} is not in the committee"),
                )
            })?;
        let key = PublicKey::key_validate(&member.key)
            .map_err(|e| Refusal::new("sui_bad_key", format!("signer {index}: {e:?}")))?;
        keys.push(key);
        power = power
            .checked_add(member.power)
            .ok_or_else(|| bad("voting power overflow"))?;
    }
    if power < QUORUM {
        return Err(Refusal::new(
            "sui_no_quorum",
            format!("signed power {power} is below the quorum {QUORUM}"),
        ));
    }
    let signature = Signature::sig_validate(signature, true)
        .map_err(|e| Refusal::new("sui_bad_signature", format!("{e:?}")))?;
    let message = signing_message(summary_bcs, summary.epoch);
    let refs: Vec<&PublicKey> = keys.iter().collect();
    match signature.fast_aggregate_verify(true, &message, DST, &refs) {
        BLST_ERROR::BLST_SUCCESS => {}
        e => {
            return Err(Refusal::new(
                "sui_bad_signature",
                format!("aggregate signature does not verify: {e:?}"),
            ));
        }
    }
    Ok(CertifiedCheckpoint {
        epoch: summary.epoch,
        sequence: summary.sequence,
        timestamp_ms: summary.timestamp_ms,
        signers: u64::try_from(signers.len()).unwrap_or(u64::MAX),
        committee_size: u64::try_from(committee.members.len()).unwrap_or(u64::MAX),
        signed_power: power,
        total_power: TOTAL_POWER,
        quorum: QUORUM,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use blst::min_sig::{AggregateSignature, SecretKey};

    fn uleb(mut v: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let byte = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(byte);
                return out;
            }
            out.push(byte | 0x80);
        }
    }

    /// A summary; with `committee` it is the last summary of its epoch.
    fn summary(epoch: u64, ts: u64, committee: Option<&[([u8; KEY_LEN], u64)]>) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend(epoch.to_le_bytes());
        b.extend(9u64.to_le_bytes());
        b.extend(7u64.to_le_bytes());
        b.push(32);
        b.extend([1u8; 32]);
        b.extend([1, 32]);
        b.extend([2u8; 32]);
        for _ in 0..4 {
            b.extend(0u64.to_le_bytes());
        }
        b.extend(ts.to_le_bytes());
        b.extend([1, 1, 32]);
        b.extend([3u8; 32]);
        match committee {
            None => b.push(0),
            Some(members) => {
                b.push(1);
                b.extend(uleb(members.len()));
                for (key, power) in members {
                    b.push(96);
                    b.extend(key);
                    b.extend(power.to_le_bytes());
                }
                b.extend(142u64.to_le_bytes());
                b.push(0);
            }
        }
        b.push(0);
        b
    }

    /// Four validators sorted by key, 2,500 units of power each.
    fn validators() -> (Vec<SecretKey>, Vec<([u8; KEY_LEN], u64)>) {
        let mut sks: Vec<SecretKey> = (1..=4u8)
            .map(|i| SecretKey::key_gen(&[i; 32], &[]).unwrap())
            .collect();
        sks.sort_by_key(|sk| sk.sk_to_pk().compress());
        let members = sks
            .iter()
            .map(|sk| (sk.sk_to_pk().compress(), 2500))
            .collect();
        (sks, members)
    }

    fn aggregate(sks: &[SecretKey], signers: &[usize], message: &[u8]) -> Vec<u8> {
        let sigs: Vec<_> = signers
            .iter()
            .map(|&i| sks[i].sign(message, DST, &[]))
            .collect();
        let refs: Vec<_> = sigs.iter().collect();
        AggregateSignature::aggregate(&refs, true)
            .unwrap()
            .to_signature()
            .compress()
            .to_vec()
    }

    #[test]
    fn summaries_decode_completely_and_strictly() {
        let bytes = summary(5, 1_000, None);
        let s = decode_summary(&bytes).unwrap();
        assert_eq!((s.epoch, s.sequence, s.timestamp_ms), (5, 9, 1_000));
        assert_eq!(s.previous_digest, Some([2u8; 32]));
        assert!(s.next_committee.is_none());
        let truncated = &bytes[..bytes.len() - 1];
        let mut trailing = bytes.clone();
        trailing.push(0);
        let mut bad_option = bytes.clone();
        bad_option[57] = 2;
        let mut bad_variant = bytes.clone();
        bad_variant[132] = 2;
        let mut long_uleb = bytes[..131].to_vec();
        long_uleb.extend([0x81, 0x00]);
        long_uleb.extend(&bytes[132..]);
        for bad in [truncated, &trailing, &bad_option, &bad_variant, &long_uleb] {
            assert_eq!(decode_summary(bad).unwrap_err().code, "sui_bad_summary");
        }
    }

    #[test]
    fn the_committee_comes_from_the_previous_epochs_last_summary() {
        let (_, members) = validators();
        let c = committee_from_epoch_end(&summary(41, 0, Some(&members))).unwrap();
        assert_eq!((c.epoch, c.members.len()), (42, 4));
        let code = |bytes: Vec<u8>| committee_from_epoch_end(&bytes).unwrap_err().code;
        assert_eq!(code(summary(41, 0, None)), "sui_not_epoch_end");
        let mut unsorted = members.clone();
        unsorted.swap(0, 1);
        assert_eq!(code(summary(41, 0, Some(&unsorted))), "sui_bad_committee");
        let mut light = members.clone();
        light[0].1 = 2499;
        assert_eq!(code(summary(41, 0, Some(&light))), "sui_bad_committee");
    }

    #[test]
    fn a_quorum_of_the_committee_must_sign_intent_summary_and_epoch() {
        let (sks, members) = validators();
        let committee = committee_from_epoch_end(&summary(41, 0, Some(&members))).unwrap();
        let cp = summary(42, 1_796_285_789_987, None);
        let message = signing_message(&cp, 42);
        assert_eq!(&message[..3], &[2, 0, 0]);
        assert_eq!(&message[message.len() - 8..], &42u64.to_le_bytes());
        let verify = |sig: &[u8], signers: &[u64], epoch: u64| {
            verify_checkpoint(&cp, epoch, sig, signers, &committee).map_err(|e| e.code)
        };
        let three = aggregate(&sks, &[0, 1, 2], &message);
        let ok = verify(&three, &[0, 1, 2], 42).unwrap();
        assert_eq!(
            (ok.signed_power, ok.timestamp_ms),
            (7500, 1_796_285_789_987)
        );
        assert_eq!(
            verify(&aggregate(&sks, &[0, 1], &message), &[0, 1], 42),
            Err("sui_no_quorum")
        );
        assert_eq!(verify(&three, &[0, 1, 3], 42), Err("sui_bad_signature"));
        assert_eq!(verify(&three, &[1, 0, 2], 42), Err("sui_bad_signers"));
        assert_eq!(verify(&three, &[0, 0, 1, 2], 42), Err("sui_bad_signers"));
        assert_eq!(verify(&three, &[0, 1, 4], 42), Err("sui_bad_signers"));
        assert_eq!(verify(&three, &[0, 1, 2], 41), Err("sui_epoch_mismatch"));
        assert_eq!(
            verify(&three[..47], &[0, 1, 2], 42),
            Err("sui_bad_signature")
        );
        // The epoch and the intent prefix are part of what is signed.
        let without_epoch = aggregate(&sks, &[0, 1, 2], &message[..message.len() - 8]);
        assert_eq!(
            verify(&without_epoch, &[0, 1, 2], 42),
            Err("sui_bad_signature")
        );
        let mut other_intent = message.clone();
        other_intent[0] = 0;
        let wrong_scope = aggregate(&sks, &[0, 1, 2], &other_intent);
        assert_eq!(
            verify(&wrong_scope, &[0, 1, 2], 42),
            Err("sui_bad_signature")
        );
    }
}
