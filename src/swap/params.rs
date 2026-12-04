//! The choices that make one swap, and building the Lean input from them and a price witness.

use std::path::PathBuf;

use anyhow::{Context, Result, anyhow, bail};
use crypto_witness::decimal;
use price_oracle::PriceFacts;
use serde::{Deserialize, Serialize};

use super::flow::{self, Request, Signed, Tamper};
use super::model::{self, Intent, Kind, LeanInput, MARKET, Policy, Proposal, Side, Terms, Tif};
use crate::engine::Workspace;
use crate::keys::SignerSpec;
use crate::verify::Registry;

const MICROS: u64 = 1_000_000;
pub const LP: &str = "lp-demo";
/// Above any offset a case or `swap run` uses, and small enough that no time overflows.
const MAX_OFFSET_SECS: u64 = 2_000_000_000;

/// One swap: the intent, the quote and what to spoil. Prices are bps against the user from the
/// reference price (`flow::reference_price`) or fixed; times are relative to the decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SwapParams {
    pub policy: String,
    pub kind: Kind,
    pub side: Side,
    pub base_amount: String,
    /// The user's limit, this many bps against them from the reference price...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_slippage_bps: Option<i64>,
    /// ...or a fixed total (swap) or price (order).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tif: Option<Tif>,
    /// The quote's price, this many bps against the user from the reference price...
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_offset_bps: Option<i64>,
    /// ...or a fixed price.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_price: Option<String>,
    /// The quote's amount (default: the intent's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_base_amount: Option<String>,
    /// The quote's side (default: the intent's).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proposal_side: Option<Side>,
    pub user: String,
    pub signer: String,
    pub tamper: Tamper,
    pub issued_offset_secs: i64,
    pub expires_in_secs: u64,
    pub valid_for_secs: u64,
}

/// A swap ready for Lean, with what went into it.
pub struct Built {
    pub policy_path: PathBuf,
    pub policy: Policy,
    pub reference: u128,
    pub intent: Intent,
    pub signed: Signed,
    pub passkey_error: Option<&'static str>,
    pub proposal: Proposal,
    /// The quote's price was given, not derived from the reference price.
    pub fixed_price: bool,
    pub request: Request,
}

fn units(field: &str, text: &str) -> Result<u128> {
    decimal::parse_units(text).ok_or_else(|| anyhow!("{field}: {text} is not a canonical decimal"))
}

fn offset(base: u64, by: i64) -> Result<u64> {
    base.checked_add_signed(by)
        .ok_or_else(|| anyhow!("time offset out of range"))
}

impl SwapParams {
    /// The checks that need no witness, so that a bad argument fails before anything is fetched.
    pub fn check(&self) -> Result<()> {
        if !model::value_ok(&self.user) {
            bail!(
                "user {:?}: use 1 to 64 letters, digits, '-', '.', '_' or ':'",
                self.user
            );
        }
        if SignerSpec::parse(&self.signer)?.id != self.signer {
            bail!("signer {:?}: give a name without options", self.signer);
        }
        units("base amount", &self.base_amount)?;
        let optional = [
            ("user limit", &self.user_limit),
            ("proposal price", &self.proposal_price),
            ("proposal amount", &self.proposal_base_amount),
        ];
        for (what, text) in optional {
            if let Some(text) = text {
                units(what, text)?;
            }
        }
        if self.kind == Kind::Swap && self.tif.is_some() {
            bail!("--tif applies to orders only");
        }
        let offsets = [
            self.expires_in_secs,
            self.valid_for_secs,
            self.issued_offset_secs.unsigned_abs(),
        ];
        if offsets.iter().any(|secs| *secs > MAX_OFFSET_SECS) {
            bail!("time offsets must be at most {MAX_OFFSET_SECS} s");
        }
        Ok(())
    }

    /// Signs the intent and builds the quote and the Lean input. `now` is the decision time in
    /// Unix seconds: the stamped time for tests, the clock for `swap run`.
    pub fn build(
        &self,
        ws: &Workspace,
        facts: &PriceFacts,
        registry: &Registry,
        now: u64,
    ) -> Result<Built> {
        self.check()?;
        let policy_path = flow::policy_path(ws, &self.policy)?;
        let policy = Policy::load(&policy_path)?;
        let prices = flow::venue_prices(facts, &policy.file.venues);
        let reference = flow::reference_price(&prices, self.side)
            .ok_or_else(|| anyhow!(flow::no_prices(facts, &policy.file.venues)))?;
        let base = units("base amount", &self.base_amount)?;
        let issued_at = offset(now, self.issued_offset_secs)?;
        let expires_at = issued_at
            .checked_add(self.expires_in_secs)
            .context("expiry out of range")?;
        let user_limit = |what: &str| -> Result<Option<u128>> {
            self.user_limit
                .as_deref()
                .map(|t| units(what, t))
                .transpose()
        };
        let bps = self.user_slippage_bps.unwrap_or(0);
        let terms = match self.kind {
            Kind::Swap => Terms::Swap {
                quote_limit: match user_limit("quote limit")? {
                    Some(l) => l,
                    None => flow::quote_limit(reference, base, self.side, bps)
                        .context("the quote limit is out of range")?,
                },
            },
            Kind::Order => Terms::Order {
                limit_price: match user_limit("limit price")? {
                    Some(l) => l,
                    None => flow::worse_by(reference, self.side, bps)
                        .context("the limit price is out of range")?,
                },
                tif: self.tif.unwrap_or(Tif::Gtc),
            },
        };
        let intent = Intent {
            id: flow::uuid7()?,
            user: self.user.clone(),
            market: MARKET.to_owned(),
            side: self.side,
            base_amount: base,
            terms,
            issued_at,
            expires_at,
        };
        let signed = flow::sign_intent(&intent, &self.signer, self.tamper)?;
        let (passkey, passkey_error) = flow::passkey_fact(registry, &signed);

        let price = match (&self.proposal_price, self.proposal_offset_bps) {
            (Some(p), _) => units("proposal price", p)?,
            (None, bps) => flow::worse_by(reference, self.side, bps.unwrap_or(0))
                .context("the proposal price is out of range")?,
        };
        let proposal_base = match &self.proposal_base_amount {
            Some(b) => units("proposal amount", b)?,
            None => base,
        };
        let quote_amount = flow::quote_for(price, proposal_base, self.side)
            .context("the quote is out of range")?;
        let created = issued_at
            .checked_mul(MICROS)
            .and_then(|t| t.checked_add(MICROS / 2))
            .context("time out of range")?;
        let quote_id = format!("q-{}", flow::uuid7()?.get(24..).unwrap_or_default());
        let proposal = Proposal {
            quote_id,
            lp: LP.to_owned(),
            user: self.user.clone(),
            side: self.proposal_side.unwrap_or(self.side),
            base_amount: proposal_base,
            quote_amount,
            created_at_micros: created,
            valid_until_micros: created
                .checked_add(self.valid_for_secs.saturating_mul(MICROS))
                .context("time out of range")?,
        };
        let input = LeanInput {
            signed_text: signed.text.clone(),
            proposal: proposal.json(),
            witness: flow::witness_facts(facts, passkey, &intent.id, self.tamper),
        };
        Ok(Built {
            fixed_price: self.proposal_price.is_some(),
            request: Request {
                policy: policy_path.clone(),
                input,
            },
            policy_path,
            policy,
            reference,
            intent,
            signed,
            passkey_error,
            proposal,
        })
    }
}
