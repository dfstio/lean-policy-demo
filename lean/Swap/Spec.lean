import Swap.Canonical

/-! The specification: twelve checks a swap must pass. Prices compare by cross-multiplication,
times in seconds (or a quote's microseconds), and no comparison subtracts. -/

namespace Swap

/-- Sui certifies a checkpoint with at least this much of its 10,000 units of voting power. -/
def quorum : Nat := 6667

/-- The host each venue's price must come from. -/
def expectedHost : String → Option String
  | "binance" => some "api.binance.com"
  | "bybit" => some "api.bybit.com"
  | _ => none

namespace Input

variable (x : Input)

/-- The stamped time: the latest moment the evidence can have been gathered. -/
def tsa : Nat := x.witness.timestamp.genTime

/-- The checkpoint's time in whole seconds: the earliest moment the evidence was gathered. -/
def cpSecs : Nat := x.witness.checkpoint.timestampMs / 1000

def skew : Nat := x.policy.maxClockSkewSecs

/-- The response's own date lies in the evidence window, give or take the clock skew. -/
def dateWithin : Option Nat → Bool
  | some d => decide (x.cpSecs ≤ d + x.skew) && decide (d ≤ x.tsa + x.skew)
  | none => false

/-- The chain verified for the venue's expected host and was valid at the stamped time, and the
response carried a positive price and a date inside the evidence window. -/
def Authentic (s : Source) : Prop :=
  expectedHost s.venue = some s.host ∧ s.tlsVerified = true ∧
    s.notBefore ≤ x.tsa ∧ x.tsa ≤ s.notAfter ∧
    s.price.any (fun p => decide (0 < p)) = true ∧ x.dateWithin s.date = true

instance (s : Source) : Decidable (x.Authentic s) := by
  unfold Authentic; infer_instance

/-- Sources from venues the policy names. -/
def policySources : List Source :=
  x.witness.sources.filter fun s => decide (s.venue ∈ x.policy.venues)

/-- The prices those sources quoted. -/
def prices : List Nat := x.policySources.filterMap (·.price)

/-- The user's own limit. -/
def WithinUserLimit : Prop :=
  match x.intent.terms, x.intent.side with
  | .swap q, .buy => x.proposal.quoteAmount ≤ q
  | .swap q, .sell => q ≤ x.proposal.quoteAmount
  | .order p _, .buy => x.proposal.quoteAmount * Decimal.one ≤ p * x.proposal.baseAmount
  | .order p _, .sell => p * x.proposal.baseAmount ≤ x.proposal.quoteAmount * Decimal.one

instance : Decidable x.WithinUserLimit := by
  unfold WithinUserLimit; split <;> infer_instance

/-- The proposal's price is within the policy's slippage of market price `p`: at most
`p·(1 + s)` when the user buys, at least `p·(1 − s)` when the user sells. -/
def MarketOk (p : Nat) : Prop :=
  match x.intent.side with
  | .buy =>
    x.proposal.quoteAmount * Decimal.one * 10000 ≤
      p * x.proposal.baseAmount * (10000 + x.policy.slippageBps)
  | .sell =>
    p * x.proposal.baseAmount * 10000 ≤
      x.proposal.quoteAmount * Decimal.one * 10000 + p * x.proposal.baseAmount * x.policy.slippageBps

instance (p : Nat) : Decidable (x.MarketOk p) := by
  unfold MarketOk; split <;> infer_instance

end Input

inductive Check where
  | signed
  | notProcessed
  | timeProven
  | intentLive
  | proposalLive
  | matchesIntent
  | userLimit
  | amountBounds
  | priceBounds
  | sourcesAuthentic
  | sourcesAgree
  | withinMarket
  deriving DecidableEq, Repr

def Check.all : List Check :=
  [.signed, .notProcessed, .timeProven, .intentLive, .proposalLive, .matchesIntent, .userLimit,
    .amountBounds, .priceBounds, .sourcesAuthentic, .sourcesAgree, .withinMarket]

def Check.name : Check → String
  | .signed => "signed"
  | .notProcessed => "notProcessed"
  | .timeProven => "timeProven"
  | .intentLive => "intentLive"
  | .proposalLive => "proposalLive"
  | .matchesIntent => "matchesIntent"
  | .userLimit => "userLimit"
  | .amountBounds => "amountBounds"
  | .priceBounds => "priceBounds"
  | .sourcesAuthentic => "sourcesAuthentic"
  | .sourcesAgree => "sourcesAgree"
  | .withinMarket => "withinMarket"

/-- What each check requires of an input. -/
def Check.holds : Check → Input → Prop
  -- The user's passkey signed exactly this intent, with user verification.
  | .signed, x =>
    x.witness.passkey.verified = true ∧ x.witness.passkey.userVerified = true ∧
      x.witness.passkey.signer = x.intent.user ∧ x.intent.render = x.signedText
  -- The intent was not executed before.
  | .notProcessed, x => x.witness.exclusion.notProcessed = true
  -- A certified checkpoint and a verified timestamp bound when the prices were taken.
  | .timeProven, x =>
    x.witness.checkpoint.verified = true ∧ x.witness.timestamp.verified = true ∧
      quorum ≤ x.witness.checkpoint.signedPower ∧
      x.cpSecs ≤ x.tsa ∧ x.tsa ≤ x.cpSecs + x.policy.maxPriceAgeSecs
  -- The intent is live at the stamped time, and its lifetime is bounded.
  | .intentLive, x =>
    x.intent.issuedAt ≤ x.tsa + x.skew ∧ x.tsa ≤ x.intent.expiresAt ∧
      x.intent.issuedAt ≤ x.intent.expiresAt ∧
      x.intent.expiresAt ≤ x.intent.issuedAt + x.policy.maxIntentWindowSecs
  -- The quote came after the intent and by the stamped time plus the skew, had not expired by
  -- the stamped time, and does not outlive the intent.
  | .proposalLive, x =>
    x.intent.issuedAt * 1000000 ≤ x.proposal.createdAtMicros ∧
      x.proposal.createdAtMicros ≤ (x.tsa + x.skew) * 1000000 ∧
      x.proposal.createdAtMicros ≤ x.proposal.validUntilMicros ∧
      x.tsa * 1000000 ≤ x.proposal.validUntilMicros ∧
      x.proposal.validUntilMicros ≤ x.intent.expiresAt * 1000000
  -- The intent is for the supported market; the quote is for the intent's user and side, and
  -- for no more than its amount (all of it when the intent must fill in full).
  | .matchesIntent, x =>
    x.intent.market = market ∧ x.proposal.user = x.intent.user ∧
      x.proposal.side = x.intent.side ∧
      0 < x.proposal.baseAmount ∧ 0 < x.proposal.quoteAmount ∧
      x.proposal.baseAmount ≤ x.intent.baseAmount ∧
      (x.intent.fillsAll = true → x.intent.baseAmount ≤ x.proposal.baseAmount)
  | .userLimit, x => x.WithinUserLimit
  | .amountBounds, x =>
    x.policy.minAmount ≤ x.proposal.baseAmount ∧ x.proposal.baseAmount ≤ x.policy.maxAmount
  -- The quote's price lies in the policy's band.
  | .priceBounds, x =>
    x.policy.minPrice * x.proposal.baseAmount ≤ x.proposal.quoteAmount * Decimal.one ∧
      x.proposal.quoteAmount * Decimal.one ≤ x.policy.maxPrice * x.proposal.baseAmount
  -- Every venue the policy names answered, and every answer from those venues is authentic.
  | .sourcesAuthentic, x =>
    (∀ v ∈ x.policy.venues, ∃ s ∈ x.witness.sources, s.venue = v) ∧
      ∀ s ∈ x.policySources, x.Authentic s
  -- The venues agree with each other within the policy's divergence.
  | .sourcesAgree, x =>
    ∀ a ∈ x.prices, ∀ b ∈ x.prices,
      a * 10000 ≤ b * (10000 + x.policy.maxSourceDivergenceBps)
  -- The quote is within the policy's slippage of every venue's price.
  | .withinMarket, x => x.prices ≠ [] ∧ ∀ p ∈ x.prices, x.MarketOk p

instance (c : Check) (x : Input) : Decidable (c.holds x) := by
  cases c <;> unfold Check.holds <;> infer_instance

/-- A swap is valid when every check holds. -/
abbrev Valid (x : Input) : Prop := ∀ c ∈ Check.all, c.holds x

end Swap
