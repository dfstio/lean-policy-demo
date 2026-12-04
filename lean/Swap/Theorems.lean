import Swap.Decide

/-! Theorems about `judge`, checked whenever this file compiles. Warnings are errors here, so a
`sorry` stops the build. -/

set_option warningAsError true

namespace Swap

theorem judge_approves_iff_valid (x : Input) : (judge x).approved = true ↔ Valid x := by
  unfold judge
  split
  · next h => exact ⟨fun _ => h, fun _ => rfl⟩
  · next h => exact ⟨fun hf => by simp [Decision.approved] at hf, fun hv => absurd hv h⟩

theorem failed_eq_nil_iff_valid (x : Input) : failed x = [] ↔ Valid x := by
  simp [failed, Valid, List.filter_eq_nil_iff]

theorem valid_check {x : Input} (h : Valid x) (c : Check) : c.holds x :=
  h c (by cases c <;> simp [Check.all])

/-- An approved swap was signed, with user verification, by the user the intent names, over
exactly the text the intent was read from. -/
theorem approved_signed_by_user {x : Input} (h : (judge x).approved = true) :
    x.witness.passkey.verified = true ∧ x.witness.passkey.userVerified = true ∧
      x.witness.passkey.signer = x.intent.user ∧ x.intent.render = x.signedText :=
  valid_check ((judge_approves_iff_valid x).mp h) .signed

/-- An approved intent had not been executed before. -/
theorem approved_not_processed {x : Input} (h : (judge x).approved = true) :
    x.witness.exclusion.notProcessed = true :=
  valid_check ((judge_approves_iff_valid x).mp h) .notProcessed

/-- An approved swap rests on a certified checkpoint and a verified timestamp at most
`maxPriceAgeSecs` apart. -/
theorem approved_prices_fresh {x : Input} (h : (judge x).approved = true) :
    x.witness.checkpoint.verified = true ∧ x.witness.timestamp.verified = true ∧
      quorum ≤ x.witness.checkpoint.signedPower ∧
      x.cpSecs ≤ x.tsa ∧ x.tsa ≤ x.cpSecs + x.policy.maxPriceAgeSecs :=
  valid_check ((judge_approves_iff_valid x).mp h) .timeProven

/-- An approved quote came after the intent and by the stamped time plus the clock skew, had not
expired by the stamped time, and does not outlive the intent. -/
theorem approved_quote_live {x : Input} (h : (judge x).approved = true) :
    x.intent.issuedAt * 1000000 ≤ x.proposal.createdAtMicros ∧
      x.proposal.createdAtMicros ≤ (x.tsa + x.skew) * 1000000 ∧
      x.proposal.createdAtMicros ≤ x.proposal.validUntilMicros ∧
      x.tsa * 1000000 ≤ x.proposal.validUntilMicros ∧
      x.proposal.validUntilMicros ≤ x.intent.expiresAt * 1000000 :=
  valid_check ((judge_approves_iff_valid x).mp h) .proposalLive

/-- An approved intent had not expired at the stamped time. -/
theorem approved_not_expired {x : Input} (h : (judge x).approved = true) :
    x.tsa ≤ x.intent.expiresAt :=
  (valid_check ((judge_approves_iff_valid x).mp h) .intentLive).2.1

/-- An intent that expired before the stamped time is never approved. -/
theorem expired_never_approved (x : Input) (hx : x.intent.expiresAt < x.tsa) :
    (judge x).approved = false := by
  cases hj : (judge x).approved
  · rfl
  · have := approved_not_expired hj
    omega

/-- An approved quote is for the intent's user and side, and for at most its amount; for a
swap or a fill-or-kill order, for exactly its amount. -/
theorem approved_matches_intent {x : Input} (h : (judge x).approved = true) :
    x.proposal.user = x.intent.user ∧ x.proposal.side = x.intent.side ∧
      x.proposal.baseAmount ≤ x.intent.baseAmount ∧
      (x.intent.fillsAll = true → x.proposal.baseAmount = x.intent.baseAmount) := by
  have m := valid_check ((judge_approves_iff_valid x).mp h) .matchesIntent
  simp only [Check.holds] at m
  obtain ⟨_, hu, hs, _, _, hle, hall⟩ := m
  exact ⟨hu, hs, hle, fun hf => Nat.le_antisymm hle (hall hf)⟩

/-- An approved quote respects the user's own limit. -/
theorem approved_within_user_limit {x : Input} (h : (judge x).approved = true) :
    x.WithinUserLimit :=
  valid_check ((judge_approves_iff_valid x).mp h) .userLimit

/-- An approved amount lies within the policy's bounds. -/
theorem approved_amount_in_bounds {x : Input} (h : (judge x).approved = true) :
    x.policy.minAmount ≤ x.proposal.baseAmount ∧ x.proposal.baseAmount ≤ x.policy.maxAmount :=
  valid_check ((judge_approves_iff_valid x).mp h) .amountBounds

/-- An approved price lies within the policy's band: quote / base is between minPrice and
maxPrice. -/
theorem approved_price_in_band {x : Input} (h : (judge x).approved = true) :
    x.policy.minPrice * x.proposal.baseAmount ≤ x.proposal.quoteAmount * Decimal.one ∧
      x.proposal.quoteAmount * Decimal.one ≤ x.policy.maxPrice * x.proposal.baseAmount :=
  valid_check ((judge_approves_iff_valid x).mp h) .priceBounds

/-- Every venue the policy names answered over a chain verified for its expected host. -/
theorem approved_venues_authentic {x : Input} (h : (judge x).approved = true) :
    ∀ v ∈ x.policy.venues, ∃ s ∈ x.witness.sources,
      s.venue = v ∧ expectedHost v = some s.host ∧ s.tlsVerified = true := by
  have a := valid_check ((judge_approves_iff_valid x).mp h) .sourcesAuthentic
  simp only [Check.holds] at a
  intro v hv
  obtain ⟨s, hs, hsv⟩ := a.1 v hv
  have hp : s ∈ x.policySources := by
    simp only [Input.policySources, List.mem_filter, decide_eq_true_eq]
    exact ⟨hs, hsv ▸ hv⟩
  obtain ⟨hhost, htls, _⟩ := a.2 s hp
  exact ⟨s, hs, hsv, hsv ▸ hhost, htls⟩

/-- An approved price is within the policy's slippage of every venue's price. -/
theorem approved_within_market {x : Input} (h : (judge x).approved = true) :
    x.prices ≠ [] ∧ ∀ p ∈ x.prices, x.MarketOk p :=
  valid_check ((judge_approves_iff_valid x).mp h) .withinMarket

/-- Spelled out for a buyer: the quote is at most every venue's price plus the slippage. -/
theorem approved_buy_price {x : Input} (h : (judge x).approved = true)
    (hb : x.intent.side = .buy) :
    ∀ p ∈ x.prices, x.proposal.quoteAmount * Decimal.one * 10000 ≤
      p * x.proposal.baseAmount * (10000 + x.policy.slippageBps) := by
  intro p hp
  have := (approved_within_market h).2 p hp
  simp only [Input.MarketOk, hb] at this
  exact this

/-- Within-market for a slippage `s` at least the policy's. -/
theorem marketOk_mono {x : Input} {p s : Nat} (hs : x.policy.slippageBps ≤ s)
    (hx : x.MarketOk p) :
    Input.MarketOk { x with policy := { x.policy with slippageBps := s } } p := by
  unfold Input.MarketOk at hx ⊢
  dsimp only
  split at hx
  · exact Nat.le_trans hx (Nat.mul_le_mul_left _ (Nat.add_le_add_left hs _))
  · exact Nat.le_trans hx (Nat.add_le_add_left (Nat.mul_le_mul_left _ hs) _)

/-- Raising the policy's slippage never turns an approval into a rejection. -/
theorem slippage_monotone (x : Input) (s : Nat) (hs : x.policy.slippageBps ≤ s)
    (h : Valid x) : Valid { x with policy := { x.policy with slippageBps := s } } := by
  intro c _
  have hc := valid_check h c
  cases c with
  | withinMarket => exact ⟨hc.1, fun p hp => marketOk_mono hs (hc.2 p hp)⟩
  | signed => exact hc
  | notProcessed => exact hc
  | timeProven => exact hc
  | intentLive => exact hc
  | proposalLive => exact hc
  | matchesIntent => exact hc
  | userLimit => exact hc
  | amountBounds => exact hc
  | priceBounds => exact hc
  | sourcesAuthentic => exact hc
  | sourcesAgree => exact hc

/-- The names of the theorems above, reported with every decision. -/
def theorems : List String :=
  ["judge_approves_iff_valid", "failed_eq_nil_iff_valid", "approved_signed_by_user",
    "approved_not_processed", "approved_prices_fresh", "approved_quote_live", "approved_not_expired",
    "expired_never_approved", "approved_matches_intent", "approved_within_user_limit",
    "approved_amount_in_bounds", "approved_price_in_band", "approved_venues_authentic",
    "approved_within_market", "approved_buy_price", "slippage_monotone"]

-- Each listed name refers to a theorem: renaming one breaks the build.
example := @judge_approves_iff_valid
example := @failed_eq_nil_iff_valid
example := @approved_signed_by_user
example := @approved_not_processed
example := @approved_prices_fresh
example := @approved_quote_live
example := @approved_not_expired
example := @expired_never_approved
example := @approved_matches_intent
example := @approved_within_user_limit
example := @approved_amount_in_bounds
example := @approved_price_in_band
example := @approved_venues_authentic
example := @approved_within_market
example := @approved_buy_price
example := @slippage_monotone

end Swap
