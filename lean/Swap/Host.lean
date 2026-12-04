import Lean.Data.Json
import Swap.Theorems
open Lean (Json FromJson toJson fromJson?)

/-! JSON glue for `{"op":"swap","policy":<path>,"input":{...}}`. The theorems are about
`judge`; this file decodes its input and reports its result. -/

namespace Swap.Host

structure PolicyJson where
  name : String
  description : String
  slippageBps : Nat
  minPrice : String
  maxPrice : String
  minAmount : String
  maxAmount : String
  maxPriceAgeSecs : Nat
  maxSourceDivergenceBps : Nat
  maxClockSkewSecs : Nat
  maxIntentWindowSecs : Nat
  venues : List String
  deriving FromJson

structure ProposalJson where
  quoteId : String
  lp : String
  user : String
  side : String
  baseAmount : String
  quoteAmount : String
  createdAtMicros : Nat
  validUntilMicros : Nat
  deriving FromJson

structure SourceJson where
  venue : String
  host : String
  tlsVerified : Bool
  notBefore : Nat
  notAfter : Nat
  date : Option Nat
  price : Option String
  deriving FromJson

structure WitnessJson where
  passkey : PasskeyFact
  exclusion : ExclusionFact
  checkpoint : CheckpointFact
  timestamp : TimestampFact
  sources : List SourceJson
  deriving FromJson

structure InputJson where
  signedText : String
  proposal : ProposalJson
  witness : WitnessJson
  deriving FromJson

private def decimal (field v : String) : Except String Nat :=
  match Decimal.parse? v with
  | some n => pure n
  | none => throw s!"{field}: {v} is not a canonical decimal"

private def side (v : String) : Except String Side :=
  match Side.parse? v with
  | some s => pure s
  | none => throw s!"side: {v} is not buy or sell"

private def hasDuplicate : List String → Bool
  | [] => false
  | v :: rest => rest.contains v || hasDuplicate rest

/-- The keys of a policy file; any other key is refused. -/
def policyKeys : List String :=
  ["name", "description", "slippageBps", "minPrice", "maxPrice", "minAmount", "maxAmount",
    "maxPriceAgeSecs", "maxSourceDivergenceBps", "maxClockSkewSecs", "maxIntentWindowSecs", "venues"]

private def keysOf : Json → List String
  | .obj kvs => kvs.toList.map fun (p : String × Json) => p.1
  | _ => []

def validate (p : Policy) : Except String Unit := do
  let counts := [p.slippageBps, p.maxPriceAgeSecs, p.maxSourceDivergenceBps, p.maxClockSkewSecs,
    p.maxIntentWindowSecs]
  if counts.any (· ≥ 2 ^ 64) then throw "numbers must be below 2^64"
  if p.slippageBps ≥ 10000 then throw "slippageBps must be below 10000"
  if p.maxSourceDivergenceBps ≥ 10000 then throw "maxSourceDivergenceBps must be below 10000"
  if p.minPrice == 0 || p.minPrice > p.maxPrice then throw "need 0 < minPrice ≤ maxPrice"
  if p.minAmount == 0 || p.minAmount > p.maxAmount then throw "need 0 < minAmount ≤ maxAmount"
  if p.maxPriceAgeSecs == 0 then throw "maxPriceAgeSecs must be at least 1"
  if p.maxIntentWindowSecs == 0 then throw "maxIntentWindowSecs must be at least 1"
  if p.maxClockSkewSecs == 0 then throw "maxClockSkewSecs must be at least 1"
  if p.venues.isEmpty then throw "venues must not be empty"
  if let some v := p.venues.find? (expectedHost · == none) then throw s!"unknown venue {v}"
  if hasDuplicate p.venues then throw "venues must not repeat"

def policy (j : PolicyJson) : Except String Policy := do
  let p : Policy := {
    name := j.name, slippageBps := j.slippageBps,
    minPrice := ← decimal "minPrice" j.minPrice, maxPrice := ← decimal "maxPrice" j.maxPrice,
    minAmount := ← decimal "minAmount" j.minAmount, maxAmount := ← decimal "maxAmount" j.maxAmount,
    maxPriceAgeSecs := j.maxPriceAgeSecs, maxSourceDivergenceBps := j.maxSourceDivergenceBps,
    maxClockSkewSecs := j.maxClockSkewSecs, maxIntentWindowSecs := j.maxIntentWindowSecs,
    venues := j.venues }
  validate p
  return p

/-- Lean reads the policy file itself. -/
def readPolicy (path : String) : IO (Except String Policy) := do
  let text ← IO.FS.readFile path
  return do
    let json ← Json.parse text
    if let some k := (keysOf json).find? (!policyKeys.contains ·) then throw s!"unknown key {k}"
    policy (← fromJson? json)

def input (p : Policy) (j : InputJson) : Except String Input := do
  let intent ← Intent.parse j.signedText
  let pr := j.proposal
  let proposal : Proposal := {
    quoteId := pr.quoteId, lp := pr.lp, user := pr.user, side := ← side pr.side,
    baseAmount := ← decimal "baseAmount" pr.baseAmount,
    quoteAmount := ← decimal "quoteAmount" pr.quoteAmount,
    createdAtMicros := pr.createdAtMicros, validUntilMicros := pr.validUntilMicros }
  let sources ← j.witness.sources.mapM fun s => do
    let price ← match s.price with
      | none => pure none
      | some t => some <$> decimal "price" t
    pure ({ venue := s.venue, host := s.host, tlsVerified := s.tlsVerified,
            notBefore := s.notBefore, notAfter := s.notAfter, date := s.date, price } : Source)
  let w := j.witness
  return { signedText := j.signedText, intent, proposal, policy := p,
           witness := { passkey := w.passkey, exclusion := w.exclusion,
                        checkpoint := w.checkpoint, timestamp := w.timestamp, sources } }

def report (x : Input) : Json :=
  let checks := Check.all.map fun c =>
    Json.mkObj [("check", toJson c.name), ("holds", toJson (decide (c.holds x)))]
  Json.mkObj [
    ("approved", toJson (judge x).approved),
    ("policy", toJson x.policy.name),
    ("checks", Json.arr checks.toArray),
    ("failed", toJson ((failed x).map Check.name)),
    ("theorems", toJson theorems),
    ("intent", Json.mkObj [("id", toJson x.intent.id), ("user", toJson x.intent.user),
      ("kind", toJson x.intent.kind), ("side", toJson x.intent.side.text),
      ("baseAmount", toJson (Decimal.render x.intent.baseAmount))])]

/-- Decides one swap request; `.error` when the policy or the input cannot be read. -/
def handle (req : Json) : IO (Except String Json) := do
  let .ok path := req.getObjValAs? String "policy" | return .error "policy: missing path"
  match ← readPolicy path with
  | .error e => return .error s!"policy: {e}"
  | .ok p =>
    match req.getObjValAs? InputJson "input" with
    | .error e => return .error s!"input: {e}"
    | .ok j => return (input p j).map report |>.mapError (s!"input: {·}")

end Swap.Host
