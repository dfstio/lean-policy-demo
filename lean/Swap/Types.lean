import Lean.Data.Json
open Lean (FromJson)

/-! What one swap decision is about. Amounts and prices are natural numbers in units of 10⁻¹⁰;
times are Unix seconds unless a name says otherwise. -/

namespace Swap

inductive Side where
  | buy
  | sell
  deriving DecidableEq, Repr, Inhabited

def Side.text : Side → String
  | .buy => "buy"
  | .sell => "sell"

def Side.parse? : String → Option Side
  | "buy" => some .buy
  | "sell" => some .sell
  | _ => none

/-- Time in force of a limit order. -/
inductive Tif where
  | gtc
  | ioc
  | fok
  | gtd
  deriving DecidableEq, Repr, Inhabited

def Tif.text : Tif → String
  | .gtc => "gtc"
  | .ioc => "ioc"
  | .fok => "fok"
  | .gtd => "gtd"

def Tif.parse? : String → Option Tif
  | "gtc" => some .gtc
  | "ioc" => some .ioc
  | "fok" => some .fok
  | "gtd" => some .gtd
  | _ => none

/-- The user's price terms. -/
inductive Terms where
  /-- Fill the whole amount now: buying, pay at most `quoteLimit`; selling, receive at least it. -/
  | swap (quoteLimit : Nat)
  /-- A limit order: buy at or below, or sell at or above, `limitPrice` per unit of base. -/
  | order (limitPrice : Nat) (tif : Tif)
  deriving DecidableEq, Repr, Inhabited

/-- A user intent, as signed with the user's passkey. -/
structure Intent where
  id : String
  user : String
  market : String
  side : Side
  baseAmount : Nat
  terms : Terms
  issuedAt : Nat
  expiresAt : Nat
  deriving Repr, Inhabited

/-- Only a swap or a fill-or-kill order must be filled in full. -/
def Intent.fillsAll (i : Intent) : Bool :=
  match i.terms with
  | .swap _ => true
  | .order _ .fok => true
  | .order _ _ => false

/-- A liquidity provider's quote: the user receives or pays `quoteAmount` for `baseAmount`. -/
structure Proposal where
  quoteId : String
  lp : String
  user : String
  side : Side
  baseAmount : Nat
  quoteAmount : Nat
  createdAtMicros : Nat
  validUntilMicros : Nat
  deriving Repr

/-- The operator's limits, from a JSON policy file. -/
structure Policy where
  name : String
  slippageBps : Nat
  minPrice : Nat
  maxPrice : Nat
  minAmount : Nat
  maxAmount : Nat
  maxPriceAgeSecs : Nat
  maxSourceDivergenceBps : Nat
  maxClockSkewSecs : Nat
  maxIntentWindowSecs : Nat
  venues : List String
  deriving Repr

/-! Facts Rust established by verifying the evidence. Lean never sees a signature. -/

structure PasskeyFact where
  verified : Bool
  signer : String
  userVerified : Bool
  deriving FromJson, Repr

structure ExclusionFact where
  notProcessed : Bool
  deriving FromJson, Repr

structure CheckpointFact where
  verified : Bool
  timestampMs : Nat
  signedPower : Nat
  deriving FromJson, Repr

structure TimestampFact where
  verified : Bool
  genTime : Nat
  deriving FromJson, Repr

/-- One exchange response, its certificate chain checked for `host` at the stamped time. -/
structure Source where
  venue : String
  host : String
  tlsVerified : Bool
  notBefore : Nat
  notAfter : Nat
  date : Option Nat
  price : Option Nat
  deriving Repr

structure Witness where
  passkey : PasskeyFact
  exclusion : ExclusionFact
  checkpoint : CheckpointFact
  timestamp : TimestampFact
  sources : List Source
  deriving Repr

/-- Everything one decision is about. `intent` was parsed from `signedText`. -/
structure Input where
  signedText : String
  intent : Intent
  proposal : Proposal
  witness : Witness
  policy : Policy
  deriving Repr

end Swap
