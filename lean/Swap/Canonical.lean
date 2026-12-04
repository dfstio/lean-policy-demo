import Swap.Decimal
import Swap.Types

/-! The signed form of an intent: `key=value` lines in a fixed order, each ending in a newline
(see the README for an example). -/

namespace Swap

def scheme : String := "lean-policy-demo.intent.v1"

/-- The only market the price witness covers. -/
def market : String := "BTC-USDT"

def maxIntentBytes : Nat := 1024

private def valueOk (v : String) : Bool :=
  !v.isEmpty && v.length ≤ 64 &&
    v.all fun c => c.isAlphanum || c == '-' || c == '.' || c == '_' || c == ':'

def Intent.kind (i : Intent) : String :=
  match i.terms with
  | .swap _ => "swap"
  | .order _ _ => "order"

def Intent.fields (i : Intent) : List (String × String) :=
  [("scheme", scheme), ("intent_id", i.id), ("user", i.user), ("kind", i.kind),
    ("market", i.market), ("side", i.side.text), ("base_amount", Decimal.render i.baseAmount)] ++
  (match i.terms with
    | .swap q => [("quote_limit", Decimal.render q)]
    | .order p tif => [("limit_price", Decimal.render p), ("time_in_force", tif.text)]) ++
  [("issued_at", toString i.issuedAt), ("expires_at", toString i.expiresAt)]

/-- The exact text the user signs. -/
def Intent.render (i : Intent) : String :=
  String.join (i.fields.map fun (k, v) => s!"{k}={v}\n")

private def lines (text : String) : Except String (List (String × String)) := do
  if text.length > maxIntentBytes then throw "the intent is too long"
  unless text.endsWith "\n" do throw "the intent must end with a newline"
  (text.splitOn "\n").dropLast.mapM fun line =>
    match line.splitOn "=" with
    | [k, v] => if valueOk v then pure (k, v) else throw s!"bad value on line {line}"
    | _ => throw s!"not a key=value line: {line}"

private def readDecimal (key v : String) : Except String Nat :=
  match Decimal.parse? v with
  | some n => pure n
  | none => throw s!"{key}: {v} is not a canonical decimal"

/-- Unix seconds: digits only, no leading zero, below 2^64. -/
private def readSeconds (key v : String) : Except String Nat :=
  match v.toNat? with
  | some n =>
    if !v.all Char.isDigit then throw s!"{key}: {v} is not a whole number"
    else if v != "0" && v.startsWith "0" then throw s!"{key}: leading zero"
    else if n ≥ 2 ^ 64 then throw s!"{key}: {v} is out of range"
    else pure n
  | none => throw s!"{key}: {v} is not a whole number"

private def readSide (v : String) : Except String Side :=
  match Side.parse? v with
  | some s => pure s
  | none => throw s!"side: {v} is not buy or sell"

private def readTif (v : String) : Except String Tif :=
  match Tif.parse? v with
  | some t => pure t
  | none => throw s!"time_in_force: {v} is not gtc, ioc, fok or gtd"

/-- Parses the signed text. Every field is required, in order, with nothing else. -/
def Intent.parse (text : String) : Except String Intent := do
  match ← lines text with
  | ("scheme", s) :: ("intent_id", id) :: ("user", user) :: ("kind", kind) :: ("market", mkt) ::
      ("side", sd) :: ("base_amount", base) :: rest =>
    unless s == scheme do throw s!"unknown scheme {s}"
    let (terms, rest) ← match kind, rest with
      | "swap", ("quote_limit", q) :: r => pure (Terms.swap (← readDecimal "quote_limit" q), r)
      | "order", ("limit_price", p) :: ("time_in_force", t) :: r =>
        pure (Terms.order (← readDecimal "limit_price" p) (← readTif t), r)
      | _, _ => throw s!"kind {kind} with unexpected fields"
    match rest with
    | [("issued_at", ia), ("expires_at", ea)] =>
      return { id, user, market := mkt, side := ← readSide sd, baseAmount := ← readDecimal "base_amount" base,
               terms, issuedAt := ← readSeconds "issued_at" ia, expiresAt := ← readSeconds "expires_at" ea }
    | _ => throw "issued_at and expires_at must end the intent"
  | _ => throw "the intent's fields are missing or out of order"

end Swap
