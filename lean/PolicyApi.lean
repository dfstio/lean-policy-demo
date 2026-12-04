import Lean.Data.Json
open Lean

/-! Types shared by the fixed host and the templates. JSON keys are the field names. -/

namespace PolicyApi

/-- Flags read by Rust from a verified passkey assertion. -/
structure PasskeyFlags where
  userVerified : Bool
  backupEligible : Bool
  backupState : Bool
  deriving FromJson, ToJson, Repr

/-- One signature that Rust has already verified. `passkey` is `none` for Ed25519. -/
structure Approval where
  signer : String
  scheme : String
  passkey : Option PasskeyFlags
  deriving FromJson, ToJson, Repr

/-- The signed command. The host requires `asset` and `amount` for transfers. -/
structure Command where
  kind : String
  asset : Option String
  amount : Option Nat
  deriving FromJson, ToJson, Repr

structure Payload where
  command : Command
  issuedAt : Nat
  deriving FromJson, ToJson, Repr

/-- The keys of a JSON object; none for any other value. -/
def objectKeys : Json → List String
  | .obj kvs => kvs.toList.map fun (p : String × Json) => p.1
  | _ => []

/-- One decision request from Rust. The host decodes `payload` itself. -/
structure Facts where
  now : Nat
  payload : Json
  approvals : Array Approval
  deriving FromJson, ToJson

structure Verdict where
  allow : Bool
  code : String
  reason : String
  deriving FromJson, ToJson, Repr

instance : Inhabited Verdict :=
  ⟨{ allow := false, code := "no_verdict", reason := "no verdict was produced" }⟩

def allowed (reason : String) : Verdict := { allow := true, code := "allow", reason }

def deny (code reason : String) : Verdict := { allow := false, code, reason }

structure SignerId where
  id : String
  deriving FromJson

structure AssetLimit where
  symbol : String
  maxAmount : Nat
  deriving FromJson

structure CommandRule where
  kind : String
  humanOnly : Bool
  deriving FromJson

/-- Fields the host reads from every config. Templates read their own fields from the same file. -/
structure CommonConfig where
  name : String
  description : String
  maxAgeSecs : Nat
  maxFutureSecs : Nat
  allowSyncedPasskeys : Bool
  signers : Array SignerId
  assets : Array AssetLimit
  commands : Array CommandRule
  deriving FromJson

/-- The first value that appears twice, if any. -/
def firstDuplicate (xs : Array String) : Option String := Id.run do
  let mut seen : Array String := #[]
  for x in xs do
    if seen.contains x then return some x
    seen := seen.push x
  return none

def CommonConfig.validate (c : CommonConfig) : Except String Unit := do
  if let some d := firstDuplicate (c.signers.map (·.id)) then throw s!"duplicate signer id: {d}"
  if let some d := firstDuplicate (c.assets.map (·.symbol)) then throw s!"duplicate asset: {d}"
  if let some d := firstDuplicate (c.commands.map (·.kind)) then throw s!"duplicate command: {d}"
  if c.maxAgeSecs == 0 then throw "maxAgeSecs must be at least 1"

/-- An approval the host set aside, with the reason. -/
structure Excluded where
  approval : Approval
  why : String

/-- What a template decides on. A transfer here always has an asset and an amount. -/
structure Request where
  command : Command
  counted : Array Approval
  excluded : Array Excluded

/-- A passkey assertion made with user verification. -/
def Approval.isHuman (a : Approval) : Bool :=
  a.scheme == "passkey" && (a.passkey.map (·.userVerified)).getD false

/-- A passkey whose backup-eligible (BE) flag is set, i.e. one that can sync between devices. -/
def Approval.isSynced (a : Approval) : Bool :=
  (a.passkey.map (·.backupEligible)).getD false

/-- For reasons, e.g. "alice (human_required), dave (synced_passkey)". -/
def describe (xs : Array Excluded) : String :=
  ", ".intercalate (xs.toList.map fun e => s!"{e.approval.signer} ({e.why})")

def exclusion (cfg : CommonConfig) (rule : CommandRule) (a : Approval) : Option String :=
  if !(cfg.signers.any (·.id == a.signer)) then some "not_in_config"
  else if rule.humanOnly && !a.isHuman then some "human_required"
  else if !cfg.allowSyncedPasskeys && a.isSynced then some "synced_passkey"
  else none

/-- Checks every template gets, in this order, before it sees the request. -/
def prepare (cfg : CommonConfig) (facts : Facts) : Except Verdict Request := do
  let payload ← match (fromJson? facts.payload : Except String Payload) with
    | .ok p => pure p
    | .error e => throw (deny "malformed_payload" e)
  -- Every signed key was verified, so a key the host does not read is refused, not ignored.
  if let some k := (objectKeys facts.payload).find? (!["command", "issuedAt"].contains ·) then
    throw (deny "malformed_payload" s!"unknown key {k}")
  if let some k := (objectKeys (facts.payload.getObjValD "command")).find?
      (!["kind", "asset", "amount"].contains ·) then
    throw (deny "malformed_payload" s!"unknown key command.{k}")
  -- Compare with additions: Nat subtraction stops at zero.
  if facts.now > payload.issuedAt + cfg.maxAgeSecs then
    throw (deny "stale" s!"issued {facts.now - payload.issuedAt} s ago; the limit is {cfg.maxAgeSecs} s")
  if payload.issuedAt > facts.now + cfg.maxFutureSecs then
    throw (deny "from_future"
      s!"issued {payload.issuedAt - facts.now} s ahead; the limit is {cfg.maxFutureSecs} s")
  let cmd := payload.command
  let some rule := cfg.commands.find? (·.kind == cmd.kind)
    | throw (deny "command_not_allowed" s!"{cmd.kind} is not allowed by config {cfg.name}")
  if cmd.kind == "transfer" then
    match cmd.asset, cmd.amount with
    | some asset, some amount =>
      let some limit := cfg.assets.find? (·.symbol == asset)
        | throw (deny "unknown_asset" s!"{asset} is not configured")
      if amount > limit.maxAmount then
        throw (deny "over_limit" s!"{amount} {asset} is above the limit of {limit.maxAmount}")
    | _, _ => throw (deny "malformed_command" "a transfer needs an asset and an amount")
  else if cmd.asset.isSome || cmd.amount.isSome then
    throw (deny "malformed_command" s!"{cmd.kind} takes no asset or amount")
  let mut counted := #[]
  let mut excluded := #[]
  for a in facts.approvals do
    match exclusion cfg rule a with
    | some why => excluded := excluded.push { approval := a, why }
    | none => counted := counted.push a
  return { command := cmd, counted, excluded }

end PolicyApi
