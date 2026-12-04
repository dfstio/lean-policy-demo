import PolicyApi
open Lean (FromJson)
open PolicyApi

/-! Template "quorum": the summed weight of distinct counted approvers who hold the command's role
must reach the command's threshold. Transfers above `escalateAbove` need `escalatedThreshold`. -/

namespace Policy

def name : String := "quorum"

structure Signer where
  id : String
  roles : Array String
  weight : Nat
  deriving FromJson

structure Rule where
  kind : String
  role : String
  threshold : Nat
  deriving FromJson

structure Asset where
  symbol : String
  escalateAbove : Nat
  escalatedThreshold : Nat
  deriving FromJson

structure Config where
  signers : Array Signer
  commands : Array Rule
  assets : Array Asset
  deriving FromJson

def validate (_ : CommonConfig) (cfg : Config) : Except String Unit := do
  for r in cfg.commands do
    if r.threshold == 0 then throw s!"{r.kind}: threshold must be at least 1"
  let base := ((cfg.commands.find? (·.kind == "transfer")).map (·.threshold)).getD 1
  for a in cfg.assets do
    if a.escalatedThreshold < base then
      throw s!"{a.symbol}: escalatedThreshold is below the transfer threshold"

/-- Weight this command needs. -/
def needed (cfg : Config) (rule : Rule) (cmd : Command) : Nat :=
  match cmd.kind, cmd.asset, cmd.amount with
  | "transfer", some symbol, some amount =>
    match cfg.assets.find? (·.symbol == symbol) with
    | some a => if amount > a.escalateAbove then a.escalatedThreshold else rule.threshold
    | none => rule.threshold
  | _, _, _ => rule.threshold

/-- Weight of the approvers who hold `role`, each signer counted once. -/
def weightOf (cfg : Config) (role : String) (approvals : Array Approval) : Nat := Id.run do
  let mut seen : Array String := #[]
  let mut total := 0
  for a in approvals do
    if seen.contains a.signer then continue
    seen := seen.push a.signer
    if let some s := cfg.signers.find? (fun s => s.id == a.signer && s.roles.contains role) then
      total := total + s.weight
  return total

def decide (cfg : Config) (req : Request) : Verdict :=
  match cfg.commands.find? (·.kind == req.command.kind) with
  | none => deny "command_not_allowed" s!"no threshold is set for {req.command.kind}"
  | some rule =>
    let need := needed cfg rule req.command
    let got := weightOf cfg rule.role req.counted
    if got ≥ need then
      allowed s!"weight {got}, needs {need} (role {rule.role})"
    else
      let note := if req.excluded.isEmpty then "" else s!"; excluded: {describe req.excluded}"
      deny "quorum_not_met" s!"weight {got}, needs {need} (role {rule.role}){note}"

end Policy
