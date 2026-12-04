import PolicyApi
open Lean (FromJson)
open PolicyApi

/-! Template "role-limits": one counted approval from a signer who holds the command's role is
enough. Reads `signers[].roles` and `commands[].role`; ignores weights and thresholds. -/

namespace Policy

def name : String := "role-limits"

structure Signer where
  id : String
  roles : Array String
  deriving FromJson

structure Rule where
  kind : String
  role : String
  deriving FromJson

structure Config where
  signers : Array Signer
  commands : Array Rule
  deriving FromJson

def validate (_ : CommonConfig) (_ : Config) : Except String Unit := pure ()

def holdsRole (cfg : Config) (role : String) (a : Approval) : Bool :=
  cfg.signers.any fun s => s.id == a.signer && s.roles.contains role

def decide (cfg : Config) (req : Request) : Verdict :=
  match cfg.commands.find? (·.kind == req.command.kind) with
  | none => deny "command_not_allowed" s!"no role is set for {req.command.kind}"
  | some rule =>
    match req.counted.find? (holdsRole cfg rule.role) with
    | some a => allowed s!"{a.signer} holds role {rule.role}"
    | none =>
      -- Report why role holders were set aside, if any were.
      let blocked := req.excluded.filter fun e => holdsRole cfg rule.role e.approval
      if blocked.isEmpty then
        deny "missing_role" s!"no approver holds role {rule.role}"
      else if blocked.any (·.why == "human_required") then
        deny "human_required" s!"{rule.role} needs a passkey with user verification: {describe blocked}"
      else if blocked.any (·.why == "synced_passkey") then
        deny "synced_passkey" s!"synced passkeys are refused: {describe blocked}"
      else
        deny "missing_role" s!"no counted approver holds role {rule.role}: {describe blocked}"

end Policy
