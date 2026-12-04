import PolicyApi
open Lean (FromJson)
open PolicyApi

/-! Test fixture: like role-limits, except that `hang`, `panic`, `noisy` and `exit` misbehave. -/

namespace Policy

def name : String := "faulty"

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

/-- Never returns. It depends on the request, so the compiler cannot run it ahead of time. -/
partial def spin (n : Nat) : Nat := if n == 0 then 0 else spin (n + 1)

/-- Writes a line to stdout while deciding, which a host must not take for a reply. -/
unsafe def printLineImpl (msg : String) : Bool :=
  match unsafeIO (IO.println msg) with
  | .ok _ => true
  | .error _ => false

@[implemented_by printLineImpl]
def printLine (_ : String) : Bool := true

/-- Ends the whole process with exit code 0 in the middle of a decision. -/
unsafe def exitNowImpl (n : Nat) : Bool :=
  match unsafeIO (IO.Process.exit 0 : IO Unit) with
  | .ok _ => n == 0
  | .error _ => false

@[implemented_by exitNowImpl]
def exitNow (_ : Nat) : Bool := false

def holdsRole (cfg : Config) (a : Approval) (role : String) : Bool :=
  cfg.signers.any fun s => s.id == a.signer && s.roles.contains role

def decide (cfg : Config) (req : Request) : Verdict :=
  match req.command.kind with
  | "hang" => if spin (req.counted.size + 1) == 0 then allowed "unreachable" else deny "hang" ""
  | "panic" =>
    -- Out of range: if panics returned the default value, 0 would mean allow.
    let picked := (req.counted.map (·.signer.length))[99]!
    if picked == 0 then allowed "a panic returned a default value" else deny "panic" ""
  | "noisy" =>
    if printLine s!"debug output {req.counted.size}" then deny "noisy" "printed a line" else deny "noisy" ""
  | "exit" => if exitNow req.counted.size then allowed "exit returned" else deny "exit" ""
  | kind =>
    let ok := cfg.commands.any fun r => r.kind == kind && req.counted.any (holdsRole cfg · r.role)
    if ok then allowed "role held" else deny "missing_role" "no approver holds the role"

end Policy
