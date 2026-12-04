import PolicyApi
open Lean (FromJson)
open PolicyApi

/-! Test fixture: a top-level constant panics while the module initializes. If that panic were
not fatal, the constant would read as 0 and every request would be allowed. -/

namespace Policy

def name : String := "init-panic"

structure Config where
  unused : Option Nat := none
  deriving FromJson

def validate (_ : CommonConfig) (_ : Config) : Except String Unit := pure ()

def table : Array Nat := #[1, 2, 3]

/-- Computed when the module initializes, and out of bounds. -/
def picked : Nat := table[99]!

def decide (_ : Config) (_ : Request) : Verdict :=
  if picked == 0 then allowed "the panic returned a default value" else deny "unreachable" "-"

end Policy
