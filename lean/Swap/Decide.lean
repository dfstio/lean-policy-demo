import Swap.Spec

/-! The decision. An approval carries a proof that the input is valid, so `judge` cannot approve
an input that fails a check. -/

namespace Swap

inductive Decision (x : Input) where
  | approve (proof : Valid x)
  | reject (failed : List Check)

def Decision.approved {x : Input} : Decision x → Bool
  | .approve _ => true
  | .reject _ => false

/-- The checks that do not hold, in specification order. -/
def failed (x : Input) : List Check :=
  Check.all.filter fun c => !decide (c.holds x)

def judge (x : Input) : Decision x :=
  if h : Valid x then .approve h else .reject (failed x)

end Swap
