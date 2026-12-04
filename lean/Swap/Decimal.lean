/-! Decimal text and natural numbers in units of 10⁻¹⁰ (fixed point with 10 fractional digits). -/

namespace Swap.Decimal

/-- Units in one whole. -/
def one : Nat := 10000000000

private def digits (s : String) : Bool := !s.isEmpty && s.all Char.isDigit

private def zeros (n : Nat) : String := String.ofList (List.replicate n '0')

private def trimZeros (s : String) : String :=
  String.ofList (s.toList.reverse.dropWhile (· == '0')).reverse

/-- Canonical text only: no sign or exponent, no leading zeros except a lone `0` before the
point, no trailing fractional zeros, at most 28 whole and 10 fractional digits. -/
def parse? (s : String) : Option Nat := do
  let (whole, frac) ← match s.splitOn "." with
    | [w] => some (w, "")
    | [w, f] => if digits f then some (w, f) else none
    | _ => none
  guard (digits whole && whole.length ≤ 28 && frac.length ≤ 10)
  guard (whole == "0" || !whole.startsWith "0")
  guard (!frac.endsWith "0")
  let w ← whole.toNat?
  let f ← (frac ++ zeros (10 - frac.length)).toNat?
  return w * one + f

/-- The canonical text of `n` units. -/
def render (n : Nat) : String :=
  let w := n / one
  let f := n % one
  if f == 0 then toString w
  else
    let fs := toString f
    s!"{w}.{trimZeros (zeros (10 - fs.length) ++ fs)}"

end Swap.Decimal
