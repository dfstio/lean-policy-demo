import Lean.Data.Json
import PolicyApi
import Policy
import Swap
open Lean PolicyApi

/-! The fixed host. One `handle` function serves the executable and the shared library.
`load` and `decide` run the chosen template; `swap` runs the swap policy. -/

namespace PolicyHost

structure Loaded where
  common : CommonConfig
  config : Policy.Config

initialize loaded : IO.Ref (Option Loaded) ← IO.mkRef none

/-- Every reply echoes the request's `id`, so the caller can tell a reply from stray output. -/
def reply (id : Json) (fields : List (String × Json)) : String :=
  (Json.mkObj (("id", id) :: fields)).compress

def failure (id : Json) (msg : String) : String :=
  reply id [("ok", toJson false), ("error", toJson msg)]

/-- Both the host and the template read the same file; every field they read is required. -/
def parseConfig (text : String) : Except String Loaded := do
  let json ← Json.parse text
  let common ← (fromJson? json : Except String CommonConfig)
  common.validate
  let config ← (fromJson? json : Except String Policy.Config)
  Policy.validate common config
  return { common, config }

def load (id : Json) (path : String) : IO String := do
  match parseConfig (← IO.FS.readFile path) with
  | .error e => return failure id s!"config: {e}"
  | .ok l =>
    loaded.set (some l)
    return reply id [("ok", toJson true), ("template", toJson Policy.name),
      ("config", toJson l.common.name)]

def decide (id : Json) (facts : Facts) : IO String := do
  let some l ← loaded.get | return failure id "no config loaded"
  let verdict := match prepare l.common facts with
    | .error v => v
    | .ok req => Policy.decide l.config req
  return reply id [("ok", toJson true), ("verdict", toJson verdict)]

def dispatch (id : Json) (req : Json) : IO String := do
  match req.getObjValAs? String "op" with
  | .ok "load" =>
    match req.getObjValAs? String "path" with
    | .ok path => load id path
    | .error e => return failure id e
  | .ok "decide" =>
    match req.getObjValAs? Facts "facts" with
    | .ok facts => decide id facts
    | .error e => return failure id s!"facts: {e}"
  | .ok "swap" =>
    match ← Swap.Host.handle req with
    | .ok verdict => return reply id [("ok", toJson true), ("swap", verdict)]
    | .error e => return failure id e
  | .ok op => return failure id s!"unknown op: {op}"
  | .error e => return failure id e

/-- Never throws: every failure becomes an `ok: false` reply. -/
def handle (req : String) : IO String := do
  match Json.parse req with
  | .error e => return failure Json.null s!"request: {e}"
  | .ok j =>
    let id := (j.getObjVal? "id").toOption.getD Json.null
    try dispatch id j catch e => return failure id (toString e)

@[export policy_handle]
def handleExport (req : String) : IO String := handle req

def ready : String :=
  (Json.mkObj [("ok", toJson true), ("ready", toJson true), ("template", toJson Policy.name)]).compress

end PolicyHost
