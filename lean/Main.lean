import PolicyHost

/-! `--mode process`: one JSON request per stdin line, one JSON reply per stdout line. -/

partial def serve (stdin stdout : IO.FS.Stream) : IO Unit := do
  let line ← stdin.getLine
  -- An empty read means end of input.
  if line.isEmpty then return
  stdout.putStrLn (← PolicyHost.handle line)
  stdout.flush
  serve stdin stdout

def main : IO UInt32 := do
  let stdout ← IO.getStdout
  stdout.putStrLn PolicyHost.ready
  stdout.flush
  serve (← IO.getStdin) stdout
  return 0
