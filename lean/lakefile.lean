import Lake
open System Lake DSL

/-! Fixed build project: copied by the CLI, with the chosen template as `Policy.lean`, into a
cache directory and built there (process and dylib targets). -/

/-- The toolchain's shared Lean libraries, found next to the running `lake`. -/
def toolchainLibDir : String := run_io do
  return ((← IO.appDir) / ".." / "lib" / "lean").toString

/-- `lake build -K leanLibDir=<dir>` overrides the directory. -/
def leanLibDir : String :=
  match (get_config? leanLibDir : Option String) with
  | some dir => dir
  | none => toolchainLibDir

/-- A Lake shared library leaves the Lean runtime unresolved, so link it and record where it is. -/
def pluginLinkArgs : Array String :=
  #["-L", leanLibDir, "-lInit_shared", "-lleanshared_2", "-lleanshared_1", "-lleanshared",
    s!"-Wl,-rpath,{leanLibDir}"] ++
  (if System.Platform.isOSX then
    #["-Wl,-dead_strip_dylibs", "-Wl,-install_name,@rpath/libpolicy_plugin.dylib"]
  else #[])

package policydemo

input_file policy_shim.c where
  path := "c" / "policy_shim.c"
  text := true

target policy_shim.o pkg : FilePath := do
  let srcJob ← policy_shim.c.fetch
  let oFile := pkg.buildDir / "c" / "policy_shim.o"
  let weakArgs := #["-I", (← getLeanIncludeDir).toString]
  buildO oFile srcJob weakArgs #["-fPIC", "-O2", "-Wall"] "cc" getLeanTrace

/-- `PolicyPlugin:shared` is the dylib mode's library. A module is in the library only if a root
names it or a prefix of it. -/
lean_lib PolicyPlugin where
  roots := #[`PolicyApi, `Policy, `PolicyHost, `Swap]
  libName := "policy_plugin"
  defaultFacets := #[LeanLib.sharedFacet]
  moreLinkObjs := #[policy_shim.o]
  moreLinkArgs := pluginLinkArgs

/-- `--mode process`: `lake build policy-host` gives `.lake/build/bin/policy-host`. -/
lean_exe «policy-host» where
  root := `Main
