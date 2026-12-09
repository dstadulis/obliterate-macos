import Lake
open Lake DSL

package «obliterate»

@[default_target]
lean_lib «Obliterate»

def isExcludeP7 : Bool :=
  match get_config? excludeP7 with
  | some "true" | some "1" | some "yes" | some "on" => true
  | _ => false

@[default_target]
lean_exe «obliterate-lean» where
  root := if isExcludeP7 then `MainNoP7 else `Main

@[default_target]
lean_exe «obliterate-lean-no-p7» where
  root := `MainNoP7Standalone
