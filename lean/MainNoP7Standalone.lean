/-
  MainNoP7Standalone.lean
  Dedicated always-available `P7`-excluded binary target (`obliterate-lean-no-p7`).
-/
import Obliterate.ManifestNoP7

def main (args : List String) : IO UInt32 :=
  Obliterate.runNoP7Cli args
