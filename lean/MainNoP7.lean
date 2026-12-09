/-
  MainNoP7.lean
  Compile-time `P7`-excluded CLI entrypoint for `obliterate-lean` when built with
  `lake -R -K excludeP7=true build`.
-/
import Obliterate.ManifestNoP7

def main (args : List String) : IO UInt32 :=
  Obliterate.runNoP7Cli args
