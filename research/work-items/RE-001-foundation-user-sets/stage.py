"""Use the same set and map types with rmp-serde as in the JSON comparison."""
from pathlib import Path
import subprocess
import sys

h = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-kind-json/stage.py", h],
               check=True)
lib = h / "l/src/lib.rs"
text = lib.read_text()
anchor = "    use_it::<L1Map<User, Kinds>>(b);"
if not (text.count(anchor) == 1):
    raise AssertionError()
lib.write_text(text.replace(anchor, anchor + """
    drop(std::hint::black_box(rmp_serde::from_slice::<L1Map<User, Kinds>>(b)));
    drop(std::hint::black_box(rmp_serde::from_slice::<Kinds>(b)));"""))
