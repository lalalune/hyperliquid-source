"""Add a single JSON reader to a scratch copy of the established workspace."""
from pathlib import Path
import shutil
import sys

h = Path(sys.argv[1])
src = Path("research/work-items/RE-001-node115-state-json-readers/harness")
shutil.copytree(src, h)
manifest = h / "Cargo.toml"
manifest.write_text(manifest.read_text()
                    .replace('"../../../../src/', f'"{Path.cwd()}/src/')
                    .replace('"../../RE-001-', f'"{Path.cwd()}/research/work-items/RE-001-'))
lib = h / "l/src/lib.rs"
s = lib.read_text()
mark = '    use_it::<ValueState<Validator, CValidator, Signature>>(b);'
if not (s.count(mark) == 1):
    raise AssertionError()
lib.write_text(s.replace(mark, mark + '\n    use_it::<ValueState<Validator, Address, ()>>(b);'))
