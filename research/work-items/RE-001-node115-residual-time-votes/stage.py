"""Extend the locked RE-001-foundation-value-seq staging without changing any types."""
from pathlib import Path
import subprocess
import sys

staged = Path(sys.argv[1])
subprocess.run([sys.executable, 'research/work-items/RE-001-foundation-value-seq/stage.py',
                str(staged)], check=True)
lib = staged/'l/src/lib.rs'
text = lib.read_text()
entry = 'pub fn exercise_all(b: &[u8]) {'
if not (text.count(entry) == 1):
    raise AssertionError()
lib.write_text(text.replace(entry, entry+'''
    use_it::<ValueState<Address, NoVoter, Time>>(b);
    walk::<Address, Time>(std::hint::black_box(Default::default()));
    walk::<NoVoter, Time>(std::hint::black_box(Default::default()));'''))
