"""Exercise the five ValueState specializations over the existing locked harness."""
from pathlib import Path
import shutil
import sys

h = Path(sys.argv[1])
shutil.copytree('research/work-items/RE-008-alt-vote-trackers/harness', h)
lib = h / 'l/src/lib.rs'
s = lib.read_text()
entry = 'pub fn exercise_all(b: &[u8]) {'
if not (s.count(entry) == 1):
    raise AssertionError()
lib.write_text(s.replace(entry, entry + '''
    use_it::<ValueState<Validator, CValidator, Signature>>(b);
    use_it::<ValueState<Validator, Address, ()>>(b);
    walk::<Validator, Signature>(std::hint::black_box(Default::default()));
    walk::<Validator, ()>(std::hint::black_box(Default::default()));
    walk::<Address, ()>(std::hint::black_box(Default::default()));
    walk::<CValidator, Signature>(std::hint::black_box(Default::default()));
'''))
