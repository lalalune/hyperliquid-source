"""Specialize the JSON map harness for the uta pair."""
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-map-json/stage.py",
                root], check=True)
model = Path("research/work-items/RE-002-node115-serde-family-b/harness/l/src/misc.rs")
kind, = [s for s in model.read_text().splitlines() if "pub enum UtaKind" in s]
p = root / "l/src/lib.rs"
s = p.read_text()
mark = "#[inline(never)]\npub fn exercise_all(b: &[u8]) {"
if not (s.count(mark) == 1):
    raise AssertionError()
p.write_text(s.replace(mark, kind + """
type Assignment = (usize, UtaKind);
const _: () = {
    assert!(std::mem::size_of::<Assignment>() == 16);
    assert!(std::mem::size_of::<(User, Assignment)>() == 40);
};
""" + mark + """
    use_it::<L1Map<User, Assignment>>(b);
    use_it::<Vec<(User, Assignment)>>(b);
    walk::<User, Assignment>(std::hint::black_box(Default::default()));"""))
if "--reverse" in sys.argv:
    if not (p.read_text().count("Technical, Treasury") == 1):
        raise AssertionError()
    p.write_text(p.read_text().replace("Technical, Treasury", "Treasury, Technical"))
