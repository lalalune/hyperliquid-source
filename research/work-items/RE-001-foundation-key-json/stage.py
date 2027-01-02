"""Stage the two vote records with a layout-only order for the action key."""
from pathlib import Path
import subprocess
import sys

h = Path(sys.argv[1])
subprocess.run([sys.executable, "research/work-items/RE-001-foundation-value-json/stage.py", h], check=True)
p = h / "l/src/lib.rs"
text = p.read_text()
s = Path("research/work-items/RE-008-node115-vendored-p02-decoders/harness/l/src/rows.rs").read_text()
order = s[s.index("/// The order"):s.index("any_order!(")] + "any_order!(votes::VoteGlobalAction);\n"
mark = "    use_it::<ValueState<Validator, Address, ()>>(b);"
if not (text.count(mark) == 1):
    raise AssertionError()
text = text.replace(mark, mark + """
    use_it::<VoteTrackerInner<HardQuorum, Hash32, votes::VoteGlobalAction, Validator, Address, ()>>(b);""")
entry = "pub fn exercise_all(b: &[u8]) {"
if not (text.count(entry) == 1):
    raise AssertionError()
if "--control" not in sys.argv:
    text = text.replace(entry, entry + """
    type Iter = std::collections::btree_map::IntoIter<votes::VoteGlobalAction, ValueState<Validator, Address, ()>>;
    std::hint::black_box(std::ptr::drop_in_place::<Iter> as unsafe fn(*mut Iter));""")
p.write_text(text + "\n" + order + "const _: () = assert!(std::mem::size_of::<votes::VoteGlobalAction>() == 240);\n")
