"""Stage nested user map readers in the existing offline JSON harness."""
from pathlib import Path
import subprocess
import sys

root = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-map-json/stage.py",
                root], check=True)
p = root / "l/src/lib.rs"
s = p.read_text()
mark = "#[inline(never)]\npub fn exercise_all(b: &[u8]) {"
if not (s.count(mark) == 1):
    raise AssertionError()
model = Path("research/work-items/RE-008-alt-pair-contexts/harness/l/src/pairs.rs").read_text()
kind = model[model.index("#[derive"):model.index("/// One quoted price")]
p.write_text(s.replace(mark, kind + """
type Kinds = std::collections::BTreeSet<AbstractionKind>;
type Balances = L1Map<Token, Wei>;
const _: () = {
    assert!(std::mem::size_of::<AbstractionKind>() == 16);
    assert!(std::mem::size_of::<(User, Kinds)>() == 48);
    assert!(std::mem::size_of::<(User, Balances)>() == 56);
};
""" + mark + """
    use_it::<L1Map<User, Kinds>>(b);
    use_it::<L1Map<User, Balances>>(b);
    use_it::<Vec<(User, Kinds)>>(b);
    use_it::<Vec<(User, Balances)>>(b);
    walk::<User, Kinds>(std::hint::black_box(Default::default()));
    walk::<User, Balances>(std::hint::black_box(Default::default()));
    walk::<Token, Wei>(std::hint::black_box(Default::default()));
    walk_set::<AbstractionKind>(std::hint::black_box(Default::default()));"""))
