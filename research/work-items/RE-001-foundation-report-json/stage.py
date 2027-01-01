"""Stage the validator report and a second vector context for each order map."""
from pathlib import Path
import subprocess
import sys

if len(sys.argv) != 2:
    print(f"usage: {sys.argv[0]} <arg1>", file=sys.stderr)
    raise SystemExit(2)

root = Path(sys.argv[1])
subprocess.run([sys.executable, "-B", "research/work-items/RE-001-foundation-map-json/stage.py",
                root], check=True)
model = Path("research/work-items/RE-002-node115-serde-family-b/harness/l/src/misc.rs")
kind, = [s for s in model.read_text().splitlines() if "pub struct PublisherVisorVersionReport" in s]
p = root / "l/src/lib.rs"
s = p.read_text()
mark = "#[inline(never)]\npub fn exercise_all(b: &[u8]) {"
assert s.count(mark) == 1
p.write_text(s.replace(mark, kind + """
type Report = PublisherVisorVersionReport;
type Pending = book::UntriggeredOrder<book::PerpMarket>;
type State = book::BookUserState<book::PerpMarket>;
const _: () = {
    assert!(std::mem::size_of::<(CValidator, Report)>() == 56);
    assert!(std::mem::size_of::<(Oid, Pending)>() == 224);
    assert!(std::mem::size_of::<(User, State)>() == 136);
};
""" + mark + """
    use_it::<L1Map<CValidator, Report>>(b);
    use_it::<Vec<(CValidator, Report)>>(b);
    use_it::<Vec<(Oid, Pending)>>(b);
    use_it::<Vec<(User, State)>>(b);
    walk::<CValidator, Report>(std::hint::black_box(Default::default()));
    walk::<Oid, Pending>(std::hint::black_box(Default::default()));
    walk::<User, State>(std::hint::black_box(Default::default()));"""))
book = root / "l/src/book.rs"
s = book.read_text()
needle = 'alias = "sz", default)] pub sz: M::Sz'
assert s.count(needle) == 1
book.write_text(s.replace(needle, 'alias = "sz", default)] pub sz: Option<M::Sz>'))
