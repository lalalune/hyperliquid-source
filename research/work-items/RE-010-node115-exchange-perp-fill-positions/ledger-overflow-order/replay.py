"""Compare accepted #115 fills including ordered ledger diagnostics."""
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import verify as v

out = Path("work/m3919")
out.mkdir(parents=True, exist_ok=True)
sites = {0x420709b: "Size", 0x42070d0: "Size", 0x44729a7: "Notional"}


class Ledger(v.Replay):
    def step(self, row):
        if row.va in sites:
            self.trace.append(row.va)
        return super().step(row)

    def observe(self, fixture):
        self.trace = []
        state = self.settle(fixture)
        assert state != "-"
        return state + " " + ",".join(sites[a] for a in self.trace)


image = v.p.load()
v.bindings(image)
print("RE-010", v.TARGET, "report slot", hex(image.relative()[0x64e4ea8]))
for addr in (0x4206f70, 0x42020f0, 0x42040f0, 0x4472010, v.MAIN):
    start, end = image.exact_fde(addr)
    print(hex(start), hex(end), v.digest(v.blob(image, start, end-start)))
for a, b in [(0x4206ff2, 0x4207031), (0x4207075, 0x42070df),
             (0x44725ba, 0x4472616), (0x4472983, 0x44729b5)]:
    print(hex(a), v.blob(image, a, b-a).hex())

hi, lo = v.LIMIT-1, -v.LIMIT
fixtures = []
for side, lots in [(0, 100), (1, 100), (0, 20), (1, 20)]:
    for size, oi in [(800, 0), (hi, hi), (lo, lo), (lo+19, lo+999999),
                     (lo+20, lo+1000000), (hi-200, hi-10000000),
                     (hi-199, hi-9999999), (hi, lo), (lo, hi)]:
        fixtures.append(v.Fixture(side=side, lots=lots, absolute=size, notional=oi))
fixtures.extend(v.Fixture(asset=10000, scale=1, absolute=s, notional=o) for s, o in [(hi,hi), (lo,lo), (800,hi)])
cpu = Ledger(image)
expected = []
seen = {}
for i, f in enumerate(fixtures):
    expected.append(cpu.observe(f))
    for va in cpu.trace:
        seen.setdefault(va, i)
    print(i, *(hex(a) for a in cpu.trace), expected[-1].split()[7:9])
assert seen.keys() == sites.keys()
for va, branch in zip(sites, (0x420700e, 0x420702c, 0x447260e)):
    i = seen[va]
    opcode = 0x80 if va == 0x44729a7 else 0x70
    assert v.blob(image, branch, 1)[0] == opcode
    mutant = Ledger(image, {branch: opcode+1})
    assert mutant.observe(fixtures[i]) != expected[i]
    print("detected inverted overflow branch", hex(branch), i)

source = (here.parent / "compare.rs").read_text()
# Adapt the historical fixture constructor to the current exchange API.
assert all(f.supplied == 0 for f in fixtures)
source = source[:source.index("let out = if supplied")] + """
        assert_eq!(supplied, 0);
        let out = ex.prepare_perp_match(&entry, &maker, remaining as u64, fees, time)
""" + source[source.index("        .unwrap();", source.index("ex.prepare_perp_match")):]
for old, new in [
    ("    perp_match_size::{MakerStatus, MatchSize},", ""),
    ("reset_recent_oi_bucket_guard: vec![]", "reset_recent_oi_bucket_guard: Default::default()"),
    ("assets_at_open_interest_cap: vec![]", "assets_at_open_interest_cap: Default::default()"),
    ("daily_px_range: 0", "daily_px_range: 1.try_into().unwrap()"),
    ("pending: PerpBookOrder {", "pending: PerpBookOrder { builder: None,"),
    ("let maker = OrderRecord {", "let maker = OrderRecord { builder: None, tif: Some(Tif::Gtc),"),
]:
    assert source.count(old) == 1
    source = source.replace(old, new)
line = 'println!("{}", row.join(" "));'
assert source.count(line) == 1
(out / "compare.rs").write_text(source.replace(line, """
    let reports = result.reports.iter().map(|r| format!("{r:?}")).collect::<Vec<_>>();
    println!("{} {}", row.join(" "), reports.join(","));
"""))
lib = out / "build/debug"
subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--extern",
                f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                out/"compare.rs", "-o", out/"compare"], check=True)
inputs = "".join(f.line()+"\n" for f in fixtures).encode()
actual = subprocess.check_output([out/"compare"], input=inputs)
target = "".join(s+"\n" for s in expected).encode()
(out/"target.txt").write_bytes(target)
(out/"rust.txt").write_bytes(actual)
print("inputs", v.digest(inputs), "target", v.digest(target), "Rust", v.digest(actual))
diff = [i for i, (a,b) in enumerate(zip(actual.decode().splitlines(), expected, strict=True)) if a!=b]
print("mismatch", len(diff), "of", len(expected), diff)
if diff:
    print("first target", expected[diff[0]])
    print("first Rust", actual.decode().splitlines()[diff[0]].rstrip())
    sys.exit(1)
