"""#115 post-preparation cross cash boundaries. Only Rust runs natively."""
from pathlib import Path
import subprocess
import sys

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent))
import verify as v

out = Path("work/m3919")
image = v.p.load()
print("RE-010", v.TARGET)
for edge in v.bindings(image)["edges"]:
    if "0x44720f6" in edge or "0x448637d" in edge:
        print(edge)
for start in (v.MAIN, 0x4472010, 0x3beb980):
    a, b = image.exact_fde(start)
    print(hex(a), hex(b), v.digest(v.blob(image, a, b-a)))
for a, b in [(0x3bebbef, 0x3bebbfb), (0x3bebc43, 0x3bebc6e),
             (0x44720f6, 0x447212b), (0x44728d6, 0x4472907)]:
    print(hex(a), v.blob(image, a, b-a).hex())
assert image.relative()[0x64e4ea8] == 0x4524e40
assert image.relative()[0x64e6d20] == 0x3beb980


class Fold(v.Replay):
    pending = False

    def step(self, row):
        if row.va == v.MAIN:
            for i, cash in enumerate(self.balances):
                v.put(self.memory, v.ACCOUNT + i*0x98 + 0x48, cash)
        if row.va == 0x44720f6:
            self.pending = True
        if self.pending and row.va == 0x3bebc68:
            self.trace.append(("Accumulator", row.va))
        if row.va == 0x44720fc:
            self.pending = False
        if row.va == 0x44728f9:
            self.trace.append(("Notional", row.va))
        if row.va == 0x4472118:
            self.operands.append((self.regs[v.x.RCX], self.regs[v.x.RAX]))
        return super().step(row)

    def observe(self, pair):
        self.balances = pair
        self.trace, self.operands = [], []
        result = self.settle(fixture)
        assert result != "-" and len(self.operands) == 2
        return result + " " + ",".join(k for k, _ in self.trace)


# With maker bidding, the position payment moves both balances away from
# their respective extremes. Keep the fee and leverage fixtures constant.
fixture = v.Fixture(side=1, maker_fee=0, taker_fee=0)
hi, lo = v.LIMIT-1, -v.LIMIT
pairs = [(hi-a, lo+b) for a in (0, 999999, 1000000, 1000001)
         for b in (0, 999999, 1000000, 1099999, 1100000, 1100001)]
cpu = Fold(image)
expected = []
for i, pair in enumerate(pairs):
    expected.append(cpu.observe(pair))
    print(i, pair, cpu.operands, [hex(pc) for _, pc in cpu.trace])
for branch, opcode in [(0x3bebbf5, 0x70), (0x447211c, 0x80)]:
    assert v.blob(image, branch, 1)[0] == opcode
    mutant = Fold(image, {branch: opcode+1})
    assert mutant.observe(pairs[0]) != expected[0]
    print("detected inverted overflow branch", hex(branch))

src = (here.parent/"compare.rs").read_text(encoding="utf-8")
for old, new in [
    ("let [key,side", "let [post_maker,post_taker,key,side"),
    ("[i128;33]", "[i128;35]"),
    ("if let Some(p) = account.positions.get_mut", """account.cross_balance = [post_maker, post_taker][i] as i64;
            if let Some(p) = account.positions.get_mut"""),
    ('println!("{}", row.join(" "));', '''
        let reports = result.reports.iter().map(|r| format!("{r:?}")).collect::<Vec<_>>();
        println!("{} {}", row.join(" "), reports.join(","));''')]:
    assert src.count(old) == 1
    src = src.replace(old, new)
(out/"fold.rs").write_text(src, encoding="utf-8")
lib = out/"build/debug"
subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--extern",
                f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps",
                out/"fold.rs", "-o", out/"fold"], check=True)
inputs = "".join(f"{a} {b} {fixture.line()}\n" for a,b in pairs).encode()
actual = subprocess.check_output([out/"fold"], input=inputs)
target = "".join(s+"\n" for s in expected).encode()
(out/"fold-target.txt").write_bytes(target)
(out/"fold-rust.txt").write_bytes(actual)
print("inputs", v.digest(inputs), "target", v.digest(target), "Rust", v.digest(actual))
diff = [i for i,(a,b) in enumerate(zip(actual.decode().splitlines(), expected, strict=True)) if a != b]
print("mismatch", len(diff), "of", len(expected), diff)
if diff:
    print("first target", expected[diff[0]].rstrip())
    print("first Rust", actual.decode().splitlines()[diff[0]].rstrip())
    sys.exit(1)
assert actual == target
