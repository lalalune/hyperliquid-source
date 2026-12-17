"""Feed actual synthetic target payload words to the vault store adapter."""
from collections import Counter
from pathlib import Path
import hashlib
import subprocess
import tempfile
import vault_base_conversion115 as v


class Records(v.Harness):
    def put_row(self, at, row):
        super().put_row(at, row)
        self.payloads[row] = [self.machine.memory.read(at+i*8, 8) for i in range(8)]

    def on_bounds(self, m):
        self.bounds = m.regs[v.RDI], m.regs[v.RSI]
        super().on_bounds(m)

    def expect_case(self, c):
        self.payloads = {}
        try:
            result, events = self.run(c)
        except v.Halt as err:
            assert str(err).startswith("division by zero at"), err
            return "div0"
        if result[0] == "panic":
            return "bounds %d %d" % self.bounds if result[1] == "bounds" else result[1]
        n = sum(loc == v.LOC_UNSIGNED for _, loc in events)
        return " ".join(map(str, (*v.signed_view(result), len(events)-n, n)))


print("RE-010 #3925 #115", v.SHA256)
h = Records(v.load_image())
counts = Counter()
inputs, expected, corrupted = [], [], []
for c in [*v.named_cases(), *v.random_cases(1024)]:
    c.mode = c.flag = 1
    want = h.expect_case(c)
    expected.append(want)
    counts[c.store, want.split()[0]] += 1
    counts["wrapped"] += int(c.store == "deque" and c.head+len(c.items) > c.cap)
    counts["internal"] += int(c.store == "btree" and c.height > 0)
    fields = [c.start & v.U64, int(c.store == "btree"), len(c.rows), *c.rows, len(c.items)]
    for key, row in c.items:
        fields.extend([key, *h.payloads[row]])
    inputs.append(" ".join(map(str, fields)))
    if c.items:
        fields[5+len(c.rows)] ^= 1 << 32
    corrupted.append(" ".join(map(str, fields)))
    if len(inputs) <= 6:
        print(len(inputs), want)
print(counts)
for profile in ("debug", "release"):
    lib = Path("work/vault") / profile
    with tempfile.TemporaryDirectory() as tmp:
        exe = Path(tmp) / "probe"
        subprocess.run(["rustc", "--edition=2021", Path(__file__).with_name("probe.rs"),
                        "--extern", f"vaults={lib}/libvaults.rlib", "-L", f"dependency={lib}/deps",
                        "-o", exe], check=True)
        def run(rows):
            return subprocess.check_output([exe], text=True, input="\n".join(rows)+"\n")
        output = run(inputs)
        for i, (a, b) in enumerate(zip(expected, output.splitlines(), strict=True)):
            assert a == b, (i, a, b, inputs[i])
        changed = sum(a != b for a, b in zip(expected, run(corrupted).splitlines(), strict=True))
        assert changed > 0
        print(profile, len(expected), "matches", hashlib.sha256(output.encode()).hexdigest(),
              "first divisor bit changes", changed)
