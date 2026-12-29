"""Compare both mapped lookups, three lazy states, conversion stops and settlement."""
from collections import Counter
from pathlib import Path
import runpy
import vault_amount_helper115 as v
import vault_base_conversion115 as inner

here = Path(__file__).resolve().parent
prior = runpy.run_path(str(here.parent/"indexed-amount/replay.py"))
builds = prior["builds"]
builds.__globals__["here"] = here
converter = inner.Harness(inner.load_image())


class Stop(Exception):
    pass


class Packed(prior["Indexed"]):
    def initialize(self, m):
        if m.regs[v.RDI] in (v.FLAG1, v.FLAG2):
            self.on_init(m)
        else:
            super().initialize(m)

    def on_base(self, m):
        v.Harness.on_base(self, m)
        r = m.regs
        ptr = r[v.RSI]
        scenario = self.scenario
        rows = [] if ptr == v.DEFAULT1 else [
            (0, inner.row_value(0, 1, 0, 4)),
            (10002 if scenario == 1 else 10001,
             inner.row_value(1, 0 if scenario == 3 else 3, 17, -2))]
        case = inner.Case("packed", "deque" if self.case.key[0] & 1 else "btree",
                          rows, [3, 1 << 63 if scenario == 2 else 5],
                          start=m.memory.read(ptr, 8), flag=r[v.RDX],
                          mode=r[v.RCX], capb=r[v.R8] & 255, cap=4, head=3)
        try:
            raw, events = converter.run(case)
        except inner.Halt as e:
            assert str(e).startswith("division by zero at")
            raise Stop("DivideByZeroHalt")
        if raw[0] == "panic":
            if raw[1] == "bounds":
                regs = converter.machine.regs
                raise Stop("IndexOutOfBounds { index: %d, len: %d }" %
                           (regs[inner.RDI], regs[inner.RSI]))
            assert raw[1] == "unwrap"
            raise Stop("UnwrapPanic")
        n = sum(loc == inner.LOC_UNSIGNED for _, loc in events)
        self.acc = (*inner.signed_view(raw)[1:], len(events)-n, n)
        for i, word in enumerate(raw[1:]):
            m.memory.write(r[v.RDI]+8*i, 8, word)

    def observe_case(self, c, params):
        try:
            result = self.result(c, params)
        except Stop as e:
            result = str(e)
        calls = [e for e in self.log if e[0] in ("init", "once", "base")]
        assert calls[0] == ("init", v.FLAG1) and calls[1][0] == "base"
        if v.MAP2 in self.machine.seen:
            assert calls[2:] == [("init", v.FLAG2), ("once",)]
            return "111 " + result
        assert len(calls) == 2
        return "100 " + result


h = Packed(prior["image"])
counts = Counter()
inputs, expected = [], []
for salt in range(8):
    for size in (0, 1, 4, 8):
        for flags in range(4):
            for scenario in range(4):
                base = [7, 2**63-1, 2**63, 0][salt % 4]
                held = (2**64-1 if salt & 2 else 701)
                params = salt % 4, 2, 0, 101, 10**14
                hit = size and not flags & 1
                balance = v.Store("deque", [(0, held)], 1, 0)
                c = v.Case("packed", bytes(range(salt, salt+20)), base if hit else None,
                           0, 3, balance if size and not flags & 2 else v.Store("none"),
                           v.Store("deque"), 3, v.Store("tree"), 0, 0, 0, (size, 0), (size, 0))
                h.scenario = scenario
                want = h.observe_case(c, params)
                counts[want.split()[1] if want.startswith("100") else "return"] += 1
                if salt == 0 and size == 4 and flags == 0:
                    print(scenario, want, h.log)
                inputs.append(" ".join(map(str, (*params, base, held, salt, scenario, *h.inputs)))+"\n")
                expected.append(want)
print(counts)
builds(inputs, expected)

# A premature held lookup must be visible even if the failure class agrees.
import subprocess
import tempfile
with tempfile.TemporaryDirectory() as tmp:
    source = Path(tmp)/"early.rs"
    exe = Path(tmp)/"early"
    source.write_text((here/"probe.rs").read_text(encoding="utf-8").replace(
        "let result = packed_amount", "amounts.held.lookup(&key); let result = packed_amount"), encoding="utf-8")
    subprocess.run(["rustc", "--edition=2021", source, "-L", "dependency=work/vault/release/deps",
                    "--extern", "vaults=work/vault/release/libvaults.rlib", "-o", exe], check=True)
    out = subprocess.check_output([exe], text=True, input="".join(inputs)).splitlines()
    changed = [(a, b) for a, b in zip(expected, out, strict=True) if a != b]
    assert len(changed) == 144 and all(a.startswith("100 ") and b == "110 "+a[4:] for a, b in changed)
    print("early held lookup", len(changed), "state mismatches", changed[0])
