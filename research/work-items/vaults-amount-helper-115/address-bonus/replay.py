"""Join the base evaluator to the third-index and factor evaluator."""
import contextlib
import hashlib
import io
import itertools
from pathlib import Path
import runpy
import subprocess
import tempfile

import vault_amount_helper115 as v
import vault_base_conversion115 as inner

here = Path(__file__).resolve().parent
print("RE-010 #3925", v.SHA256)
with contextlib.redirect_stdout(io.StringIO()) as prior:
    total = runpy.run_path(str(here.parents[1] / "RE-001-node115-vault-weight-update/extra-total/replay.py"))
print(*prior.getvalue().splitlines()[-2:], sep="\n")
converter = inner.Harness(inner.load_image())


class Joined(total["Joined"]):
    def on_base(self, m):
        super().on_base(m)
        r = m.regs
        ptr = r[v.RSI]
        rows = [] if ptr == v.DEFAULT1 else [(10001, inner.row_value(1, 3, 17, -2))]
        c = inner.Case("selected", "deque", rows, [3, 5], start=m.memory.read(ptr, 8),
                       flag=r[v.RDX], mode=r[v.RCX], capb=r[v.R8] & 255, cap=4, head=3)
        raw, events = converter.run(c)
        assert raw[0] == "ok"
        self.acc = (*inner.signed_view(raw)[1:], sum(loc != inner.LOC_UNSIGNED for _, loc in events),
                    sum(loc == inner.LOC_UNSIGNED for _, loc in events))
        for i, word in enumerate(raw[1:]):
            m.memory.write(r[v.RDI]+8*i, 8, word)


def compare(h, c, params):
    h.params = params
    h.machine.seen.clear()
    result, log = h.run(c)
    assert result[0] == "ret"
    events = "-" + "".join({v.LOC_SUM:"U", v.LOC_TOTAL:"S"}[e[1]] for e in log if e[0] == "overflow")
    return " ".join(map(str, (v.signed(result[1]), events, *h.acc)))


def builds(inputs, expected):
    for profile in ["debug", "release"]:
        lib = Path("work/vault") / profile
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "probe"
            subprocess.run(["rustc", "--edition=2021", here/"probe.rs", "-L", f"dependency={lib}/deps",
                            "--extern", f"vaults={lib}/libvaults.rlib", "-o", exe], check=True)
            out = subprocess.check_output([exe], text=True, input="".join(inputs))
            for row, got, want in zip(inputs, out.splitlines(), expected, strict=True):
                assert got == want, (row, got, want)
            print(profile, len(expected), "matches", hashlib.sha256(out.encode()).hexdigest())


if __name__ == "__main__":
    image = v.load_image()
    h = Joined(image)
    mutants = [Joined(image, {pc: val}) for pc, val in [(0x3694a3f, 0x50), (0x44a9691, 0x74)]]
    changes = [0, 0]
    inputs, expected = [], []
    high, top, scale = 2**63-1, 2**64-1, 10**14
    cases = [(1, scale, 0, 99), (1, scale-1, 0, 99), (top, top, 0, 99),
             (top, scale, high, 1), (101, scale, high+1, 0), (99, scale, 0, top)]
    for mode, a, b, flags, (x, y, cell, held) in itertools.product(
            range(4), range(4), range(4), range(4), cases):
        params = mode, a, b, x, y
        default = v.Store("tree", root=v.Tree([0], [199]))
        balance = v.Store("none") if flags & 2 else v.Store("tree", root=v.Tree([0], [held]))
        c = v.Case("full", bytes(range(20)), None if flags & 1 else cell, 42, 0,
                   balance, default, 0, v.Store("tree"), 0, 0, 0)
        inputs.append(" ".join(map(str, (*params, cell, held, flags)))+"\n")
        expected.append(compare(h, c, params))
        if v.EXTRA in h.machine.seen:
            for i, mutant in enumerate(mutants):
                changes[i] += compare(mutant, c, params) != expected[-1]
        if len(inputs) <= 6:
            print(inputs[-1].strip(), "=>", expected[-1])
    print("changed", changes)
    assert min(changes) > 0
    builds(inputs, expected)
