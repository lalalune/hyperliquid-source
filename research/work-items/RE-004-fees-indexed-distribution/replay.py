"""Compare a native Rust fixture with static interpretation of authenticated instructions."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import fees_credit_distribution_115 as target

WORK = ROOT / "work/fees-distribution"
FIELDS = [("L", i) for i in (0, 8, 24, 32, 40)] + [("S", 0)]
HOOKS = {target.LOC_ADD: "UnsignedAdd", target.LOC_EXT: "UnsignedAdd", target.LOC_SUB: "UnsignedSub"}


def vectors():
    for group, s in target.all_vectors():
        yield group, s, True
    # Repeat the cutoff, saturation and aliasing paths with absent cells.
    for group, s in target.all_vectors():
        if group in ("ledger", "random", "sweep", "dist"):
            zeros = { (k, uid, s["key"], off): 0 for uid in range(10) for k, off in FIELDS }
            yield "empty_" + group, dict(s, init=tuple(zeros.items()), known=frozenset()), False


def case(s, preload, got):
    key = s["key"]
    args = [key, s["user"], ("dist", "credit", "ext").index(s["fn"]), s["amt"],
            s["flag"], s["addr1"], int(not s["cap_none"]), s["sec"], s["addr2"],
            s["gross"], s["rebate"], s["prot"], len(s["elems"])]
    for row in s["elems"]:
        args.extend(row)
    args.append(int(preload))
    init = dict(s["init"])
    seen = {(k, uid) for k, uid, _, _ in got["cells"]}
    counts = [10, 10] if preload else [sum(k == kind for k, _ in seen) for kind in "LS"]
    expected = counts.copy()
    for uid in range(10):
        for kind, off in FIELDS:
            ident = (kind, uid, key, off)
            initial = init.get(ident, target.default_init(*ident))
            if preload:
                args.append(initial)
            if off == 0:
                expected.append(int(preload or (kind, uid) in seen))
            expected.append(got["cells"].get(ident, initial))
    return " ".join(map(str, args)), " ".join(map(str, expected)), [HOOKS[h] for h in got["hooks"]]


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print(target.check_digest(image))
    img = target.Image(image)
    insns = target.decode_all(img, target.Fdes(img))
    groups, calls = Counter(), Counter()
    inputs, outputs, hooks = [], [], []
    for group, s, preload in vectors():
        got = target.evaluate(img, insns, s)
        assert got["status"] == "ok" and not got["bad"], (s, got["bad"])
        row, result, events = case(s, preload, got)
        inputs.append(row)
        outputs.append(result)
        hooks.append(events)
        groups[group] += 1
        calls[s["fn"]] += 1
    raw = ("\n".join(inputs) + "\n").encode()
    print("groups", sorted(groups.items()), "calls", sorted(calls.items()))
    run = subprocess.run([WORK / "fixtures"], input=raw, capture_output=True)
    if run.returncode:
        raise ValueError(run.stderr[-500:])
    actual = []
    for line in run.stderr.decode().splitlines():
        if line == f"case {len(actual)}":
            actual.append([])
        else:
            assert line.startswith("fee ") and " overflow at " in line, line
            actual[-1].append(line.split()[1])
    for i, (a, b, h, g) in enumerate(zip(outputs, run.stdout.decode().splitlines(), hooks, actual, strict=True)):
        assert (a, h) == (b, g), (i, inputs[i], a, b, h, g)
    print("passed", len(outputs), "cases, ordered overflow reports", sum(map(len, hooks)))
    # Change only the cutoff constant used by the interpreter. A small total
    # makes the first disallowed row affordable after truncation.
    import struct
    patch = {0x4590b8 + i: byte for i, byte in enumerate(struct.pack("<d", 1.02))}
    corrupted = target.Image(image, patch)
    altered = target.decode_all(corrupted, target.Fdes(corrupted))
    sample = target.scenario(sec=7, cap_none=False, elems=((101001, 3),))
    baseline = case(sample, True, target.evaluate(img, insns, sample))
    negative = case(sample, True, target.evaluate(corrupted, altered, sample))
    probe = subprocess.run([WORK / "fixtures"], input=baseline[0] + "\n", text=True,
                           capture_output=True, check=True).stdout.strip()
    assert probe == baseline[1] and probe != negative[1]
    print("cutoff mutation rejected at numerator 101001, total 7")
    print("input", sha256(raw).hexdigest(), "output", sha256(run.stdout).hexdigest())
    print("events", sha256(repr(actual).encode()).hexdigest())


if __name__ == "__main__":
    main()
