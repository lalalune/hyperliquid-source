"""Offline #115 instruction evaluation against the actual Rust exchange crate."""
from collections import Counter
from hashlib import sha256
from itertools import chain
from pathlib import Path
import argparse
import json
import random
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
sys.path.insert(0, str(ROOT / "tools"))
import action_wire_nonce_admission_115 as nonce
import bole_index_writer_115 as writer
import bole_rate115 as rate
from periodic import guards, distribution
from ending import ending
from anchors import anchors, controls
from stake import cooldown, stake
from maintenance import maintenance, oracle

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
READS = {
    "scaled": 0x369ff10, "equity": 0x36a0040, "delta": 0x36a0fe0,
    "bps": 0x36a08b0, "float": 0x36a09f0, "rate_bps": 0x36a0b30, "rate_float": 0x36a0d80,
}


def require(condition, label):
    if not condition:
        raise ValueError(label)


def fields(*args):
    return " ".join(map(str, args))


def nonces(image):
    machine = nonce.Machine(image)
    for i, (entry, _) in enumerate(nonce.FRONT_STARTS):
        layout = nonce.front_layout(image, entry)
        for addr, case, key, first, second in nonce.front_cases(image, 1500, 121 + i):
            tag_words, ring, _, c1, c2, lookups, _ = nonce.run_front(
                machine, entry, layout, addr, case, key, first, second)
            require(lookups == [(nonce.CTX + layout[2], key)], "map address/key")
            count = {0x1a2: 1, 0xcd: 2, 0xcb: 3, 0xcc: 3}[tag_words[0]]
            yield (fields("nonce", addr.hex(), first, second, *case[5:8], case[3], *case[0]),
                   fields(*tag_words[:count], c1, c2, *ring))


def accruals(image):
    harness = writer.Harness(image)
    for case in chain(writer.hand_cases(), writer.calendar_cases(), writer.generated_cases(10200)):
        row = case["row"]
        harness.machine.memory.reset()
        harness.put_row(writer.BUMP, row)
        before = harness.machine.memory.bytes_at(writer.BUMP, 0xb0)
        harness.run(case)
        after = harness.machine.memory.bytes_at(writer.BUMP, 0xb0)
        changed = int(after[0xa0:0xac] != before[0xa0:0xac])
        require(all(loc == 0x6487460 for loc in harness.logs), "saturation location")
        yield fields("accrue", before.hex(), *case["time"], case["keep"]), fields(
            after.hex(), changed, len(harness.logs))


def reads(image):
    # Reuse the captured-instruction decoder with only division and reporting
    # contracted. Collect return bits directly, without consulting spec_run.
    harness = rate.Harness(image)
    machine = harness.machine
    mem = machine.memory
    mem.statics[writer.SLOT_LOG] = writer.OVERFLOW_LOG
    def report(m):
        require(m.regs[rate.RSI] == 0x6487478, "equity saturation location")
    machine.slots[writer.OVERFLOW_LOG] = report
    rng = random.Random(115)
    edges = [0, 1, rate.E14 - 1, rate.E14, rate.E14 + 1, 1 << 63, (1 << 64) - 1]
    # Each group of four named/grid cases differs only in the requested entry.
    seen = set()
    for case in chain(rate.named_cases(), rate.grid_cases(), rate.vector_cases(2000)):
        if case.faults or case.name in seen:
            continue
        seen.add(case.name)
        harness.fresh(case)
        for at in [0x18, 0x20, 0x28]:
            mem.write(rate.REC + at, 8, rng.choice(edges + [rng.getrandbits(64)]))
        before = mem.bytes_at(rate.REC, 0xb0)
        for op, entry in READS.items():
            for borrow in ([0, 1] if op == "delta" else [None]):
                extra = () if borrow is None else (borrow, rng.choice(edges + [rng.getrandbits(64)]))
                args = {rate.RDI: rate.OUT, rate.RSI: rate.REC}
                if extra:
                    args.update({rate.RDX: extra[0], rate.RCX: extra[1]})
                if op.startswith("rate_"):
                    args = {rate.RDI: rate.REC}
                mem.put_bytes(rate.OUT, bytes([0xa5]) * rate.OUT_SIZE)
                value = machine.run(entry, args)
                require(mem.bytes_at(rate.REC, 0xb0) == before, "read changed reserve")
                if op == "rate_float":
                    value = machine.xmm[0] & rate.MASK[8]
                elif op != "rate_bps":
                    require(value == rate.OUT, "wrong result pointer")
                    tag = mem.read(rate.OUT, 1)
                    require(tag in (0, 1), "missing result tag")
                    value = ("E%d" % mem.read(rate.OUT + 1, 1) if tag else mem.read(rate.OUT + 8, 8))
                yield fields(op, before.hex(), *extra), str(value)


def build():
    target = WORK / "build"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", target],
                   cwd=ROOT, check=True)
    lib = target / "release"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                    HERE / "compare.rs", "--extern", f"exchange={lib}/libexchange.rlib",
                    "-L", f"dependency={lib}/deps", "-o", WORK / "compare"], cwd=ROOT, check=True)


def compare(image, name, cases, samples):
    paths = [WORK / f"{name}.{kind}" for kind in ("input", "target", "rust")]
    with paths[0].open("w") as src, paths[1].open("w") as expected:
        for line, answer in cases(image):
            print(line, file=src)
            print(answer, file=expected)
    with paths[0].open() as src, paths[2].open("w") as actual:
        subprocess.run([WORK / "compare"], stdin=src, stdout=actual, check=True)
    counts, errors = Counter(), Counter()
    with paths[0].open() as src, paths[1].open() as expected, paths[2].open() as actual:
        for i, (line, want, got) in enumerate(zip(src, expected, actual, strict=True), 1):
            op = line.split()[0]
            if not counts[op] or (name == "ending" and i == 6):
                samples.append("\t".join((name, str(i), line.strip(), want.strip(), got.strip())))
            counts[op] += 1
            if want != got:
                errors[op] += 1
                if errors[op] <= 2:
                    print(f"{name}:{i} {op} expected {want.strip()} got {got.strip()}", file=sys.stderr)
    print(name, counts, "mismatches", dict(errors), flush=True)
    require(counts and not errors, f"{name} differential mismatch")
    return {"cases": counts, "mismatches": sum(errors.values()),
            "sha256": {p.name: sha256(p.read_bytes()).hexdigest() for p in paths}}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true", help="refresh this packet's three trace records")
    args = parser.parse_args()
    WORK.mkdir(parents=True, exist_ok=True)
    image = rate.load_image(expected=TARGET)
    evidence = anchors(image, TARGET)
    build()
    results = {"target": TARGET, "controls": controls(image)}
    samples = ["suite\tline\tinput\tinterpreted\trust"]
    total = 0
    for suite in (maintenance, oracle, stake, cooldown, ending, guards, distribution, reads, accruals, nonces):
        result = compare(image, suite.__name__, suite, samples)
        results[suite.__name__] = result
        total += sum(result["cases"].values())
    results["comparisons"] = total
    for name, payload in (("anchors.json", json.dumps(evidence, indent=2)),
                          ("results.json", json.dumps(results, indent=2)),
                          ("samples.tsv", "\n".join(samples))):
        (WORK / name).write_text(payload + "\n")
        if args.save:
            (HERE / name).write_bytes((WORK / name).read_bytes())
        require((HERE / name).read_bytes() == (WORK / name).read_bytes(), f"{name} changed")
    print(f"{total} cases, zero mismatches, nine byte mutations detected")


if __name__ == "__main__":
    main()
