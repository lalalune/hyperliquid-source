"""Replay the node #115 HIP-3 stake iterator and bind a Rust ABI probe."""
import argparse
from collections import Counter
import json
from pathlib import Path
import random
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/exchange115"
OUT = WORK / "hip3-count"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time"),
                str(HERE.parent / "RE-010-node115-exchange-transitions")]
import x86_115 as x
from byte_progress import compare, digest, require
from census import object_functions
from compare import object_operands
from stake import date_from_day, year_start

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SELECT, COUNT, PAST = 0x2c58c70, 0x292deb0, 0x2c59360
CLOCK = {0x64e0f78: 0x162a9a0, 0x64e0aa0: 0x16290d0}
OWN = x.HEAP_BASE
USER, BASE, SCHEMA = OWN+0x1000, OWN+0x2000, OWN+0x20000
MAIN = 1 << 63


def blob(image, at, size):
    p = image.offset(at)
    return image.blob[p:p+size]


def build():
    lib = WORK / "build/release"
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release", "-j3",
                    "--manifest-path", "src/exchange/Cargo.toml", "--target-dir", lib.parent],
                   cwd=ROOT, check=True)
    base = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Ccodegen-units=1", "--extern", f"exchange={lib}/libexchange.rlib", "-L", f"dependency={lib}/deps"]
    for variant in ["checked", "repeat", "simple"]:
        folder = OUT / variant
        folder.mkdir(parents=True, exist_ok=True)
        flags = ["--cfg", "simple"] if variant == "simple" else []
        subprocess.run([*base, *flags, "--emit=obj,link", "--crate-type=rlib", "--crate-name", "hip_count",
                        "--out-dir", folder, HERE / "count.rs"], check=True)
        if variant != "repeat":
            subprocess.run([*base, "--extern", f"hip_count={folder}/libhip_count.rlib",
                            "-o", folder / "compare", HERE / "compare.rs"], check=True)
        obj = (folder / "hip_count.o").read_bytes()
        funcs = list(object_functions(obj))
        (code, ops), = [(body, object_operands(obj, sym)) for names, body, _ in funcs
                        for sym in names if "9hip_count5count17h" in sym]
        past, = [body for names, body, _ in funcs if any("9hip_count4past17h" in s for s in names)]
        (offset, kind, addend, label, local), = ops
        require((kind, addend) == (4, -4) and not label and local == past, "local cooldown reference")
        yield code, [dict(offset=offset, width=4, kind=kind, addend=addend)]


def bind(code, masks, target):
    require(len(code) == len(target) == 318, "extent")
    require(masks[0]["offset"] == 264 and target[263] == 0xe8, "call")
    require(COUNT+268+struct.unpack_from("<i", target, 264)[0] == PAST, "destination")
    result = compare(code, target, masks)
    require(result["relocation_qualified"], "instruction")
    return result


def identity(image):
    _, end = image.exact_fde(COUNT)
    target = blob(image, COUNT, end-COUNT)
    (code, masks), repeat, (simple, simple_masks) = build()
    require(repeat == (code, masks), "repeat")
    result = bind(code, masks, target)
    reasons = Counter()
    for i in range(len(target)):
        changed = bytearray(target)
        changed[i] ^= 1
        try:
            bind(code, masks, changed)
        except ValueError as e:
            reasons[str(e)] += 1
        else:
            raise ValueError(f"missed byte {i}")
    require(reasons == dict(call=1, destination=4, instruction=313), "mutation reasons")
    require(len(simple) == 311, "review direct saturation")
    negative = dict(source_hex=simple.hex(), relocations=simple_masks, bytes=len(simple))
    print(result, dict(reasons), "direct saturation", len(simple), flush=True)
    row = dict(start=COUNT, end=end, source_offset=0, source_body_sha256=digest(code),
               target_body_sha256=digest(target), target_hex=target.hex(), relocations=masks,
               comparison=result, cooldown=hex(PAST), controls=dict(reasons), negative=negative)
    return row, code


def cases():
    user = bytes(range(20))
    start = year_start(2024)

    def at(day, ns=500, seconds=60):
        return date_from_day(day), seconds, ns

    now = at(start+183)
    yield now, user, []
    for marker in [MAIN, 0, 1, MAIN-1, MAIN+1, 2*MAIN-1]:
        for tag in range(4):
            for ns in (499, 500, 501):
                yield at(start+183, ns), user, [(marker, user, tag, at(start))]
    for i in range(160):
        other = bytearray(user)
        other[i//8] ^= 1 << (i % 8)
        yield now, user, [(1, bytes(other), 0, at(start)), (0, user, 2, at(start))]
    lo, hi = year_start(-262143), year_start(262143)-1
    for day in [lo, year_start(-400)+59, year_start(0), year_start(1900)+58,
                year_start(2000)+59, year_start(2100)+59, hi-183, hi-182, hi]:
        for ns in (498, 499, 500):
            yield at(min(day+183, hi), ns, 86399), user, [(1, user, 1, at(day, 1000000499, 86399))]
    rng = random.Random(115292)
    for i in range(1024):
        user = rng.randbytes(20) if i % 10 else bytes(20)
        start = rng.randrange(lo+3, hi-184)
        rows = []
        for _ in range(rng.choice([1, 2, 4, 7, 12, 24, 64])):
            deployer = rng.choice([user, user, rng.randbytes(20)])
            marker = rng.choice([MAIN, 0, MAIN+1, rng.getrandbits(64)])
            rows.append((marker, deployer, rng.randrange(4), at(start+rng.randrange(-2, 3))))
        yield at(start+183, rng.randrange(499, 502)), user, rows


def encode(case):
    now, user, rows = case
    data = [*now, *user, len(rows)]
    for marker, deployer, tag, clock in rows:
        data.extend([marker, *deployer, tag, *clock])
    return " ".join(map(str, data))+"\n"


def configure(image, patches=None):
    m = x.Machine(image, patches)
    m.real = {COUNT, PAST, *CLOCK.values()}
    for slot, address in CLOCK.items():
        require(image.relative()[slot] == address, "calendar binding")
        m.memory.statics[slot] = address
    return m


def evaluate(m, case):
    now, user, rows = case
    mem = m.memory
    mem.reset(0x25000)
    mem.put_bytes(USER, user)
    mem.put_bytes(OWN+0x60, struct.pack("<III", *now))
    mem.put_bytes(OWN+0x7c8, struct.pack("<QQ", BASE, len(rows)))
    for i, (marker, deployer, tag, deployment) in enumerate(rows):
        dex, schema = BASE+0x510*i, SCHEMA+0x100*i
        mem.write(dex+0x378, 8, marker)
        mem.write(dex+0x4a0, 8, schema if marker != MAIN else 0)
        mem.put_bytes(schema+0x70, deployer)
        mem.put_bytes(dex+0x45c, struct.pack("<IIIB", *deployment, tag))
    return " ".join(str(m.run(SELECT, {x.RDI: 0, x.RSI: OWN, x.RDX: USER, x.RCX: mode})) for mode in (0, 1))


def controls(image, inputs, results):
    changes = {}
    # Non-Main single-row cases only, so a corrupted marker branch cannot
    # follow a null schema. Tag, timestamp and override are all varied.
    for at, old, new in [(0x292df08, 0x70, 0x71), (0x292df14, 0x80, 0x7f),
                         (0x292df1e, 0x70, 0x71), (0x292df5c, 0x74, 0x75),
                         (0x292df87, 3, 2), (0x292df8c, 1, 2),
                         (0x292df92, 0x75, 0x74), (0x292df98, 0x64, 0x60),
                         (0x292dfcc, 1, 0), (0x292dfd3, 1, 2)]:
        require(blob(image, at, 1)[0] == old, f"control at {at:#x}")
        m = configure(image, {at: new})
        for idx in range(13, 25):
            value = evaluate(m, inputs[idx])
            if value != results[idx]:
                changes[hex(at)] = dict(original=old, replacement=new, case=idx,
                                        expected=results[idx], observed=value)
                break
        else:
            raise ValueError(f"control undetected {at:#x}")

    # Carry is impossible for an addressable slice. Seed only the accumulator
    # at its add instruction to check the isolated machine-code fallback.
    def carry(patch):
        m = configure(image, patch)
        original = m.step

        def step(row):
            if row.va == 0x292df67:
                require(m.regs[x.RAX] == 1 and m.regs[x.R14] == 0, "single contribution")
                m.regs[x.R14] = (1 << 64)-1
            return original(row)

        m.step = step
        return evaluate(m, inputs[13])

    require(blob(image, 0x292df73, 1) == b"\x42", "cmovb opcode")
    expected, changed = carry({}), carry({0x292df73: 0x43})
    require(expected == "18446744073709551615 18446744073709551615" and changed == "0 0", "carry")
    return dict(records=changes, synthetic_carry=dict(at="0x292df73", original=0x42, replacement=0x43,
                                                     expected=expected, observed=changed))


def differential(image):
    inputs = list(cases())
    payload = "".join(encode(c) for c in inputs)
    binaries = [OUT / v / "compare" for v in ("checked", "simple")]
    results, negative = [subprocess.check_output([b], input=payload, text=True) for b in binaries]
    require(results == negative, "simple saturation behavior")
    rows = results.splitlines()
    require(len(rows) == len(inputs), "row count")
    m = configure(image)
    matched = []
    for i, case in enumerate(inputs):
        value = evaluate(m, case)
        require(value == rows[i], f"case {i}, node {value} Rust {rows[i]}")
        matched.append(value)
    stats = dict(cases=len(inputs), comparisons=2*len(inputs), mismatches=0,
                 different_override=sum(a != b for a, b in (v.split() for v in matched)),
                 max_rows=max(len(c[2]) for c in inputs))
    for name, data in [("inputs", payload), ("rust", results), ("target", "\n".join(matched)+"\n")]:
        (OUT / (name+".txt")).write_text(data, encoding="utf-8")
        stats[name+"_sha256"] = digest(data.encode())
    entries = {}
    for start in [SELECT, COUNT, PAST, *CLOCK.values()]:
        _, end = image.exact_fde(start)
        code = x.decode_range(image, start, end)
        visited = sum(r.va in m.seen for r in code)
        require(visited and (start != COUNT or visited == len(code)), "unvisited iterator path")
        entries[hex(start)] = dict(end=hex(end), decoded=len(code), visited=visited,
                                   sha256=digest(blob(image, start, end-start)))
    print(stats, flush=True)
    changes = controls(image, inputs, rows)
    print(len(changes["records"]), "record mutations and one isolated carry mutation detected")
    return dict(results=stats, entries=entries, controls=changes)


def caller(image):
    table = 0x60aeec
    require(table+struct.unpack("<i", blob(image, table, 4))[0] == 0x2c58c9f, "arm zero")
    pc = 0x2c58ce1
    op, delta = struct.unpack("<Bi", blob(image, pc, 5))
    require(op == 0xe8 and pc+5+delta == COUNT, "count edge")
    require(blob(image, 0x2c58c9f, 11).hex() == "486983d007000010050000", "row count and stride")
    require(blob(image, 0x2c58caa, 7).hex() == "488b8bc8070000", "row base")
    return dict(table=hex(table), site=hex(pc), destination=hex(COUNT),
                arm_hex=blob(image, 0x2c58c9f, 0x2c58ce6-0x2c58c9f).hex())


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = x.load_image(expected=TARGET)
    edge = caller(image)
    record, body = identity(image)
    proof = dict(node115_sha256=TARGET, caller=edge, records=[record], **differential(image))
    for name, data in [("bindings.json", json.dumps(proof, indent=2, sort_keys=True)), ("rebuilt.hex", body.hex())]:
        if args.save:
            (HERE / name).write_text(data+"\n", encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == data+"\n", "HIP-3 count proof "+name)
    print("node #115", TARGET, "counter checked with both calendar helpers")


if __name__ == "__main__":
    main()
