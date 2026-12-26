"""p05: rebuild six node #115 drop-glue functions of two wrappers around a 160-byte reply enum.

OA (dataful variant first, unit variant at niche 0x1a3, like Poll<T2>) at 0x2c92f40 and 0x562da70;
WA (16-byte tag, payload at +0x10) at 0x2c91f80, 0x2c92600, 0x562c7f0, 0x562d170. The payload and
large-enum drops are out-of-line calls; their destinations differ per copy and are read from #115.

verify.py           check bindings.json and rebuilt.hex against #115 (no build)
verify.py --build   build the probe twice under work/, compare, and require the archive to agree
verify.py --save    as --build, then rewrite bindings.json and rebuilt.hex
"""
import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WORK = ROOT / "work/p05-reply-niche-drops"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PLT = 4
SYMBOL = {"payload": "exch..Y2$u20$as$u20$core..ops..drop..Drop", "big": "drop_in_place$LT$exch..Big$GT$"}
OA = "ptr29drop_in_place$LT$exch..OA$GT$"
WA = "ptr29drop_in_place$LT$exch..WA$GT$"
OA_FIELDS = {0x16: "payload", 0x1C: "big"}
WA_FIELDS = {0x19: "payload", 0x21: "big"}
FUNCS = [
    dict(name="drop_oa_2c92f40", start=0x2C92F40, end=0x2C92F60, marker=OA, fields=OA_FIELDS,
         dest={"payload": 0x2C89630, "big": 0x2C94F00}, callers=(0x2C325F9, 0x2C74E29)),
    dict(name="drop_oa_562da70", start=0x562DA70, end=0x562DA90, marker=OA, fields=OA_FIELDS,
         dest={"payload": 0x5625690, "big": 0x5630000}, callers=(0x5574675, 0x5575015, 0x5AF0BAB, 0x5AF102B, 0x5AF14AB, 0x5AF192B)),
    dict(name="drop_wa_2c91f80", start=0x2C91F80, end=0x2C91FA5, marker=WA, fields=WA_FIELDS,
         dest={"payload": 0x2C85AF0, "big": 0x2C94F00}, callers=(0x2C3A589, 0x2C3A5B7)),
    dict(name="drop_wa_2c92600", start=0x2C92600, end=0x2C92625, marker=WA, fields=WA_FIELDS,
         dest={"payload": 0x2C89630, "big": 0x2C94F00}, callers=(0x2C3BCF0, 0x2C3BD24)),
    dict(name="drop_wa_562c7f0", start=0x562C7F0, end=0x562C815, marker=WA, fields=WA_FIELDS,
         dest={"payload": 0x5622A70, "big": 0x5630000}, callers=(0x5591C7C, 0x5591CAA, 0x5593E5C, 0x5593E8A)),
    dict(name="drop_wa_562d170", start=0x562D170, end=0x562D195, marker=WA, fields=WA_FIELDS,
         dest={"payload": 0x5625690, "big": 0x5630000}, callers=(0x558C495, 0x558C4C9, 0x55925F5, 0x5592629)),
]


def operands_of(obj, symbol):
    secs = sections(obj)
    named = {s["name"]: s for s in secs}
    symbols = payload(obj, named[".symtab"])
    rows = []
    relocs = struct.iter_unpack("<QQq", payload(obj, named[".rela.text." + symbol]))
    for op, (_, info, _) in zip(object_operands(obj, symbol), relocs, strict=True):
        index = struct.unpack_from("<H", symbols, 24 * (info >> 32) + 6)[0]
        rows.append((*op[:3], op[3] or secs[index]["name"]))
    return rows

def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])

def rejected(*args):
    try:
        bind(*args)
    except ValueError as error:
        return str(error)
    raise ValueError("accepted corruption")

def direct_callers(image, start):
    text = [s for s in sections(image.blob) if s["name"] == ".text"][0]
    found = []
    base, data = text["address"], payload(image.blob, text)
    for opcode in (b"\xe8", b"\xe9"):
        at = data.find(opcode)
        while at != -1:
            if at + 5 <= len(data) and base + at + 5 + struct.unpack_from("<i", data, at + 1)[0] == start:
                found.append(base + at)
            at = data.find(opcode, at + 1)
    return sorted(found)


def build(name):
    out = WORK / name
    env = {**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
    found = {OA: [], WA: []}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            for marker in found:
                if any(marker in s for s in symbols):
                    found[marker].append((body, [tuple(r) for r in operands_of(obj, symbols[0])]))
    rebuilt = {}
    for marker, rows in found.items():
        require(len(rows) >= 1 and len({body for body, _ in rows}) == 1, "expected one rebuilt body for " + marker)
        rebuilt[marker] = rows[0]
    return rebuilt


def bind(func, body, operands, linked, registry):
    start = func["start"]
    require(len(body) == len(linked) == func["end"] - start, "extent")
    require([op[0] for op in operands] == sorted(func["fields"]), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        role = func["fields"][off]
        require(kind == PLT and addend == -4, "relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        require(dest == func["dest"][role], "linked operand")
        require(SYMBOL[role] in symbol, "source symbol")
        row = {"offset": off, "role": role, "address": hex(dest)}
        if dest in registry:
            row["callee_window"] = registry[dest]
        bindings.append(row)
        masks.append({"offset": off, "kind": kind, "addend": addend, "width": 4})
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return bindings, masks, metrics


def controls(func, body, operands, linked, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(func, body, operands, bytes(changed), registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(func["fields"])
    require(counts == {"instruction mismatch": len(linked) - n, "linked operand": n}, "byte controls")
    for i in range(len(operands)):
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(func, body, renamed, linked, registry)
        require(reason == "source symbol", "symbol control")
        counts[reason] = counts.get(reason, 0) + 1
    return counts


def saved():
    proof = json.loads((HERE / "bindings.json").read_text())
    blob = bytes.fromhex((HERE / "rebuilt.hex").read_text().strip())
    out = {}
    for rec in proof["records"]:
        body = blob[rec["source_offset"]:rec["source_offset"] + rec["end"] - rec["start"]]
        require(digest(body) == rec["source_body_sha256"], "saved body digest")
        out[rec["name"]] = (body, [(r["offset"], r["kind"], r["addend"], SYMBOL[r["role"]]) for r in rec["relocations_named"]])
    return out


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 research/work-items/RE-001-node115-p05-reply-niche-drops/verify.py --build', "drop_oa_2c92f40 0x2c92f40 32 bytes, 24 / 24 equal outside 2 relocations, {'instruction mismatch': 24, 'linked operand': 8, 'source symbol': 2}", "  callees [('payload', '0x2c89630', 'node115-residual-spot-cleanup-2c89630'), ('big', '0x2c94f00', 'node115-xcopy-2c94f00')]", "  direct call/jmp sites ['0x2c325f9', '0x2c74e29']", "drop_oa_562da70 0x562da70 32 bytes, 24 / 24 equal outside 2 relocations, {'instruction mismatch': 24, 'linked operand': 8, 'source symbol': 2}", "  callees [('payload', '0x5625690', 'node115-p08-row-map-drop-5625690'), ('big', '0x5630000', 'node115-xcopy-5630000')]", "  direct call/jmp sites ['0x5574675', '0x5575015', '0x5af0bab', '0x5af102b', '0x5af14ab', '0x5af192b']", "drop_wa_2c91f80 0x2c91f80 37 bytes, 29 / 29 equal outside 2 relocations, {'instruction mismatch': 29, 'linked operand': 8, 'source symbol': 2}", "  callees [('payload', '0x2c85af0', 'node115-nr-w11-2c85af0'), ('big', '0x2c94f00', 'node115-xcopy-2c94f00')]", "  direct call/jmp sites ['0x2c3a589', '0x2c3a5b7']", "drop_wa_2c92600 0x2c92600 37 bytes, 29 / 29 equal outside 2 relocations, {'instruction mismatch': 29, 'linked operand': 8, 'source symbol': 2}", "  callees [('payload', '0x2c89630', 'node115-residual-spot-cleanup-2c89630'), ('big', '0x2c94f00', 'node115-xcopy-2c94f00')]", "  direct call/jmp sites ['0x2c3bcf0', '0x2c3bd24']", "drop_wa_562c7f0 0x562c7f0 37 bytes, 29 / 29 equal outside 2 relocations, {'instruction mismatch': 29, 'linked operand': 8, 'source symbol': 2}", "  callees [('payload', '0x5622a70', 'node115-p08-row-map-drop-5622a70'), ('big', '0x5630000', 'node115-xcopy-5630000')]", "  direct call/jmp sites ['0x5591c7c', '0x5591caa', '0x5593e5c', '0x5593e8a']", "drop_wa_562d170 0x562d170 37 bytes, 29 / 29 equal outside 2 relocations, {'instruction mismatch': 29, 'linked operand': 8, 'source symbol': 2}", "  callees [('payload', '0x5625690', 'node115-p08-row-map-drop-5625690'), ('big', '0x5630000', 'node115-xcopy-5630000')]", "  direct call/jmp sites ['0x558c495', '0x558c4c9', '0x55925f5', '0x5592629']", 'ok 6 functions 212 bytes, two builds agree', '$ python3 research/work-items/RE-001-node115-p05-reply-niche-drops/verify.py', 'ok 6 functions 212 bytes, saved bodies', '$ overlaps.py (stdout must be empty)', '[end overlaps]']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    registry = {w["start"]: w["id"] for w in load_registry(ROOT)["windows"] if w.get("target", "node115") == "node115"}
    if args.build or args.save:
        first, second = build("a"), build("b")
        require(first == second, "second build differs")
        source = {f["name"]: first[f["marker"]] for f in FUNCS}
    else:
        source = saved()
    records, rebuilt, offset, total = [], b"", 0, 0
    for func in FUNCS:
        start, end = func["start"], func["end"]
        require(image.exact_fde(start) == (start, end), "FDE")
        linked = read(image, start, end - start)
        body, operands = source[func["name"]]
        bindings, masks, metrics = bind(func, body, operands, linked, registry)
        callers = direct_callers(image, start)
        require(tuple(callers) == func["callers"], "direct callers")
        counts = controls(func, body, operands, linked, registry)
        print(func["name"], hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "equal outside", len(masks), "relocations,", counts)
        print("  callees", [(b["role"], b["address"], b.get("callee_window", "-")) for b in bindings])
        print("  direct call/jmp sites", [hex(c) for c in callers])
        records.append({"name": func["name"], "start": start, "end": end, "source_offset": offset,
                        "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                        "relocations": masks, "bindings": bindings,
                        "relocations_named": [{"offset": o, "kind": k, "addend": a, "role": func["fields"][o]}
                                              for o, k, a, _ in operands],
                        "comparison": metrics, "corruptions_rejected": counts,
                        "direct_callers": [hex(c) for c in callers]})
        rebuilt += body
        offset += len(body)
        total += metrics["bytes"]
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)
    print("ok", len(records), "functions", total, "bytes,", "two builds agree" if args.build or args.save else "saved bodies")


if __name__ == "__main__":
    main()
