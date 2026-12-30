"""RE-010. Rebuild six exchange begin-block drop functions for two 160-byte enums; compare with node #115.

T1/T2 drop glue (0x22fd6f0, 0x22ff180) and drop_in_place::<Vec<T1/T2>> in two codegen units each
(0x2c8bf50, 0x2300e30; 0x2c8daa0, 0x23025c0). Every direct call site is pinned; all of them lie in
begin-block 0x2bdf8f0 or in functions reached only from it. Payload types are stand-ins.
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
WORK = ROOT / "work/exchange115/begin-block-drops-wave3"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
BEGIN_BLOCK = (0x2BDF8F0, 0x2BEAFA1)
CODE = {
    "_rjem_sdallocx": (0x635DE30, "node115-native-w3-tls-0320"),
    "panic_in_cleanup": (0x1680CAB, "node115-std-1680cab"),
    "drop_big": (0x2308120, None),
    "drop_y1": (0x22FC050, None),
    "drop_y2": (0x22FE480, None),
    "drop_t1": (0x22FD6F0, None),
    "drop_t2": (0x22FF180, None),
    "_Unwind_Resume": (0x63F0A50, None),
}
SYMBOL = {
    "_rjem_sdallocx": "_rjem_sdallocx",
    "panic_in_cleanup": "panic_in_cleanup",
    "drop_big": "drop_in_place$LT$exch..Big$GT$",
    "drop_y1": "exch..Y1$u20$as$u20$core..ops..drop..Drop",
    "drop_y2": "exch..Y2$u20$as$u20$core..ops..drop..Drop",
    "drop_t1": "drop_in_place$LT$exch..T1$GT$",
    "drop_t2": "drop_in_place$LT$exch..T2$GT$",
    "_Unwind_Resume": "_Unwind_Resume",
}


def glue(t):
    return {0x7: (PLT, "drop_big"), 0x10: (PLT, "drop_y" + t)}


def vec(t):
    return {0x24: (PLT, "drop_big"), 0x41: (PLT, "drop_y" + t), 0x6C: (GOT, "_rjem_sdallocx"),
            0xA0: (PLT, "drop_t" + t), 0xC0: (GOT, "_rjem_sdallocx"), 0xC8: (PLT, "_Unwind_Resume"),
            0xCE: (GOT, "panic_in_cleanup")}


INTERMEDIATE = (0x231AD80, 0x231C0C0)  # callers of the second Vec copies; called only from begin-block
T1G, T2G = "ptr29drop_in_place$LT$exch..T1$GT$", "ptr29drop_in_place$LT$exch..T2$GT$"
T1V, T2V = "drop_in_place$LT$alloc..vec..Vec$LT$exch..T1$GT$$GT$", "drop_in_place$LT$alloc..vec..Vec$LT$exch..T2$GT$$GT$"
FUNCS = [
    dict(name="drop_t1", start=0x22FD6F0, end=0x22FD704, marker=T1G, fields=glue("1"), callers=(0x2300ECF, 0x2BEAB50, 0x2C8BFEF)),
    dict(name="drop_t2", start=0x22FF180, end=0x22FF194, marker=T2G, fields=glue("2"), callers=(0x230265F, 0x2BEAAEF, 0x2C8DB3F)),
    dict(name="drop_vec_t1_a", start=0x2C8BF50, end=0x2C8C022, marker=T1V, fields=vec("1"), callers=(0x2BEAC5D,)),
    dict(name="drop_vec_t1_b", start=0x2300E30, end=0x2300F02, marker=T1V, fields=vec("1"), callers=(0x231AE83,)),
    dict(name="drop_vec_t2_a", start=0x2C8DAA0, end=0x2C8DB72, marker=T2V, fields=vec("2"), callers=(0x2BEA9CD, 0x2BEAB82)),
    dict(name="drop_vec_t2_b", start=0x23025C0, end=0x2302692, marker=T2V, fields=vec("2"), callers=(0x231C1C3,)),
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


def build(name):
    out = WORK / name
    env = {**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "-p", "exch", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
    found = {f["marker"]: [] for f in FUNCS}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            for marker in found:
                if any(marker in s for s in symbols):
                    found[marker].append((body, operands_of(obj, symbols[0])))
    rebuilt = {}
    for marker, rows in found.items():
        bodies = {body for body, _ in rows}
        require(len(rows) >= 1 and len(bodies) == 1, "expected one rebuilt body for " + marker)
        rebuilt[marker] = rows[0]
    return rebuilt


def read(image, address, size):
    at = image.offset(address)
    return bytes(image.blob[at:at + size])


def bind(func, body, operands, linked, image, registry):
    start = func["start"]
    require(len(body) == len(linked) == func["end"] - start, "extent")
    require([op[0] for op in operands] == sorted(func["fields"]), "relocation offsets")
    bindings, masks = [], []
    for off, kind, addend, symbol in operands:
        want, role = func["fields"][off]
        require(kind == want and addend == -4, "relocation")
        dest = start + off + 4 + struct.unpack_from("<i", linked, off)[0]
        code, window_id = CODE[role]
        row = {"offset": off, "role": role, "address": hex(dest)}
        if kind == GOT:
            require(image.relative().get(dest) == code, "linked operand")
            row["slot_value"] = hex(code)
        else:
            require(dest == code, "linked operand")
        require(SYMBOL[role] in symbol, "source symbol")
        if window_id is not None:
            window = registry.get(window_id)
            require(window is not None and window["start"] == code, "registered callee")
            row["callee_window"] = window_id
        bindings.append(row)
        masks.append({"offset": off, "kind": kind, "addend": addend, "width": 4})
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instruction mismatch")
    return bindings, masks, metrics


def rejected(*args):
    try:
        bind(*args)
    except ValueError as error:
        return str(error)
    raise ValueError("accepted corruption")


def controls(func, body, operands, linked, image, registry):
    counts = {}
    for at in range(len(linked)):
        changed = bytearray(linked)
        changed[at] ^= 1
        reason = rejected(func, body, operands, bytes(changed), image, registry)
        counts[reason] = counts.get(reason, 0) + 1
    n = 4 * len(func["fields"])
    require(counts == {"instruction mismatch": len(linked) - n, "linked operand": n}, "byte controls")
    for i in range(len(operands)):
        renamed = [*operands]
        renamed[i] = (*operands[i][:3], "other")
        reason = rejected(func, body, renamed, linked, image, registry)
        require(reason == "source symbol", "symbol control")
        counts[reason] = counts.get(reason, 0) + 1
    return counts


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    args = parser.parse_args()
    image = load_image(expected=TARGET)
    relative = image.relative()
    image.relative = lambda: relative
    registry = {w["id"]: w for w in load_registry(ROOT)["windows"]}
    require(image.exact_fde(BEGIN_BLOCK[0]) == BEGIN_BLOCK, "begin-block FDE")
    for hop in INTERMEDIATE:
        sites = direct_callers(image, hop)
        require(sites and all(BEGIN_BLOCK[0] <= s < BEGIN_BLOCK[1] for s in sites), "intermediate caller")
    first, second = build("a"), build("b")
    records, rebuilt, offset = [], b"", 0
    for func in FUNCS:
        start, end = func["start"], func["end"]
        require(image.exact_fde(start) == (start, end), "FDE")
        linked = read(image, start, end - start)
        body, operands = first[func["marker"]]
        require((body, operands) == second[func["marker"]], "second build differs")
        bindings, masks, metrics = bind(func, body, operands, linked, image, registry)
        callers = direct_callers(image, start)
        require(tuple(callers) == func["callers"], "direct callers")
        counts = controls(func, body, operands, linked, image, registry)
        print(func["name"], hex(start), metrics["bytes"], "bytes,", metrics["equal_non_relocation_bytes"], "/",
              metrics["non_relocation_bytes"], "outside", len(masks), "operands,", counts)
        print("  direct call/jmp sites", [hex(c) for c in callers], "two builds agree")
        records.append({"name": func["name"], "start": start, "end": end, "source_offset": offset,
                        "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                        "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                        "comparison": metrics, "corruptions_rejected": counts,
                        "direct_callers": [hex(c) for c in callers]})
        rebuilt += body
        offset += len(body)
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n", encoding="utf-8")
        require((HERE / name).read_text(encoding="utf-8") == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
