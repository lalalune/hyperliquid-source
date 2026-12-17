"""RE-010. Rebuild the exchange guard-and-forward function 0x2c6bad0; compare it with node 115.

0x2c6bad0 builds the error value with tag 0x10a eagerly (ok_or), returns it when the Option at +0x80
of the exchange state is None, and otherwise drops it (drop_in_place 0x2c94f00), builds a 0x50-byte
request (Kind 2, NonZero count, 12-byte value from +0x60, two 20-byte addresses, flag byte from
+0xb9a) and calls the function behind GOT slot 0x64e7e70 (RELATIVE value 0x3c34fd0) on the
sub-state at +0xd88, propagating its Result (Ok niche tag 0x1a2). Its one direct call site 0x2c77af7
lies in the registered exchange window node115-exchange-validator-action-2c77640.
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
WORK = ROOT / "work/exchange115/ok-or-forward"
sys.path[:0] = [str(ROOT / "tools"), str(HERE.parent / "RE-002-node115-std-census"),
                str(HERE.parent / "RE-001-node115-foundation-utc-time")]
from bole_rate115 import load_image
from byte_progress import compare, digest, load_registry, require
from census import object_functions
from compare import object_operands, payload
from elf_index import sections

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
GOT, PLT = 9, 4
CALLER_WINDOW = "node115-exchange-validator-action-2c77640"
CODE = {
    "drop_error": (0x2C94F00, None),
    "forward_call": (0x3C34FD0, None),
}
SYMBOL = {
    "drop_error": "drop_in_place$LT$exch..E$GT$",
    "forward_call": "forward_call",
}
FUNCS = [
    dict(name="exchange_ok_or_forward", start=0x2C6BAD0, end=0x2C6BBED, claim=True, marker="4exch13ok_or_forward",
         fields={0x3B: (PLT, "drop_error"), 0xA7: (GOT, "forward_call")},
         callers=(0x2C77AF7,)),
]


def operands_of(obj, symbol):
    secs = sections(obj)
    named = {s["name"]: s for s in secs}
    symbols = payload(obj, named[".symtab"])
    rows = []
    if ".rela.text." + symbol not in named:
        require(not object_operands(obj, symbol), "operands without relocations")
        return rows
    relocs = struct.iter_unpack("<QQq", payload(obj, named[".rela.text." + symbol]))
    for op, (_, info, _) in zip(object_operands(obj, symbol), relocs, strict=True):
        index = struct.unpack_from("<H", symbols, 24 * (info >> 32) + 6)[0]
        rows.append((*op[:3], op[3] or secs[index]["name"]))
    return rows


def build(name):
    out = WORK / name
    env = {**os.environ, "RUSTFLAGS": "-C link-arg=-Wl,--unresolved-symbols=ignore-all"}
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                    "--manifest-path", HERE / "probe/Cargo.toml", "--lib",
                    "--target-dir", out, "--", "-Csave-temps"],
                   check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
    found = {f["marker"]: [] for f in FUNCS}
    for path in sorted((out / "release/deps").glob("exch.exch.*.rcgu.o")):
        obj = path.read_bytes()
        for symbols, body, _ in object_functions(obj):
            for f in FUNCS:
                marker = f["marker"]
                if any(marker in s for s in symbols) and (
                        not f.get("by_length") or len(body) == f["end"] - f["start"]):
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


def dynamic_symbols(image):
    if getattr(image, "glob_dat", None) is None:
        dynsym, dynstr = image.named[".dynsym"], image.named[".dynstr"]
        found = {}
        for slot, kind, _, index in image.relocations():
            if kind == 6:
                at = dynstr["offset"] + struct.unpack_from("<I", image.blob, dynsym["offset"] + 24 * index)[0]
                found[slot] = "sym:" + bytes(image.blob[at:image.blob.index(bytes(1), at)]).decode()
        image.glob_dat = found
    return image.glob_dat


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
            value = image.relative().get(dest)
            if value is None:
                value = dynamic_symbols(image).get(dest)
            require(value == code, "linked operand")
            row["slot_value"] = hex(code) if isinstance(code, int) else code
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
    expected = {"instruction mismatch": len(linked) - n, "linked operand": n}
    require(counts == {k: v for k, v in expected.items() if v}, "byte controls")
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
    window = registry.get(CALLER_WINDOW)
    require(window is not None and window["component"] == "exchange", "caller window")
    for site in FUNCS[0]["callers"]:
        require(window["start"] <= site < window["end"], "caller inside exchange window")
    first, second = build("a"), build("b")
    records, unclaimed, rebuilt, offset = [], [], b"", 0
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
        if not func["claim"]:
            unclaimed.append({"name": func["name"], "start": start, "end": end, "comparison": metrics,
                              "direct_callers": [hex(c) for c in callers]})
            continue
        records.append({"name": func["name"], "start": start, "end": end, "source_offset": offset,
                        "source_body_sha256": digest(body), "target_body_sha256": digest(linked),
                        "target_hex": linked.hex(), "relocations": masks, "bindings": bindings,
                        "comparison": metrics, "corruptions_rejected": counts,
                        **({"dependency": func["dependency"]} if func.get("dependency") else {}),
                        "direct_callers": [hex(c) for c in callers]})
        rebuilt += body
        offset += len(body)
    proof = {"target_sha256": TARGET, "rustc": "1.95.0", "records": records, "unclaimed_controls": unclaimed}
    for name, data in (("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex())):
        if args.save:
            (HERE / name).write_text(data + "\n")
        require((HERE / name).read_text() == data + "\n", "archive differs: " + name)


if __name__ == "__main__":
    main()
