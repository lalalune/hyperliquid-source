"""RE-009. Verify the pinned point and cursor resource lifetimes on #115."""
import argparse
from copy import copy
import json
from pathlib import Path
import sys
import subprocess

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in (
    "RE-009-node115-block-table-keys", "RE-009-node115-rocksdb-checkpoint-properties")]
from verify_keys import GET, POINT, SCAN, check, INDIRECT
from verify_properties import Object, SHA256, at, caption, compare, import_name, load_image, relative, require, sha, signed

# Compiler offsets pair with node call sites by operation. The parent
# functions differ in size. No displacement mask aligns these parents.
NATIVE = {
    POINT: [(83, 0x2698fae, "pinnableslice_value"), (107, 0x2698ff2, "pinnableslice_destroy")],
    SCAN: [(205, 0x26980bc, "readoptions_create"), (220, 0x26980cc, "create_iterator"),
           (341, 0x2698140, "iter_seek_for_prev"), (395, 0x2698181, "iter_seek"),
           (449, 0x26981bf, "iter_valid"), (501, 0x26981f3, "iter_prev"),
           (558, 0x269822a, "iter_key"), (739, 0x26982db, "iter_value"),
           (877, 0x269842e, "iter_next"), (936, 0x2698462, "iter_destroy"),
           (947, 0x269846d, "readoptions_destroy")],
}
SLOTS = {
    **INDIRECT,
    0x2a0d9ed: (0x64e5b88, 0x5d34d20), 0x26980bc: (0x64e61a0, 0x5d34c90),
    0x26980cc: (0x64e5bb8, 0x5d34520), 0x2698462: (0x64e50a8, 0x5d347e0),
    0x269846d: (0x64e5b88, 0x5d34d20),
}
CLEANUP = {
    0x64e5b88: (0x5d34d20, "rocksdb_readoptions_destroy"),
    0x64e50a8: (0x5d347e0, "rocksdb_iter_destroy"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"),
}
CHILDREN = [(POINT, 35, 0x2698f77, GET, "10get_pinned17"),
            (GET, 564, 0x2a0da43, 0x29edc80, "ReadOptions"),
            (SCAN, 1036, 0x269852a, 0x26ac0f0, "DBRawIteratorWithThreadMode"),
            (SCAN, 1069, 0x269854b, 0x2437f20, "ReadOptions")]
FIELDS = {
    0x2a0d861: "488b7b30", 0x26980b8: "4d8b7618", 0x26980c5: "498b7e40",
    0x26980e5: "48899c2440010000", 0x2698106: "48899c2400010000", 0x269810e: "4c89b42408010000",
    0x2698522: "488dbc24d0000000", 0x2698543: "488dbc2410010000",
    0x29edc91: "488b7f30", 0x26ac101: "488b7f38", 0x26ac10b: "488b7b30",
}


def inspect(image):
    for _, _, site, child, _ in CHILDREN:
        require(relative(image, site, b"\xe8") == child, f"child {site:#x}")
    for site, (slot, _) in SLOTS.items():
        require(relative(image, site, b"\xff\x15") == slot, f"slot {site:#x}")
    for va, code in FIELDS.items():
        require(at(image, va, len(code)//2).hex() == code, f"field {va:#x}")


def verify_pin_call(image, obj, sec, target, instructions, slots):
    # A separate archive driver already qualified this helper. Require the
    # same complete section, field offsets, operands and literal here.
    packet = HERE.parent / "RE-009-node115-pinned-block-value"
    pin = json.loads((packet/"records.json").read_text())
    row, = [r for r in pin["records"] if r["start"] == GET]
    _, code, fields = obj.functions[sec]
    require(pin["target_sha256"] == SHA256 and row["target_hex"] == target.hex() and
            row["source_body_sha256"] == sha(code) and code == obj.data[sec], "pin body")
    refs = []
    for field, edge, mask, ref in zip(fields, obj.edges(sec), row["relocations"],
                                      row["references"], strict=True):
        n, k, add, (sym, section, pos) = edge
        require((n, k, add) == field == (mask["offset"], mask["kind"], -4), "pin field")
        dest = ref["destination"]
        op, = [i for i in instructions if i.address+i.size == GET+n+4]
        require(op.address == ref["site"] and GET+n+4+signed(target, n) == dest, "pin operand")
        if k == 9:
            tag, address = pin["slots"][str(dest)]
            require(tag in sym and op.mnemonic == "call", "pin slot")
            if address is None:
                require(import_name(image, dest) == sym, "pin import")
            else:
                require(slots[dest] == address, "pin destination")
        elif k == 2:
            require(op.mnemonic == "lea" and dest == 0x602622 and
                    obj.data[section][pos:] == at(image, dest, 152), "pin diagnostic")
        else:
            require(k == 4 and op.mnemonic == "call" and
                    {0x29edc80: "ReadOptions", 0x63f0a50: "_Unwind_Resume"}[dest] in sym,
                    "pin call")
        refs.append(dict(offset=n, site=op.address, destination=dest))
    require(len(refs) == 16, "pin references")
    return refs


def verify(image, directory):
    check(image)
    inspect(image)
    slots = image.relative()
    for slot, dest in SLOTS.values():
        require(slots[slot] == dest, "native destination")
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    changes = [site+1 for _, _, site, _, _ in CHILDREN] + [s+2 for s in SLOTS]
    changes.extend(a+len(raw)//2-1 for a, raw in FIELDS.items())
    for va in changes:
        offset = image.offset(va)
        changed.blob[offset] ^= 1
        try:
            inspect(changed)
        except ValueError:
            pass
        else:
            raise ValueError(f"missed mutation {va:#x}")
        changed.blob[offset] ^= 1

    deps = directory / "release/deps"
    binary = deps.parent / "native-block-reads"
    stem, = [p.name for p in deps.glob("native_block_reads-*") if p.samefile(binary)]
    live = {line.split()[-1] for line in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if line.split()}
    exports = {}
    for path in sorted(deps.glob(stem+".native_block_reads.*.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            exports[name] = (obj, sec)
        for name, sec, loc in obj.labels:
            if sec in obj.functions and loc == 0 and name != sec:
                exports[name] = (obj, sec)

    sources = {}
    for va, tag in [(POINT, "18native_block_reads5point17"), (SCAN, "18native_block_reads4scan17")]:
        sources[va], = {src for name, src in exports.items() if name in live and tag in name}
    for parent, off, _, child, tag in CHILDREN:
        obj, sec = sources[parent]
        ref, = [ref for n, k, a, ref in obj.edges(sec) if (n, k, a) == (off, 4, -4)]
        name, key, index = ref
        require(not index and tag in name, "caller operand")
        sources[child] = (obj, key) if key in obj.functions else exports[name]

    rows = []
    raw = bytearray()
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for va, (obj, sec) in sources.items():
        name, code, rels = obj.functions[sec]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        instructions = list(decoder.disasm(target, va))
        require(sum(i.size for i in instructions) == len(target), "incomplete FDE decode")
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        calc = compare(code, target, masks) if len(target) == len(code) else None
        bindings = []
        refs = {n: (k, a, r[0]) for n, k, a, r in obj.edges(sec)}
        if va == GET:
            require(calc and calc["relocation_qualified"], "pin comparison")
            bindings = verify_pin_call(image, obj, sec, target, instructions, slots)
        elif va in NATIVE:
            require(calc is None, "revisit parent")
            for off, site, suffix in NATIVE[va]:
                require(refs[off] == (9, -4, "rocksdb_"+suffix), f"operation {site:#x}")
                slot, dest = SLOTS[site]
                bindings.append(dict(offset=off, site=site, slot=slot, callee=dest))
        else:
            require(calc and calc["relocation_qualified"], "cleanup comparison")
            for n, k, add in rels:
                require(k == 9 and add == -4, "unexpected mask")
                slot = va + n + 4 + signed(target, n)
                dest, symbol = CLEANUP[slot]
                require(slots[slot] == dest and refs[n][2] == symbol, "cleanup reference")
                bindings.append(dict(offset=n, slot=slot, callee=dest))
            corrupt = bytearray(code)
            corrupt[0] ^= 1
            require(not compare(corrupt, target, masks)["relocation_qualified"], "mutation")
        labels = {off: caption(entry[2]) for off, entry in refs.items()}
        rows.append(dict(start=va, end=end, symbol=caption(name), instructions=len(instructions),
                         source_offset=len(raw), source_size=len(code), source_body_sha256=sha(code),
                         target_hex=target.hex(), target_body_sha256=sha(target), relocations=masks,
                         labels=labels, bindings=bindings, comparison=calc))
        raw.extend(code)
        print(hex(va), len(code), len(target), calc and calc["raw_equal_bytes"])
    print(len(changes), "rejected operand mutations and three rejected entry changes")
    return dict(target_sha256=SHA256, records=rows), raw.hex()+"\n"


if __name__ == "__main__":
    args = argparse.ArgumentParser()
    args.add_argument("directory", type=Path)
    args.add_argument("--write", action="store_true")
    params = args.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, raw = verify(load_image(), params.directory)
    for path, text in [(HERE/"records.json", json.dumps(report, indent=2)+"\n"), (HERE/"rebuilt.hex", raw)]:
        if params.write:
            path.write_text(text)
        require(path.read_text() == text, path.name)
