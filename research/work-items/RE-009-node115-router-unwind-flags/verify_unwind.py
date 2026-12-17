"""RE-009. Compare complete #115 router cleanup regions and Rust unwind metadata."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-router-construction"))
from verify_routes import (Object, OPERANDS, ROUTERS, SHA256, STRIDES, at, load_image,
                           require, sha, signed, validate)
from verify import import_name, relative
from bole_rate115 import Image
from foundation_lsda_call_site import decode_lsda, walk_eh_frame

# Target half-open ranges, landing pad (zero for none), action index.
SITES = (
    (0, 0x222, 0, 0), (0x222, 0x23c, 0x3c2, 0),
    (0x24b, 0x26c, 0x3c7, 0), (0x26c, 0x328, 0, 0),
    (0x328, 0x34a, 0x3c2, 0), (0x34a, 0x395, 0, 0),
    (0x395, 0x3ae, 0x3ee, 0), (0x3b0, 0x3c0, 0x3e9, 0),
    (0x3dd, 0x412, 0x41a, 1), (0x412, 0x420, 0, 0),
)
PADS = {
    0xbc: 0, 0xe9: 0, 0x236: 0x3c2, 0x253: 0x3c7, 0x266: 0x3c7,
    0x286: 0, 0x299: 0, 0x2e0: 0, 0x344: 0x3c2, 0x38a: 0,
    0x3a8: 0x3ee, 0x3ba: 0x3e9, 0x3d7: None, 0x3e2: 0x41a,
    0x3fb: 0x41a, 0x40d: 0x41a, 0x415: 0, 0x41a: 0,
}


def shifted(off):
    # Only for cross-referencing instruction and LSDA boundaries, never a byte mask.
    return off + 2 if off >= 0x30e else off


def decode(raw, rust, code):
    pos = shifted if rust else lambda n: n
    require(raw[:5] == bytes.fromhex("ff9b3d0139") and raw[62:] == bytes.fromhex("7f0000000000"),
            "LSDA header or action bytes")
    rows = decode_lsda(raw, 0, 0)["call_sites"]
    sites = [(r["start_offset"], r["start_offset"] + r["byte_length"],
              int(r["landing_pad"], 16), r["action"]) for r in rows]
    require(sites == [(pos(a), pos(b), pos(p), t) for a, b, p, t in SITES], "unwind ranges")
    insns = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(code, 0))
    boundaries = {i.address for i in insns} | {len(code)}
    require(sum(i.size for i in insns) == len(code) and
            all({a, b, p} <= boundaries for a, b, p, _ in sites), "LSDA instruction boundary")
    calls = {}
    for ins in insns:
        if ins.mnemonic == "call":
            landing = [p for a, b, p, _ in sites if a <= ins.address and ins.address + ins.size <= b]
            calls[ins.address] = landing[0] if landing else None
    require(calls == {pos(a): None if p is None else pos(p) for a, p in PADS.items()},
            "call to landing pad")
    return sites


def unwind(image, starts, rust):
    eh = image.named[".eh_frame"]
    gcc = image.named[".gcc_except_table"]
    _, fdes = walk_eh_frame(at(image, eh["address"], eh["size"]), eh["address"])
    result = {}
    for fde in fdes:
        va = fde["entry"]
        if va not in starts:
            continue
        size = fde["range"]
        require(va not in result and size == (1058 if rust else 1056)
                and image.exact_fde(va) == (va, va + size), "router FDE")
        loc = fde["lsda"]
        addr = loc["value"]
        require(not loc["indirect"] and gcc["address"] <= addr <= gcc["address"] + gcc["size"] - 68,
                "LSDA outside exception table")
        raw = at(image, addr, 68)
        code = at(image, va, size)
        sites = decode(raw, rust, code)
        for k in range(68):
            altered = bytearray(raw)
            altered[k] ^= 1
            try:
                decode(altered, rust, code)
            except (ValueError, IndexError):
                continue
            raise ValueError(f"accepted changed LSDA at {addr+k:#x}")
        result[va] = dict(lsda_hex=raw.hex(), ranges=sites)
        if not rust:
            result[va].update(lsda_va=hex(addr), fde_hex=fde["record_bytes_hex"])
    require(result.keys() == set(starts), "FDE inventory")
    return result


def destination(image, va, off):
    return va + off + 4 + signed(at(image, va+off, 4))


def data(image, va, rust):
    def dest(off):
        return destination(image, va, shifted(off) if rust else off)

    rel = image.relative()
    table = dest(0xdc)
    prefixes = [at(image, rel[table+8*k], 2).hex() for k in range(29)]
    mode = dest(0x84)
    require(mode == dest(0x352) and all(dest(k) == mode + 24 for k in
            (0x32, 0x79, 0xa0, 0x2fd, 0x36e)) and mode in rel and
            at(image, mode+24, 4) == b"\x03\0\0\0", "build mode state")
    require(at(image, dest(0x225), 7) == b"\x04dhs/\xc0\0" and
            at(image, dest(0x398), 22) == b"no entry found for key", "format and panic data")
    for off in (0xae, 0x336, 0x37c):
        require(image.location(dest(off), rel) == ("library/std/src/sync/once.rs", 219, 20),
                "Once location")
    for off in (0xa7, 0x32f, 0x375):
        slot = dest(off)
        require(slot not in rel and at(image, slot, 24) == bytes.fromhex("00"*8 + "0800000000000000"*2)
                and slot+24 in rel and slot+32 in rel, "Once vtable layout")
    tree = dest(0x40e)
    for off, size in [(0x216, 44), (0x3e3, 50), (0x40e, 849)]:
        require(image.exact_fde(dest(off))[1] == dest(off)+size, "router helper extent")
    count = signed(at(image, tree+0x5c, 4))
    stride, rem = divmod(count-10, 11)
    require(not rem and stride in STRIDES and signed(at(image, tree+0x2c, 4)) == (count+9) & ~7,
            "tree count and node layout")
    return stride, prefixes, image.location(dest(0x39f), rel)


def sources(binary, linked):
    deps = binary.parent / "deps"
    stem, = [p.name for p in deps.glob("typed_route-*") if p.samefile(binary)]
    lines = subprocess.check_output(["nm", "-S", binary], text=True).splitlines()
    symbols = {}
    for fields in map(str.split, lines):
        if len(fields) == 4:
            addr, n, _, name = fields
            symbols.setdefault(name, set()).add((int(addr, 16), int(n, 16)))
    found = {}
    for path in sorted(deps.glob(stem+".typed_route.*.o")):
        blob = path.read_bytes()
        if not blob.startswith(b"\x7fELF"):
            continue
        obj = Object(blob)
        for sec, (name, code, rels) in obj.functions.items():
            if not name.startswith("_ZN11typed_route5route17h"):
                continue
            (va, size), = symbols[name]
            require(va not in found and size == len(code) == 1058, "linked route")
            live = at(linked, va, size)
            edges = list(obj.edges(sec))
            require([(k, t, a) for k, t, a, _ in edges] == list(rels)
                    and [k for k, *_ in edges] == list(map(shifted, OPERANDS)), "relocation sites")
            masks = set()
            bindings = []
            for off, (k, ty, add, (label, _, _)) in zip(OPERANDS, edges):
                expected = 4 if off in (0x3e3, 0x40e, 0x416) else (
                    9 if code[k-2:k] in (b"\xff\x15", b"\x8b\x35") else 2)
                require(ty == expected and add == (20 if off in (0x32, 0x79, 0xa0, 0x2fd, 0x36e)
                        else -4) and code[k:k+4] == bytes(4), "object operand")
                if ty == 4 and off != 0x416:
                    require((destination(linked, va, k), 50 if off == 0x3e3 else 849)
                            in symbols[label.removeprefix(".text.")],
                            f"linked destructor {label} {destination(linked, va, k):#x}")
                masks.update(range(k, k+4))
                bindings.append(dict(offset=k, kind=ty, addend=add, symbol=label))
            require(all(a == b or k in masks for k, (a, b) in enumerate(zip(code, live))),
                    "linked body differs outside relocation fields")
            found[va] = dict(symbol=name, object_hex=code.hex(), relocations=bindings)
    require(len(found) == 4, "four linked constructors")
    return found


def compare_code(target, rebuilt):
    require(len(target) == 1056 and len(rebuilt) == 1058, "extents")
    # Disclose both instruction streams even where they compute the same low byte.
    for start, left, right in [
        (0xcc, "b0018944240c31c0", "31c0b101894c240c"),
        (0x15d, "7514eb23", "7425eb12"),
        (0x30e, "e9bffdffff", "31c0e9bffdffff"),
    ]:
        require(target.startswith(bytes.fromhex(left), start) and
                rebuilt.startswith(bytes.fromhex(right), start), "changed instruction sequence")
    require(target[0x56:0x63].hex() == "b801000000c744240c00000000" and
            target[0x305:0x30e].hex() == "b0018944240c41b502" and
            target[0x401:0x40e].hex() == "807c240c00750a488d7c2440e8", "cleanup flag and test")
    # Record raw differences after aligning the single insertion, without granting byte credit.
    masks = {off+i for off in OPERANDS for i in range(4)}
    diff = [i for i, byte in enumerate(target) if i not in masks and byte != rebuilt[shifted(i)]]
    require(diff == [*range(0xcc, 0xd4), 0xf4, 0x10d, 0x15d, 0x15e, 0x160, 0x179, 0x18f,
                     0x1c3, 0x304, 0x34b, 0x391], "unexpected instruction difference")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    def jumps(code):
        return {ins.address: (ins.mnemonic, int(ins.op_str, 16))
                for ins in decoder.disasm(code, 0) if ins.mnemonic.startswith("j")}

    mapped = {shifted(a): (op, shifted(b)) for a, (op, b) in jumps(target).items()}
    require([mapped[a] for a in (0x15d, 0x15f, 0x310)] ==
            [("jne", 0x173), ("jmp", 0x184), ("jmp", 0xd2)], "target branch orientation")
    mapped.update({0x15d: ("je", 0x184), 0x15f: ("jmp", 0x173), 0x310: ("jmp", 0xd4)})
    require(jumps(rebuilt) == mapped, "changed branch destination")
    return diff


def build(binary):
    image = load_image()
    linked = Image(binary.read_bytes())
    original = unwind(image, ROUTERS, False)
    rebuilt = sources(binary, linked)
    unwind_rust = unwind(linked, rebuilt, True)
    variants = {}
    for va, record in rebuilt.items():
        stride, prefixes, location = data(linked, va, True)
        require(stride not in variants and location == ("main.rs", 92, 24), "Rust indexing site")
        record.update(unwind=unwind_rust[va], prefixes=prefixes, location=location)
        variants[stride] = record
    require(import_name(image, 0x64df508) == "memcpy" and
            import_name(image, relative(image, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "router imports")
    rows = []
    for i, operands in enumerate(validate(image)):
        va = ROUTERS[i]
        stride, prefixes, location = data(image, va, False)
        require(stride == STRIDES[i] and prefixes == variants[stride]["prefixes"], "prefix table")
        target = at(image, va, 1056)
        code = bytes.fromhex(variants[stride]["object_hex"])
        differences = compare_code(target, code)
        for k in [0x5f, 0xcc, 0x15e, 0x305, 0x310, 0x3f1, 0x404, 0x406, 0x40d]:
            changed = bytearray(code)
            changed[shifted(k)] ^= 1
            try:
                compare_code(target, changed)
            except ValueError:
                continue
            raise ValueError(f"accepted changed instruction {k:#x}")
        rows.append(dict(start=va, end=va+1056, target_hex=target.hex(), target_sha256=sha(target),
                         stride=stride, target_operands=operands, index_location=location,
                         target_unwind=original[va], aligned_difference_offsets=differences,
                         rust_insert_offset=0x30e, rust_insert_hex="31c0", relocation_qualified=False))
    return dict(target_sha256=SHA256, records=rows, rust=variants, windows=[])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result = build(args.binary)
    output = json.dumps(result, indent=2, sort_keys=True)+"\n"
    path = HERE / "records.json"
    if args.write:
        path.write_text(output)
    require(path.read_text() == output, "router records changed")
    print(SHA256, "6 target and 4 Rust FDEs, 10 LSDA ranges and 18 calls per body")
    print("Rejected 680 LSDA byte changes, 234 target operand/opcode changes and 54 Rust changes")
    print("Rust 1058 bytes vs target 1056. No new windows.")
