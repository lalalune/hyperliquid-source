"""RE-009. Rebuild and disambiguate both checkpoint listing paths for #115."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed

DIR, OTHER, ROWS = 0x1501290, 0x15021d0, 0x15b5b00
MAP, VEC, BULK, INSERT, PUSH = 0x150bad0, 0x153f900, 0x1539ce0, 0x14c6f20, 0x14994f0
READ, IO, NEXT, ARC, OOM = 0x64e0970, 0x14cc980, 0x64e0f18, 0x64e0b60, 0x64df498
NEW, FREE, ALLOC, CLEAN, UNWIND = 0x64df480, 0x64df4a0, 0x64df490, 0x64df4c0, 0x63f0a50
COPY, MOVE, PANIC = 0x64df508, 0x64df568, 0x64df730
BINDINGS = {
    DIR: (READ, ROWS, 0x15b58c0, IO),
    OTHER: (READ, ROWS, 0x15b59e0, IO),
    MAP: (0x64e0b58, 0x64e0930, 0x5c74b90, 0x150c590, 0x64dfca8, FREE, ARC, OOM, NEW,
          COPY, FREE, ARC, FREE, FREE, UNWIND, FREE, 0x150c4d0, UNWIND, CLEAN),
    VEC: (NEXT, MAP, NEW, NEXT, MAP, 0x14cac50, ARC, ARC, OOM, FREE, FREE, ARC, 0x1539700,
          UNWIND, CLEAN, ARC, UNWIND, CLEAN),
    BULK: (NEW, PUSH, ALLOC, 0x153e2e0, UNWIND),
    INSERT: (0x64dfb50, 0x64dfb50),
    PUSH: (0x64df9f8, FREE, NEW, NEW, NEW, FREE, FREE, MOVE, COPY, MOVE, COPY, ALLOC,
           0x45bfba, 0x63f8290, PANIC, 0x45c0f1, 0x63f83c8, PANIC, ALLOC, 0x4585c0,
           0x63f82f0, PANIC, ALLOC, 0x63f8308, 0x64df830, FREE, FREE, 0x148a830, UNWIND),
}
SORTED = {
    ROWS: (VEC, BULK, FREE, INSERT, 0x64e0e60, 0x15bfbb0, UNWIND),
    0x15b58c0: (0x153f470, 0x1539de0, FREE, 0x14c6d40, 0x64e0e58, 0x15bf2c0, UNWIND),
    0x15b59e0: (0x1540a40, 0x1539de0, FREE, 0x14c6d40, 0x64e0e58, 0x15bf2c0, UNWIND),
}
SLOTS = {
    0x64e0e60: ("driftsort_mainT", 0x152d4b0), 0x64e0e58: ("driftsort_mainN", 0x152d390),
    READ: ("read_dir", 0x5c9ca30), 0x64e0b58: ("__join", 0x5c89400),
    0x64e0930: ("metadata", 0x5c9c810), 0x64dfca8: ("from_utf8", 0x16815e0),
    FREE: ("_rjem_sdallocx", 0x635de30), NEW: ("_rjem_malloc", 0x6355830),
    ARC: ("InnerReadDirE9drop_slow", 0x5c98ca0), OOM: ("handle_error", 0x141e264),
    CLEAN: ("panic_in_cleanup", 0x1680cab), NEXT: ("Iterator4next", 0x5caa920),
    ALLOC: ("handle_alloc_error", 0x141e251), PANIC: ("panicking5panic", 0x1680e60),
    0x64df830: ("unwrap_failed", 0x1680c10),
}
DIRECT = {
    VEC: "SpecFromIter", 0x153f470: "SpecFromIter", 0x1540a40: "SpecFromIter",
    BULK: "bulk_build_from_sorted_iter", 0x1539de0: "bulk_build_from_sorted_iter",
    INSERT: "insertion_sort_shift_left", 0x14c6d40: "insertion_sort_shift_left",
    0x15bfbb0: "String$C$bool", 0x15bf2c0: "alloc..string..String",
    ROWS: "FromIterator", 0x15b58c0: "FromIterator", 0x15b59e0: "FromIterator",
    IO: "anyhow..Error", 0x5c74b90: "error5Error", 0x150c590: "std..io..error..Error",
    0x150c4d0: "std..fs..DirEntry", UNWIND: "_Unwind_Resume", MAP: "call_mut",
    0x14cac50: "do_reserve_and_handle", 0x1539700: "String$C$bool", PUSH: "bulk_push",
    0x153e2e0: "Drop$GT$4drop", 0x148a830: "dedup_sorted_iter",
}
LOCATIONS = {0x63f8290: (367, 9), 0x63f83c8: (1538, 13), 0x63f82f0: (698, 9), 0x63f8308: (240, 77)}
TEXT = {0x45bfba: b"assertion failed: len > 0", 0x45c0f1: b"assertion failed: old_left_len >= count",
        0x4585c0: b"assertion failed: idx < CAPACITY"}


def sources(root, shared):
    if shared:
        binary, deps, stem = root / "checkpoint_listing", root, "checkpoint_listing"
    else:
        binary = root / "release/checkpoint-listing"
        deps = binary.parent / "deps"
        stem, = [p.name for p in deps.glob("checkpoint_listing-*") if p.samefile(binary)]
    linked = {n: int(length, 16) for _, length, t, n in
              (s.split() for s in subprocess.check_output(
                  ["nm", "-S", "--defined-only", binary], text=True).splitlines()
               if len(s.split()) == 4) if t in ("t", "T")}
    defs, funcs = {}, {}
    for file in sorted(deps.glob(stem+".checkpoint_listing.*.o")):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for name, sec, pos in obj.labels:
            if sec and not name.startswith("."):
                defs.setdefault(name, []).append((obj, sec, pos))
        for key, (name, body, _) in obj.functions.items():
            if linked.get(name) == len(body):
                funcs.setdefault(name, []).append((obj, key, 0))

    def resolve(obj, ref):
        name, sec, pos = ref
        if sec:
            return obj, sec, pos
        pair, = defs[name]
        return pair

    def find(needle, size=None):
        pair, = [p for label, items in funcs.items() if needle in label
                 and size in (None, linked[label]) for p in items]
        return pair

    def child(pair, off):
        obj, sec, pos = pair
        ref, = [s for o, _, _, s in obj.edges(sec) if o == off+pos]
        return resolve(obj, ref)

    dirs, other = find("11directories17"), find("15non_directories17")
    rows = child(dirs, 71)
    require(child(other, 71) == rows, "common rows")
    vec, bulk = child(rows, 40), child(rows, 106)
    first, later = (177, 481) if shared else (184, 461)
    require(child(vec, first) == child(vec, later), "same mapper for initial and repeated rows")
    result = {DIR: dirs, OTHER: other, ROWS: rows, MAP: child(vec, first), VEC: vec, BULK: bulk,
              INSERT: child(rows, 190), PUSH: child(bulk, 175)}
    for parent, tree, vector in [(dirs, 0x15b58c0, 0x153f470), (other, 0x15b59e0, 0x1540a40)]:
        result[tree] = child(parent, 169)
        result[vector] = child(result[tree], 67)
    for va, (obj, key, pos) in result.items():
        label, code, _ = obj.functions[key]
        require(pos == 0 and linked[label] == len(code), f"live extent {va:#x}")
    return result, resolve


def flags(code):
    # The retained branch skips the rejected string's deallocation.
    ins = list(cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64).disasm(code, 0))
    return [(i.address, i.mnemonic, j.mnemonic) for i, j in zip(ins, ins[1:])
            if i.op_str == "byte ptr [rax + 0x18], 1"]


def trace(im, rel, candidates):
    for slot, target, sites in [(0x64e0968, DIR, [0x4468eae, 0x595b553]),
                                (0x64e09d0, OTHER, [0x38c4205, 0x38c5836, 0x595b6a5])]:
        require(rel[slot] == target and all(relative(im, pc, b"\xff\x15") == slot for pc in sites),
                "listing callers")
    for tree, vector, op, branch in [(0x15b58c0, 0x153f470, "test", "jne"),
                                     (0x15b59e0, 0x1540a40, "cmp", "je")]:
        require(relative(im, tree+0x42, b"\xe8") == vector, "path collector")
        obj, key, _ = candidates[vector]
        require(flags(at(im, vector, im.exact_fde(vector)[1]-vector)) ==
                [(i, op, "jne") for i in (0x68, 0x1d0)], "target directory bit")
        require(flags(obj.functions[key][1]) == [(i, "test", branch) for i in (0x5e, 0x1c6)],
                "rebuilt directory bit")
    for off, addr in [(0x27, VEC), (0x69, BULK), (0xbd, INSERT)]:
        require(relative(im, ROWS+off, b"\xe8") == addr, "tuple collector")
    require(relative(im, ROWS+0xd2, b"\xff\x15") == 0x64e0e60 and
            rel[0x64e0e60] == 0x152d4b0, "large sort")


def check_binding(im, rel, resolve, obj, edge, addr):
    off, kind, add, ref = edge
    label = ref[0]
    extra = dict(offset=off, symbol=label, address=addr)
    require(add == -4, "PC relative operand")
    if addr in SLOTS:
        name, dest = SLOTS[addr]
        require(kind == 9 and name in label and rel[addr] == dest, f"slot {addr:#x}")
        extra["destination"] = dest
    elif addr in (COPY, MOVE, 0x64dfb50, 0x64df9f8):
        require(kind == 9 and label == import_name(im, addr), "import")
    elif addr in DIRECT:
        require(kind == 4 and DIRECT[addr] in label, f"direct {addr:#x}")
        if addr == UNWIND:
            require(import_name(im, relative(im, addr, b"\xff\x25"), True) == label, "unwind")
    else:
        require(kind == 2, "panic metadata")
        owner, sec, p = resolve(obj, ref)
        raw = owner.data[sec][p:]
        if addr in TEXT:
            msg = TEXT[addr]
            require(raw.startswith(msg) and at(im, addr, len(msg)) == msg, "assertion")
            extra["assertion"] = msg.decode()
        else:
            location = ("library/alloc/src/collections/btree/node.rs", *LOCATIONS[addr])
            require(im.location(addr, rel) == location and raw[8:24] == at(im, addr+8, 16), "node line")
            (_, k, a, r), = [row for row in owner.edges(sec) if row[0] == p]
            data, key, start = resolve(owner, r)
            length = int.from_bytes(raw[8:16], "little")
            require(k == 1 and data.data[key][start+a:start+a+length] == at(im, rel[addr], length),
                    "node file")
            extra["location"] = location
    return extra


def compare_build(root, shared):
    im = load_image()
    rel = im.relative()
    candidates, resolve = sources(root, shared)
    trace(im, rel, candidates)
    expected = {DIR, OTHER, MAP, *SORTED} if shared else set(BINDINGS)
    operands = BINDINGS | SORTED
    claimed = set(SORTED) if shared else expected
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    rows, allcode = [], bytearray()
    for va, (obj, key, _) in candidates.items():
        _, end = im.exact_fde(va)
        raw = at(im, va, end-va)
        insns = list(md.disasm(raw, va))
        require(sum(i.size for i in insns) == len(raw), "full decode")
        label, body, relocs = obj.functions[key]
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in relocs]
        result = compare(body, raw, masks) if len(body) == len(raw) else None
        require(bool(result and result["relocation_qualified"]) == (va in expected),
                f"reassess {va:#x}")
        bindings = []
        if va in expected:
            for edge, dest in zip(obj.edges(key), operands[va], strict=True):
                bindings.append(check_binding(im, rel, resolve, obj, edge, dest))
            require([b["offset"] for b in bindings] == [m["offset"] for m in masks], "mask fields")

            def qualified(data):
                return (compare(body, data, masks)["relocation_qualified"] and
                        all(va+o+4+signed(data, o) == addr
                            for (o, _, a), addr in zip(relocs, operands[va], strict=True)))

            require(qualified(raw), "operand destinations")
            for j in range(len(raw)):
                changed = bytearray(raw)
                changed[j] ^= 1
                require(not qualified(bytes(changed)), f"accepted byte {va+j:#x}")
        print(hex(va), len(raw), len(body),
              (result["raw_equal_bytes"], "raw equal, every byte tested") if bindings else "excluded")
        rows.append(dict(start=va, end=end, target_body_sha256=sha(raw), target_hex=raw.hex(),
                         instructions=len(insns), symbol=label, source_offset=len(allcode),
                         source_size=len(body), source_body_sha256=sha(body), relocations=masks,
                         comparison=result, bindings=bindings))
        allcode.extend(body)
    return dict(target_sha256=SHA256, records=rows, windows=[
        dict(start=r["start"], end=r["end"]) for r in rows if r["start"] in claimed]), allcode.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--shared", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, code = compare_build(args.directory, args.shared)
    for filename, text in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", code)]:
        path = HERE / (("shared-" if args.shared else "") + filename)
        if args.write:
            path.write_text(text)
        require(path.read_text() == text, path.name)
