"""RE-009. Follow the current EVM snapshot through both directory branches."""
import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import (Object, SHA256, at, compare, import_name, load_image, relative,
                    require, sha, signed)
sys.path.insert(1, str(HERE.parent / "RE-009-node115-rocksdb-checkpoint-properties"))
from verify_properties import stable

SAVE, SIDECAR, UPDATE, WRITE = 0x38c2e00, 0x38c2580, 0x160b3a0, 0x422f030
NAMES = {SAVE: "7Current4save17", SIDECAR: "7Current7sidecar17",
         UPDATE: "6blake36Hasher6update17", WRITE: "20current_evm_snapshot5write17"}
DIRECT = {0x1692ca0: "6direct17", SIDECAR: NAMES[SIDECAR], WRITE: NAMES[WRITE],
          0x63f0a50: "_Unwind_Resume", 0x160b0e0: "merge_cv_stack",
          0x160a100: "compress_subtree_wide", 0x160a860: "compress_parents_parallel"}
SLOTS = {
    0x64df508: ("memcpy", None), 0x64df750: ("memset", None),
    0x64df488: ("Platform6detect", 0x160bee0), 0x64df510: (NAMES[UPDATE], UPDATE),
    0x64df518: ("Hasher8finalize", 0x160bcd0), 0x64df498: ("handle_error", 0x141e264),
    0x64e2080: ("9automatic17", 0x1692ff0), 0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df9f0: ("Once4call", 0x5c87d50), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df6e8: ("format_inner", 0x141e3a0), 0x64e1948: ("ChunkState6update", 0x1609ab0),
    0x64e1950: ("blake3_compress_in_place_sse41", 0x633fac0),
    0x64e1958: ("blake3_compress_in_place_avx512", 0x6345bc0),
    0x64e1960: ("portable17compress_in_place", 0x160d200),
    0x64e1968: ("blake3_compress_in_place_sse2", 0x633d0c0),
    0x64df570: ("slice_index_fail", 0x16817e0),
    0x64df520: ("panic_const_add_overflow", 0x1681da0),
    0x64df848: ("panic_const_sub_overflow", 0x1681e40),
    0x64df870: ("panic_const_mul_overflow", 0x1681dc0),
    0x64df6a0: ("unwrap_failed", 0x1680c30),
}
# Displacement targets in object relocation order, including repeated calls.
DEST = {
    SAVE: (0x64f01d8, 0x64df508, 0x64df488, 0x457ae0, 0x457af0, 0x64df510, 0x64df518,
           0x457ae0, 0x457af0, 0x457ae0, 0x457af0, 0x1692ca0, 0x64df498, 0x64e2080,
           0x64df480, 0x64df508, SIDECAR, 0x64f01c0, 0x64f01d8, 0x63fe250, 0x63fe278,
           0x64df9f0, 0x64df498, 0x64df4a0, 0x63f0a50),
    SIDECAR: (0x1699c10, 0x44f3c9, 0x64df6e8, 0x64df508, 0x646e800, WRITE,
              0x64df4a0, 0x64df4a0, 0x63f0a50),
    UPDATE: (0x64e1948, 0x46ab24, 0x64e1950, 0x64e1958, 0x64e1960, 0x64e1968,
             0x160b0e0, 0x64e1948, 0x46ab38, 0x64e1950, 0x64df750, 0x160a100, 0x160a860,
             0x64df508, 0x160b0e0, 0x160b0e0, 0x64e1958, 0x64e1960, 0x64e1968,
             0x160b0e0, 0x64e1948, 0x160b0e0, 0x64035c8, 0x64df570, 0x64035b0,
             0x64df570, 0x6403598, 0x64df570, 0x64036d0, 0x64df570, 0x6403700,
             0x64df570, 0x64036a0, 0x64df848, 0x6403688, 0x64df870, 0x64036e8, 0x64df520,
             0x46ab69, 0x6403370, 0x6403718, 0x64df6a0, 0x46ab69, 0x6403370, 0x6403718,
             0x64df6a0, 0x64036b8, 0x64df520, 0x6403658, 0x64df848, 0x6403670, 0x64df520),
}
CALLERS = (0x269aba9, 0x269ae57, 0x3915d57, 0x4e359c7, 0x4e35c47, 0x4e35ec9,
           0x4e3616b, 0x4e363f9)


def decode(im, md, start):
    _, end = im.exact_fde(start)
    raw = at(im, start, end-start)
    ops = list(md.disasm(raw, start))
    require(sum(i.size for i in ops) == len(raw), "FDE decode")
    return raw, ops


def inspect(im, md):
    rel = im.relative()
    require(rel[0x64e61d0] == SAVE, "save slot")
    require(import_name(im, relative(im, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    segment = im.named[".text"]
    base = segment["address"]
    text = at(im, base, segment["size"])
    refs = tuple(base+m.start() for m in re.finditer(rb"\xff[\x15\x25]", text)
                 if base+m.end()+4+signed(text, m.end()) == 0x64e61d0)
    require(refs == CALLERS, "call/jump slot references")
    facts, sites = {}, {}
    for start in [im.fde(c)[0] for c in CALLERS]+[0x1692ca0, 0x1692ff0, 0x38c2690, SAVE, SIDECAR]:
        raw, ops = decode(im, md, start)
        facts[start] = dict(end=start+len(raw), sha256=sha(raw))
        sites.update({i.address: i for i in ops})
    for addr in CALLERS:
        require(sites[addr].mnemonic == "call", "caller")
    for addr, dest in [(0x3915d6d, 0x4468e30), (0x38c3111, 0x1692ca0), (0x38c3192, SIDECAR),
                       (0x38c292d, SIDECAR), (0x38c263b, WRITE), (0x169314e, 0x1692ca0),
                       (0x1692e02, 0x1698c00), (0x1692e77, 0x1696b90)]:
        require(sites[addr].mnemonic == "call" and sites[addr].op_str == hex(dest), "helper")
    for addr, dest in [(0x1693036, 0x1500d20), (0x1692e90, 0x1505a50), (0x38c3133, 0x1692ff0)]:
        require(rel[relative(im, addr, b"\xff\x15")] == dest, "marker or height")
    selected = (0x3915d55, 0x3915d57, 0x3915d6d, 0x269ab93, 0x269ab9a, 0x269ab9d, 0x269aba9,
                0x4e363e3, 0x4e363ea, 0x4e363ed, 0x4e363f9, 0x38c28e4, 0x38c28ff, 0x38c2914,
                0x38c291c, 0x38c292d, 0x38c293a, 0x1693036, 0x1693056, 0x1693117, 0x169314e,
                0x1692cd9, 0x1692cfb, 0x1692e02, 0x1692e77, 0x1692e90, 0x1692ea1)
    return dict(slot=0x64e61d0, callers=refs, fdes=facts,
                sites={k: (sites[k].bytes.hex(), sites[k].mnemonic, sites[k].op_str) for k in selected})


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"current-evm-snapshot"
    stem, = [p.name for p in deps.glob("current_evm_snapshot-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    selected, definitions = {}, {}
    for path in sorted(deps.glob(stem+".*.rcgu.o")):
        if ".current_evm_snapshot." not in path.name and ".blake3-" not in path.name:
            continue
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sym, key, pos in obj.labels:
            if key and sym.startswith("anon."):
                definitions[sym] = obj.data[key][pos:]
        for sec, (name, code, _) in obj.functions.items():
            if live.get(name) != len(code):
                continue
            for va, needle in NAMES.items():
                if needle in name:
                    require(va not in selected, "duplicate live object, use a fresh target directory")
                    selected[va] = obj, sec
    require(selected.keys() == NAMES.keys(), "live exports")
    return selected, definitions


def data(im, rel, obj, label, key, pos, add, dest, definitions, code):
    if dest in (0x457ae0, 0x457af0):
        iv = at(im, 0x457ae0, 32)
        require(definitions[label][:32] == iv and add+4 == dest-0x457ae0, "IV")
        return dict(iv=iv.hex())
    if dest == 0x1699c10:
        require("Display$GT$3fmt" in label and add == -4, "directory formatting")
        return dict(formatter="str")
    raw = obj.data[key]
    if dest in (0x64f01c0, 0x64f01d8, 0x63fe250, 0x6403370):
        base = 0x64f01c0 if dest == 0x64f01d8 else dest
        require(raw == at(im, base, len(raw)) and base+add+4 == dest and not pos, "static layout")
        if base == 0x64f01c0:
            require("BUILD_MODE" in label and len(raw) == 32, "build mode")
            members = [(0, 0x1568de0, "call_once")]
        elif base == 0x63fe250:
            require(len(raw) == 40, "Once vtable")
            members = [(24, 0x1568980, "call_once"), (32, 0x155fd80, "call_once_force")]
        else:
            require(len(raw) == 32 and rel[0x6403808] == 0x46ac31 and
                    at(im, 0x46ac31, 21) == b"insufficient capacity", "capacity diagnostic")
            members = [(24, 0x160c430, "CapacityError")]
        for (off, addr, tag), (o, kind, a, (symbol, _, _)) in zip(members, obj.edges(key), strict=True):
            require((o, kind, a) == (off, 1, 0) and tag in symbol and rel[base+off] == addr,
                    "static pointer")
        return dict(base=base, members=members)
    if dest in (0x46ab24, 0x46ab38):
        require(raw == bytes(40) and add+4 == dest-0x46ab24, "dispatch tables")
        entries = []
        for i, (off, kind, a, (_, section, offset)) in enumerate(obj.edges(key)):
            require(off == i*4 and kind == 2 and section == code and not offset, "jump relocation")
            address = 0x46ab24+off
            target = address+signed(at(im, address, 4), 0)
            require(target == UPDATE+a and 0 <= a < len(obj.data[code]), "dispatch target")
            entries.append(target-(off % 20))
        require(len(entries) == 10, "jump count")
        return dict(arms=entries)
    require(add == -4, "data addend")
    if dest in (0x44f3c9, 0x46ab69):
        literal = b"\xc0\x0f/lt_hashes.json\0" if dest == 0x44f3c9 else b"called `Result::unwrap()` on an `Err` value"
        require(raw[pos:pos+len(literal)] == at(im, dest, len(literal)) == literal, "literal")
        return dict(literal=literal.hex())
    target_path, line, column = im.location(dest, rel)
    require(len(raw) == 24 and not pos, "source location")
    (o, kind, a, (_, string, start)), = obj.edges(key)
    length, row, col = struct.unpack_from("<QII", raw, 8)
    name = obj.data[string][start+a:start+a+length].decode()
    require((o, kind) == (0, 1), "location pointer")
    if dest == 0x646e800:
        require((target_path, line, column) == ("l1/src/evm/hash.rs", 68, 27) and
                name.endswith("probe.rs") and "write(" in (HERE/"probe.rs").read_text().splitlines()[row-1],
                "writer caller")
        source = ("probe.rs", row, col)
    else:
        require((row, col) == (line, column), "source coordinates")
        if dest == 0x63fe278:
            require(name.endswith("library/std/src/sync/once.rs") and name.endswith(target_path), "once")
            source = (target_path, row, col)
        else:
            require(name.endswith("blake3-1.7.0/src/lib.rs") and target_path.endswith("/blake3/src/lib.rs"),
                    "BLAKE3 source")
            source = ("blake3-1.7.0/src/lib.rs", row, col)
    return dict(target=(target_path, line, column), source=source)


def verify(directory):
    im = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    rel = im.relative()
    evidence = inspect(im, md)
    exports, definitions = sources(directory)
    records, rebuilt = [], bytearray()
    for start in NAMES:
        obj, section = exports[start]
        label, source, fields = obj.functions[section]
        raw, ins = decode(im, md, start)
        require(obj.data[section] == source, "FUNC extent")
        refs = []
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        result = None
        if start in DEST:
            dests = DEST[start]
            result = compare(source, raw, masks)
            require(result["relocation_qualified"], "body")
            decoded = {op.address: op for op in ins}
            for field, (off, kind, add, (name, sec, pos)), dest in zip(
                    fields, obj.edges(section), dests, strict=True):
                require((off, kind, add) == field and source[off:off+4] == bytes(4), "object field")
                require(start+off+4+signed(raw, off) == dest, "displacement")
                op, = [i for i in ins if i.address+i.size == start+off+4]
                ref = dict(site=op.address, symbol=stable(name), destination=dest)
                if dest in DIRECT:
                    require(kind == 4 and add == -4 and not pos and DIRECT[dest] in name and
                            op.mnemonic == "call" and op.imm_size == 4, "direct edge")
                    if dest in exports:
                        require((obj, sec) == exports[dest], "local edge")
                else:
                    require(op.disp_size == 4 and "rip" in op.op_str, "RIP field")
                    if dest in SLOTS:
                        tag, resolved = SLOTS[dest]
                        require(kind == 9 and add == -4 and not pos and tag in name, "slot label")
                        if resolved:
                            require(rel[dest] == resolved, "slot address")
                            ref["resolved"] = resolved
                        else:
                            require(import_name(im, dest) == tag, "import")
                        if resolved == UPDATE:
                            other, func = exports[UPDATE]
                            require(name == other.functions[func][0], "update linkage")
                    else:
                        require(kind == 2, "data kind")
                        ref.update(data(im, rel, obj, name, sec, pos, add, dest, definitions, section))
                        require(all(arm in decoded for arm in ref.get("arms", [])), "switch boundary")
                refs.append(ref)
            for i in range(len(raw)):
                bad = bytearray(raw)
                bad[i] ^= 1
                covered = [(f[0], dest) for f, dest in zip(fields, dests) if f[0] <= i < f[0]+4]
                require(compare(source, bad, masks)["relocation_qualified"] == bool(covered), "mask")
                if covered:
                    (off, expected), = covered
                    require(start+off+4+signed(bad, off) != expected, "redirect")
        else:
            require(start == WRITE and len(source) != len(raw), "writer extent")
        records.append(dict(start=start, end=start+len(raw), instructions=len(ins), symbol=stable(label),
                            target_hex=raw.hex(), target_body_sha256=sha(raw),
                            source_offset=len(rebuilt), source_size=len(source),
                            source_body_sha256=sha(source), comparison=result,
                            relocations=masks, references=refs))
        rebuilt.extend(source)
    return dict(target_sha256=SHA256, capstone=cs.__version__, evidence=evidence,
                records=records), rebuilt.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.directory)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["source_size"], row["end"]-row["start"],
              (c["raw_equal_bytes"], "raw equal, all byte changes rejected") if c else "excluded")
    for path, body in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
