"""RE-009. Reproduce the stored-row diagnostic and guard every masked operand."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-archive-admission"))
from verify_admission import (Object, SHA256, at, compare, import_name, load_image, objects,
                              relative, require, sha, signed)

ROW, ENCODE, DISPLAY, STRING, DROP = 0x26985d0, 0x26e2a80, 0x5c3ee30, 0x262da70, 0x26ae850
TAGS = {ROW: "13decode_stored17", ENCODE: "13encoded_input17",
        DISPLAY: "rmp_serde..decode..Error$u20$as$u20$core..fmt..Display",
        STRING: "6StringNtNt", DROP: "drop_in_place$LT$rmp_serde..decode..Error"}
SLOTS = {
    0x64e0a40: (TAGS[DISPLAY], DISPLAY), 0x64df6e8: ("format_inner", 0x141e3a0),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30), 0x64df508: ("memcpy", None),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab), 0x64df498: ("handle_error", 0x141e264),
    0x64df598: ("_rjem_calloc", 0x6355900), 0x64e1938: ("FastPortable", 0x1607710),
    0x64dfca8: ("from_utf8", 0x16815e0), 0x64df570: ("slice_index_fail", 0x16817e0),
    0x64df620: ("panic_bounds_check", 0x1680cbf), 0x64df6a0: ("unwrap_failed", 0x1680c30),
    0x64df6f0: ("fmt5write", 0x1680500), 0x64e0270: ("Display3fmt", 0x1688a20),
    0x64df720: ("Formatter3pad", 0x167fa70),
}
CALLS = {0x1968f20: "9any_inner", ENCODE: TAGS[ENCODE], 0x26ae520: "std..io..error..Error",
         DROP: TAGS[DROP], 0x63f0a50: "_Unwind_Resume"}
POINTERS = {STRING: TAGS[STRING], 0x5c3ed30: "Display", 0x5c3ed40: "Display",
            0x5c3ee10: "Display", 0x5c3e4f0: "Debug"}
TABLES = {0x5f2b14: 7, 0x5f2f18: 7, 0x944260: 9}
LOCATIONS = {0x64377a8: (168, 45), 0x6437778: (216, 9), 0x6437790: (55, 28)}
LENGTHS = {0x4304a5: 6, 0x5f405b: 323, 0x5f448e: 12, 0x431e54: 34, 0x4493ae: 40,
           0x44dd05: 24, 0x944323: 31, 0x4426db: 36, 0x434f0b: 32, 0x43e48f: 24, 0x944342: 20}
FIELDS = {
    0x26985d0: {73: 0x1968f20, 128: 0x26e2a80, 143: 0x64e0a40, 160: 0x262da70,
                172: 0x4304a5, 188: 0x64df6e8, 211: 0x64df4a0, 246: 0x5f2b14,
                265: 0x26ae520, 286: 0x64df508, 311: 0x64df4a0, 367: 0x64df4a0,
                380: 0x26ae850, 388: 0x63f0a50, 394: 0x64df4c0},
    0x26e2a80: {82: 0x64df498, 112: 0x64df598, 140: 0x5f405b, 155: 0x64e1938,
                235: 0x64dfca8, 275: 0x64377a8, 290: 0x64df570, 299: 0x6437778,
                308: 0x64df620, 342: 0x5f448e, 349: 0x64375c0, 356: 0x6437790,
                372: 0x64df6a0, 418: 0x64df4a0, 426: 0x63f0a50},
    0x5c3ee30: {10: 0x944260, 42: 0x5c3ed30, 61: 0x431e54, 72: 0x64df6f0,
                98: 0x64e0270, 117: 0x4493ae, 128: 0x64df6f0, 155: 0x5c3e4f0,
                174: 0x44dd05, 185: 0x64df6f0, 208: 0x944323, 242: 0x5c3ed40,
                261: 0x4426db, 272: 0x64df6f0, 300: 0x5c3ed30, 319: 0x434f0b,
                330: 0x64df6f0, 358: 0x5c3ee10, 377: 0x43e48f, 388: 0x64df6f0,
                439: 0x944342},
    0x262da70: {16: 0x64df720},
    0x26ae850: {12: 0x5f2f18, 30: 0x26ae520, 51: 0x64df4a0},
}


def diagnostic_objects(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"archive-errors"
    stem, = [p.name for p in deps.glob("archive_errors-*") if p.samefile(binary)]
    live = {s.split()[-1]: (int(s.split()[0], 16), int(s.split()[1], 16))
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary], text=True).splitlines()
            if len(s.split()) == 4}
    found = {}
    for path in sorted(deps.glob(stem+".*.o")):
        if not any(x in path.name for x in [".archive_errors.", ".node115_archive_block-", ".rmp_serde-"]):
            continue
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for label, key, pos in obj.labels:
            if key in obj.functions and not pos and label in live:
                main, code, _ = obj.functions[key]
                if live[label] != live.get(main) or live[label][1] != len(code):
                    continue
                found[label] = obj, key
    return found



def data_ref(im, rel, obj, sec, pos, dest, start, body, boundaries):
    data = obj.data[sec][pos:]
    if dest in LENGTHS:
        n = LENGTHS[dest]
        require(data[:n] == at(im, dest, n), f"literal {dest:#x}")
        if dest == 0x4304a5:
            require(data[:n] == b"\xc0\x02: \xc0\0", "separator")
        return data[:n].hex()
    require(pos == 0, "data offset")
    if dest in TABLES:
        jumps = []
        require(len(data) == 4*TABLES[dest], "table")
        for off, kind, add, (_, section, offset) in obj.edges(sec):
            require(off == 4*len(jumps) and kind == 2 and section == body, "jump relocation")
            addr = start + offset + add - off
            require(dest + signed(at(im, dest, len(data)), off) == addr and addr in boundaries,
                    "jump target")
            jumps.append(addr)
        require(len(jumps) == TABLES[dest], "truncated jumps")
        return jumps
    if dest in LOCATIONS:
        (off, kind, add, (_, section, offset)), = obj.edges(sec)
        require((off, kind) == (0, 1) and len(data) == 24, "location pointer")
        name = obj.data[section][offset+add:offset+add+int.from_bytes(data[8:16], "little")]
        suffix = "base64-0.20.0/src/encode.rs"
        path, line, col = im.location(dest, rel)
        require(name.endswith(suffix.encode()) and path.endswith(suffix), "vendor suffix")
        require((line, col) == LOCATIONS[dest] and data[16:] == at(im, dest+16, 8), "location")
        return [suffix, line, col]
    require(dest == 0x64375c0 and len(data) == 32 and data[8:24] == at(im, dest+8, 16), "vtable")
    entries = []
    for (off, kind, add, (name, _, offset)), (slot, addr, tag) in zip(
            obj.edges(sec), [(0, 0x26b06b0, "drop_in_place"), (24, 0x262d990, "Debug")], strict=True):
        require((off, kind, add, offset) == (slot, 1, 0, 0) and rel[dest+off] == addr
                and "FromUtf8Error" in name and tag in name, "vtable pointer")
        entries.append([slot, addr, name])
    return entries


def select(exports, va):
    result, = {v for n, v in exports.items() if TAGS[va] in n and ".llvm." not in n
               and (va != STRING or "fmt7Display" in n)}
    return result


def verify(directory):
    im = load_image()
    rel = im.relative()
    for addr, (name, dst) in SLOTS.items():
        if dst is None:
            require(import_name(im, addr) == name, "import")
        else:
            require(rel[addr] == dst, f"slot {addr:#x}")
    require(import_name(im, relative(im, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume", "PLT")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    probe, native = diagnostic_objects(directory), objects(directory)
    recorded = json.loads((HERE/"records.json").read_text())["excluded"]
    alternatives = []
    for exports, va, size in [(probe, ENCODE, 12), (native, ROW, 401)]:
        obj, key = select(exports, va)
        symbol, code, fields = obj.functions[key]
        if va == ENCODE and len(code) != size:
            # Codegen-unit partitioning decides whether the isolated build keeps
            # the 12-byte forwarding stub (recorded; 32, 64 or 256 units) or
            # inlines the engine (Cargo's default 16). The inlined body must be
            # the native build's encoder, which is compared below.
            other, other_key = select(native, ENCODE)
            require(obj.functions[key][1:] == other.functions[other_key][1:],
                    "repeat alternate build comparison")
            saved, = [row for row in recorded if row["start"] == va]
            alternatives.append(saved)
            continue
        require(len(code) == size, "repeat alternate build comparison")
        alternatives.append(dict(start=va, symbol=symbol, source_hex=code.hex(), fields=fields))
    records, rebuilt = [], bytearray()
    for start, edges in FIELDS.items():
        obj, key = select(native if start == ENCODE else probe, start)
        label, source, fields = obj.functions[key]
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        ins = list(md.disasm(raw, start))
        require(len(raw) == len(source) == sum(i.size for i in ins) and obj.data[key] == source,
                "extent")
        boundaries = {i.address for i in ins}
        refs = []
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        require([o for o, _, _ in fields] == list(edges), "relocations")
        for field, (off, kind, add, (name, sec, pos)) in zip(fields, obj.edges(key), strict=True):
            require((off, kind, add) == field and add == -4, "RELA")
            dest = edges[off]
            op, = [i for i in ins if i.address+i.size == start+off+4]
            require(source[off:off+4] == bytes(4) and start+off+4+signed(raw, off) == dest,
                    "displacement")
            payload = None
            if dest in SLOTS:
                require(kind == 9 and op.disp_size == 4 and op.mnemonic in ("call", "jmp", "mov")
                        and SLOTS[dest][0] in name, f"slot operand {dest:#x}")
            elif dest in CALLS:
                require(kind == 4 and op.mnemonic in ("call", "jmp") and op.imm_size == 4
                        and CALLS[dest] in name, "direct operation")
            else:
                require(kind == 2 and op.mnemonic == "lea" and op.disp_size == 4, "address")
                if dest in POINTERS:
                    require(sec in obj.functions and POINTERS[dest] in name and not pos, "callback")
                else:
                    payload = data_ref(im, rel, obj, sec, pos, dest, start, key, boundaries)
            refs.append(dict(site=op.address, symbol=name, destination=dest, data=payload))
        result = compare(source, raw, masks)
        require(result["relocation_qualified"], "body mismatch")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            covered = [o for o in edges if o <= i < o+4]
            require(compare(source, bad, masks)["relocation_qualified"] == bool(covered), "mask")
            if covered:
                off, = covered
                require(start+off+4+signed(bad, off) != edges[off], "redirect")
        records.append(dict(start=start, end=end, instructions=len(ins), symbol=label,
                            target_hex=raw.hex(), target_body_sha256=sha(raw),
                            source_offset=len(rebuilt), source_size=len(source),
                            source_body_sha256=sha(source), comparison=result,
                            relocations=masks, references=refs))
        rebuilt.extend(source)
    return dict(target_sha256=SHA256, capstone=cs.__version__, records=records,
                slots=SLOTS, excluded=alternatives), rebuilt.hex()+"\n"


def same_export(saved, fresh):
    # The probe's first-party crates are path dependencies outside this packet's
    # workspace, so Cargo hashes their absolute checkout path into crate metadata.
    # Legacy symbol hashes (17h<16 hex>E), ThinLTO .llvm.<N> suffixes and
    # anonymous constant labels (anon.<32 hex>.<N>) therefore differ between
    # clones; every other byte must match.
    def stable(text):
        text = re.sub(r"anon\.[0-9a-f]{32}\.[0-9]+", "anon", text)
        return re.sub(r"17h[0-9a-f]{16}E", "17hE", re.sub(r"\.llvm\.[0-9]+", ".llvm", text))
    return stable(saved) == stable(fresh)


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
        if args.write and not same_export((HERE/path).read_text(), body):
            (HERE/path).write_text(body)
        require(same_export((HERE/path).read_text(), body), path)


if __name__ == "__main__":
    main()
