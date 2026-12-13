"""RE-009. Archive reader to owned pin, borrowed value and options release."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in (
    "RE-009-node115-archive-admission", "RE-009-node115-native-block-reads")]
from verify_admission import objects
from verify_reads import GET, POINT, inspect
from verify_keys import check, inventory
from verify import (Object, SHA256, at, compare, import_name, load_image, relative, require,
                    sections, sha, signed)

VALUE, DROP, RESUME, MESSAGE = 0x5d35050, 0x29edc80, 0x63f0a50, 0x602622
ACCESS = "rocksdb_pinnableslice_value"
SLOTS = {
    0x64e61a0: ("rocksdb_readoptions_create", 0x5d34c90),
    0x64e6f60: ("rocksdb_get_pinned", 0x5d34e40),
    0x64df698: ("strlen", None), 0x64df640: ("from_utf8_lossy", 0x141ca00),
    0x64df498: ("handle_error", 0x141e264), 0x64df480: ("_rjem_malloc", 0x6355830),
    0x64df508: ("memcpy", None), 0x64e20d8: ("free", None),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64e5b88: ("rocksdb_readoptions_destroy", 0x5d34d20),
    0x64e61b0: (ACCESS, VALUE), 0x64e61b8: ("rocksdb_pinnableslice_destroy", 0x5d35010),
}
FIELDS = {
    GET: {45: 0x64e61a0, 110: 0x64e6f60, 133: 0x64df698, 150: 0x64df640,
          215: 0x64df498, 228: 0x64df480, 247: MESSAGE, 261: 0x64df508, 339: 0x64df480,
          366: 0x64df508, 430: 0x64e20d8, 470: 0x64df4a0, 479: 0x64e5b88,
          554: 0x64df4a0, 564: DROP, 572: RESUME},
    DROP: {23: 0x64e5b88, 48: 0x64df4a0, 81: 0x64df4a0},
    VALUE: {},
}


def linked_value(binary, code):
    symbol, = [s.split() for s in subprocess.check_output(
        ["nm", "-S", "--defined-only", binary], text=True).splitlines() if s.endswith(" "+ACCESS)]
    start, length = [int(s, 16) for s in symbol[:2]]
    require(symbol[2] == "T" and length == len(code), "linked symbol")
    data = binary.read_bytes()
    text, = [s for s in sections(data) if s["name"] == ".text"]
    pos = start - text["address"]
    require(0 <= pos <= text["size"]-length, "outside text")
    pos += text["offset"]
    require(data[pos:pos+length] == code, "linked binding")


def sources(directory):
    exports = objects(directory)
    point, = {v for n, v in exports.items() if "BlockReader5point17" in n}
    obj, key = point
    edges = {o: (k, a, ref) for o, k, a, ref in obj.edges(key)}
    for off, slot in [(110, 0x64e61b0), (220, 0x64e61b8), (245, 0x64e61b8)]:
        require(edges[off][:2] == (9, -4) and edges[off][2][0] == SLOTS[slot][0], "pin operation")
    require(edges[129][:2] == (9, -4) and "6stored13decode_stored17" in edges[129][2][0], "decoder")
    symbol, _, pos = edges[62][2]
    require(edges[62][:2] == (4, -4) and not pos and "10get_pinned17" in symbol, "point call")
    get = exports[symbol]
    obj, key = get
    (label, section, pos), = [r for o, k, a, r in obj.edges(key) if (o, k, a) == (564, 4, -4)]
    require(not pos and "ReadOptions" in label, "drop")
    drop = (obj, section) if section else exports[label]
    require(exports[label] == drop, "live local options drop")
    native = Object((directory/"pin-c.o").read_bytes())
    value, = [(native, k) for k, (n, _, _) in native.functions.items() if n == ACCESS]
    for exe in ("release/archive-admission", "check-pins"):
        linked_value(directory/exe, native.functions[value[1]][1])
    return {POINT: point, GET: get, DROP: drop, VALUE: value}


def verify(directory):
    im = load_image()
    check(im)
    inspect(im)
    fdes = inventory(im)
    rel = im.relative()
    for addr, (name, dst) in SLOTS.items():
        if dst is None:
            require(import_name(im, addr) == name, "import")
        else:
            require(rel[addr] == dst, "slot")
    require(import_name(im, relative(im, RESUME, b"\xff\x25"), True) == "_Unwind_Resume", "unwind")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    records, rebuilt = [], bytearray()
    for start, (obj, section) in sources(directory).items():
        label, source, fields = obj.functions[section]
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        ins = list(md.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw), "incomplete disassembly")
        refs = []
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        result = None
        if start == POINT:
            require(len(source) == 257 and len(raw) == 394, "recheck point")
        else:
            require(len(source) == len(raw) and obj.data[section] == source, "extent")
            if start == VALUE:
                require(im.blob.count(raw) == 1 and not fields, "binding uniqueness")
            edges = FIELDS[start]
            require([o for o, _, _ in fields] == list(edges), "relocations")
            for field, (off, kind, add, (name, sec, pos)) in zip(fields, obj.edges(section), strict=True):
                require((off, kind, add) == field and add == -4, "RELA")
                dest = edges[off]
                op, = [i for i in ins if i.address+i.size == start+off+4]
                require(source[off:off+4] == bytes(4) and start+off+4+signed(raw, off) == dest,
                        "displacement")
                if dest == MESSAGE:
                    require(kind == 2 and op.mnemonic == "lea" and op.disp_size == 4, "message")
                    require(obj.data[sec][pos:] == at(im, dest, 152), "message bytes")
                elif dest in SLOTS:
                    require(kind == 9 and op.disp_size == 4 and op.mnemonic in ("call", "jmp")
                            and SLOTS[dest][0] in name, "indirect operation")
                else:
                    require(kind == 4 and op.mnemonic == "call" and op.imm_size == 4 and
                            {DROP: "ReadOptions", RESUME: "_Unwind_Resume"}[dest] in name, "call")
                refs.append(dict(site=op.address, symbol=name, destination=dest))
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
    return dict(target_sha256=SHA256, capstone=cs.__version__, fdes=fdes, records=records,
                slots=SLOTS, message_hex=at(im, MESSAGE, 152).hex()), rebuilt.hex()+"\n"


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
    for path, body in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)]:
        if args.write:
            (HERE/path).write_text(body)
        require((HERE/path).read_text() == body, path)


if __name__ == "__main__":
    main()
