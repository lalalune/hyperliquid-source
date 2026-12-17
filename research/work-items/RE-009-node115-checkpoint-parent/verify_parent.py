"""Bind the shared checkpoint directory preflight to both hub profiles."""
import argparse
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
HUB = HERE.parent / "RE-009-node115-db-hub-ownership"
sys.path.insert(0, str(HERE.parent / "RE-009-node115-archive-joins"))
from verify_join import (Image, Object, PANIC, SHA256, UNWIND, at, compare, destination,
                         import_name, load_image, relative, require, sha, signed)

PARENT, ERROR, DISPLAY, FORMAT = 0x15020f0, 0x1500b90, 0x15ebba0, 0x150d950
MESSAGE = b"\x0censure_dirs \xc0\x02: \xc0\x00"
DROP = (0x150c590, None, "io..error..Error")
ROLES = {PARENT: "Checkpoint and hub parent directory preparation", ERROR: "Directory error",
         DISPLAY: "Display directory path", FORMAT: "Format anyhow error"}
FIELDS = {
    PARENT: {
        64: (0x64e0938, 0x5cab560, "DoubleEndedIterator9next_back"),
        84: (0x64e09b0, 0x5c8e8c0, "Components7as_path"),
        101: (0x64dfca8, 0x16815e0, "9from_utf8"),
        138: (0x64e0928, 0x1500a60, "6is_dir"),
        172: (0x64e0940, 0x5c8f4c0, "DirBuilder7__create"),
        198: (ERROR, None, "11ensure_dirs28_"),
    },
    ERROR: {
        18: (DISPLAY, "address", "fmt..Display"), 40: (0x64df4b0, 0x5ca84b0, "Display3fmt"),
        52: (0x431532, "message", "anon."), 62: (FORMAT, None, "10format_err"),
        75: DROP, 97: DROP, 105: UNWIND, 111: PANIC,
    },
    DISPLAY: {15: (0x64df720, 0x167fa70, "Formatter3pad")},
    FORMAT: {26: (0x64df6e8, 0x141e3a0, "12format_inner"),
             34: (0x14cbdd0, None, "Error$GT$3msg"), 54: (0x14cbe40, None, "Error$GT$3msg")},
}
CALLERS = [(0x4e33ef0, 0x4e33fdc), (0x38b3ad0, 0x38b3b70),
           (0x422f320, 0x422f510), (0x422f030, 0x422f221)]


def extent(img, start):
    return at(img, start, img.exact_fde(start)[1]-start)


def checked(addr, code, raw, masks):
    result = compare(code, raw, masks)
    require(result["relocation_qualified"], f"instruction mismatch at {addr:#x}")
    for off, (dest, _, _) in FIELDS[addr].items():
        require(addr+off+4+signed(raw, off) == dest, "displacement")
    return result


def previous(node):
    report = json.loads((HUB/"records.json").read_bytes())
    require(report["target_sha256"] == SHA256, "previous target")
    old, = [r for r in report["records"] if r["start"] == PARENT]
    offset = old["source_offset"]
    buf = bytes.fromhex((HUB/"rebuilt.hex").read_text())
    source = buf[offset:offset+old["source_size"]]
    target = extent(node, PARENT)
    result = compare(source, target, old["relocations"])
    require(sha(source) == old["source_body_sha256"] and sha(target) == old["target_body_sha256"]
            and result["non_relocation_difference_offsets"] == [105, 108, 109], "prior negative")
    require(source[105:111].hex() == "803c2400750a" and target[105:111].hex() == "833c2401740a",
            "UTF-8 discriminant")
    separate = json.loads((HERE/"separate-binding.json").read_bytes())
    alt = bytes.fromhex(separate["source_hex"])
    comparison = compare(alt, target, separate["relocations"])
    require(separate["target_sha256"] == SHA256 and comparison == separate["comparison"]
            and alt[105:111] == target[105:111] and len(comparison["non_relocation_difference_offsets"]) == 53,
            "separate temporary")
    return result


def verify(binary):
    node = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    for parent, site in CALLERS:
        ops = {i.address: i for i in md.disasm(extent(node, parent), parent)}
        require(ops[site].mnemonic == "call" and relative(node, site, b"\xff\x15") == 0x64e0028
                and node.relative()[0x64e0028] == PARENT, "preflight call")
    linked = Image(binary.read_bytes())
    names = {}
    for line in subprocess.check_output(["nm", "-S", binary], text=True).splitlines():
        if len(line.split()) == 4:
            addr, size, _, name = line.split()
            names.setdefault(int(addr, 16), {})[name] = int(size, 16)
    deps = binary.parent/"deps"
    stem, = [p.name for p in deps.glob("parent-????????????????") if p.samefile(binary)]
    f, = [p for p in deps.glob(stem+".parent.*.rcgu.o") if p.read_bytes().startswith(b"\x7fELF")]
    obj = Object(f.read_bytes())
    entry, = [va for va, group in names.items() if any("6parent11ensure_dirs17h" in n for n in group)]
    live = {PARENT: entry}
    bodies, rows = bytearray(), []
    for start, expected in FIELDS.items():
        va = live[start]
        raw = extent(node, start)
        sec, = [s for s, (n, c, _) in obj.functions.items() if names[va].get(n) == len(raw)]
        symbol, code, rels = obj.functions[sec]
        require(code == obj.data[sec] and len(raw) == len(code) == len(extent(linked, va)), "extent")
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        require([o for o, _, _ in rels] == list(expected) and
                compare(code, extent(linked, va), masks)["relocation_qualified"], "linked object")
        ins = list(md.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw), "incomplete decode")
        refs = []
        for field, (o, k, a, (label, key, pos)) in zip(rels, obj.edges(sec), strict=True):
            target, resolved, tag = expected[o]
            kind = 2 if isinstance(resolved, str) else 4 if resolved is None else 9
            require((o, k, a) == field == (o, kind, -4) and code[o:o+4] == bytes(4)
                    and tag in label, "object field")
            op, = [i for i in ins if i.address+i.size == start+o+4]
            require((op.imm_size if k == 4 else op.disp_size) == 4, "operand width")
            ld = destination(linked, va, o)
            ref = dict(offset=o, destination=target, resolved=resolved, symbol=label)
            if resolved == "message":
                require(at(node, target, len(MESSAGE)) == at(linked, ld, len(MESSAGE))
                        == obj.data[key][pos:pos+len(MESSAGE)] == MESSAGE, "format bytes")
                ref["literal"] = MESSAGE.hex()
            elif target == UNWIND[0]:
                for img, stub in ((node, target), (linked, ld)):
                    require(import_name(img, relative(img, stub, b"\xff\x25"), True) == tag, "PLT")
            else:
                if k == 9:
                    require(node.relative()[target] == resolved, "GOT")
                    ld = linked.relative()[ld]
                name = label.removeprefix(".text.unlikely.").removeprefix(".text.")
                require(name in names[ld], f"linked {name}")
                if target in FIELDS:
                    require(live.setdefault(target, ld) == ld, "inconsistent child")
                if target in (0x64e0928, DROP[0], 0x14cbdd0, 0x14cbe40):
                    ref["sizes"] = [len(extent(node, resolved or target)), len(extent(linked, ld))]
            refs.append(ref)
        comparison = checked(start, code, raw, masks)
        for i in range(len(raw)):
            changed = bytearray(raw)
            changed[i] ^= 1
            try:
                checked(start, code, changed, masks)
            except ValueError:
                continue
            raise ValueError(f"accepted {start+i:#x}")
        rows.append(dict(start=start, end=start+len(raw), role=ROLES[start], symbol=symbol,
                         target_hex=raw.hex(), target_body_sha256=sha(raw),
                         source_offset=len(bodies), source_body_sha256=sha(code),
                         relocations=masks, references=refs, comparison=comparison))
        bodies.extend(code)
    return dict(target_sha256=SHA256, calls=CALLERS, records=rows,
                previous=previous(node)), bodies.hex()+"\n"
if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, text = verify(args.binary)
    for filename, value in (("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", text)):
        path = HERE/filename
        if args.write:
            path.write_text(value)
        require(path.read_text() == value, filename)
    print(SHA256, "Capstone", cs.__version__)
    for row in report["records"]:
        c = row["comparison"]
        print(hex(row["start"]), row["role"], c["bytes"], c["raw_equal_bytes"], "raw equal,",
              len(row["references"]), "operands, all byte mutations rejected")
