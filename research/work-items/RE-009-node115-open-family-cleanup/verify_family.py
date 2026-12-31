"""RE-009. Default-family open and exceptional RocksDB cleanup on Linux x86-64."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-owned-native-open"))
from verify_open import (OPEN, SHA256, SLOTS, Object, at, body, compare, load_image, relative,
                         require, sha, signed)
from verify import import_name

ERROR, NAMES, HANDLES, OPTIONS = 0x3d57fc0, 0x3dd6870, 0x5c409d0, 0x3d92480
VECTOR, OTHER_VECTOR = 0x3d95ba0, 0x3d5bb40
DESCRIPTOR, OTHER_DESCRIPTOR = 0x3d5a400, 0x3d92f50
BLOCK, STRINGS, OTHER_STRINGS, PAIRS = 0x3d53fc0, 0x3d93cf0, 0x3d5a8d0, 0x5c40b70
NEW = (OPEN, DESCRIPTOR, OTHER_DESCRIPTOR, VECTOR, OTHER_VECTOR, BLOCK, STRINGS, OTHER_STRINGS, PAIRS)
# These parents and the Error drop have independent owners. Follow through
# the actual reference, including local copies of the same monomorphization.
LINKS = {
    OPEN: {168: 0x37bee70, 371: 0x3dc2360, 389: 0x457d4d0, 586: ERROR, 670: OPTIONS,
           734: OPTIONS, 866: OPTIONS, 1294: NAMES, 2707: 0x3901200, 2978: OPTIONS,
           3486: HANDLES, 3650: OPTIONS, 4082: OPTIONS, 4348: 0x3905a40, 4443: 0x3905a40,
           4786: DESCRIPTOR, 4919: ERROR, 4961: OTHER_DESCRIPTOR, 5005: OTHER_DESCRIPTOR,
           5064: VECTOR, 5101: OTHER_DESCRIPTOR, 5197: OPTIONS, 5277: OPTIONS,
           5357: OTHER_DESCRIPTOR, 5407: 0x63f0a50, 5557: OTHER_STRINGS, 5567: OTHER_VECTOR,
           5583: 0x3932b60, 5625: 0x3d5b7d0, 5643: OTHER_VECTOR, 5651: 0x63f0a50},
    DESCRIPTOR: {174: BLOCK, 182: 0x63f0a50}, OTHER_DESCRIPTOR: {40: OPTIONS},
    VECTOR: {65: OPTIONS, 174: OTHER_DESCRIPTOR, 211: 0x63f0a50},
    OTHER_VECTOR: {65: OPTIONS, 174: OTHER_DESCRIPTOR, 211: 0x63f0a50},
    NAMES: {202: STRINGS}, HANDLES: {404: PAIRS},
}
TAGS = {0x37bee70: "4fold", 0x3dc2360: "9from_iter", 0x457d4d0: "8to_cpath",
        ERROR: "io..error..Error", OPTIONS: "db_options..OptionsMustOutliveDB",
        NAMES: "9from_iter", HANDLES: "9from_iter", 0x3901200: "6insert",
        0x3905a40: "10dying_next", 0x3932b60: "4drop17", 0x3d5b7d0: "OptionsMustOutliveDB",
        BLOCK: "BlockBasedOptionsMustOutliveDB", STRINGS: "CString", OTHER_STRINGS: "CString",
        PAIRS: "ColumnFamily$RP$", 0x63f0a50: "_Unwind_Resume",
        **dict.fromkeys((DESCRIPTOR, OTHER_DESCRIPTOR, VECTOR, OTHER_VECTOR), "ColumnFamilyDescriptor")}
GOT = {**SLOTS, 0x64e0170: (0x5ca5610, "std2io5error"), 0x64e0d10: (0x5c75b60, "11begin_panic"),
       0x64e96c8: (0x43bbb80, "8grow_one")}
IMPORTS = {0x64df698: "strlen", 0x64df508: "memcpy", 0x64df750: "memset", 0x64e20d8: "free"}
LITERALS = {
    0x44d94f: b"%Failed to create RocksDB directory: `\xc0\x02`.\0",
    0x7bd805: b"Could not initialize database.",
    0x7bd7da: b"Received null column family handle from DB.",
    0x4578e0: b"Could not create RocksDB options",
}
DATA = {531: 0x44d94f, 3148: 0x7bd805, 3159: 0x7bd805,
        3308: 0x7bd7da, 3319: 0x7bd7da, 3330: 0x7bd7da, 4465: 0x4578e0, 4472: 0x64c0f00}
FACTS = {
    0x452487f: "4531c0", 0x3d5f0af: "4885ed0f84f0010000",
    0x3d5f0e5: "ba64656661bf61756c74",
    0x3d5f100: "4883c1404839c8742448837c0e380775ef4c8b440e30458b084131d1458b40034131f84509c875d8e9e1000000bf07000000",
    0x3d5f144: "c7400361756c74c70064656661",
    0x3d5f6e0: "48833c07000f84f70200004883c0084839c675ec",
    ERROR+8: "488b07", OPEN+580: "488d7c2420", OPEN+4913: "488d7c2420",
}


def objects(directory):
    deps = directory / "release/deps"
    binary = deps.parent / "family-open"
    stem, = [p.name for p in deps.glob("family_open-*") if p.samefile(binary)]
    live = {l.split()[-1] for l in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if l.split()}
    exports, data = {}, {}
    for file in sorted(deps.glob(stem+".*.o")):
        if not any(n in file.name for n in (".rocksdb-", ".family_open-", ".family_open.")):
            continue
        raw = file.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for name, section, value in obj.labels:
            if name and section in obj.functions and not value and name != section:
                exports[name] = obj, section
            if name.startswith("anon.") and section:
                data[name] = obj, section, value
    opened, = {ref for name, ref in exports.items() if name in live and
               "7open_cf17" in name and len(body(ref)[1]) == 5661}
    return opened, exports, data, live


def literal(im, slots, data, obj, ref, dest):
    label, section, pos = ref
    if not section:
        obj, section, pos = data[label]
    content = obj.data[section][pos:]
    if dest in LITERALS:
        value = LITERALS[dest]
        require(content.startswith(value) and at(im, dest, len(value)) == value, "literal")
        return
    require(dest == 0x64c0f00, "location record")
    _, _, add, (_, key, n) = next(edge for edge in obj.edges(section) if edge[0] == pos)
    size, line, column = struct.unpack_from("<QII", content, 8)
    path = obj.data[key][n+add:n+add+size]
    require(path.endswith(b"rocksdb-0.21.0/src/db_options.rs") and (line, column) == (3065, 13),
            "crate location")
    require(struct.unpack("<QII", at(im, dest+8, 16)) == (63, line, column) and
            at(im, slots[dest], 63).endswith(b"/rocksdb/src/db_options.rs"), "target location")


def source_graph(im, directory):
    root, exports, data, live = objects(directory)
    sources = {OPEN: root}
    for va, edges in LINKS.items():
        obj, section = sources[va]
        fields = {off: (kind, add, ref) for off, kind, add, ref in obj.edges(section)}
        for off, dest in edges.items():
            kind, add, (name, key, pos) = fields[off]
            require((kind, add, pos) == (4, -4, 0) and TAGS[dest] in name, name)
            field = va+off
            require(field+4+signed(at(im, field, 4)) == dest, "call destination")
            if dest == 0x63f0a50:
                continue
            source = (obj, key) if key in obj.functions else exports[name]
            require(body(source)[0] in live, "discarded source")
            require(sources.setdefault(dest, source) == source, f"callback copy {dest:#x}")
    return sources, data


def build(im, directory):
    sources, data = source_graph(im, directory)
    slots = im.relative()
    require(relative(im, 0x4524882, b"\xe8") == OPEN and
            relative(im, 0x63f0a50, b"\xff\x25") == 0x64ee178 and
            import_name(im, 0x64ee178, True) == "_Unwind_Resume", "entry / PLT")
    for site, raw in FACTS.items():
        require(at(im, site, len(raw)//2).hex() == raw, f"argument {site:#x}")
    asm = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    asm.detail = True
    rows, bodies, other = [], bytearray(), []
    checked = set()
    for va, src in sources.items():
        symbol, code, fields = body(src)
        _, end = im.exact_fde(va)
        raw = at(im, va, end-va)
        ins = list(asm.disasm(raw, va))
        require(ins[-1].address + ins[-1].size == end, f"partial FDE {va:#x}")
        masks = [dict(offset=o, width=4, kind=k, addend=a) for o,k,a in fields]
        metrics = compare(code, raw, masks) if len(raw) == len(code) else None
        record = dict(start=va, end=end, symbol=symbol, instructions=len(ins),
                      source_size=len(code), target_body_sha256=sha(raw), source_body_sha256=sha(code),
                      source_offset=len(bodies), comparison=metrics, relocations=masks, raw=raw.hex())
        bodies.extend(code)
        if va not in NEW and va != ERROR:
            other.append(record)
            continue
        require(metrics and metrics["relocation_qualified"], symbol)
        obj, section = src
        require(obj.data[section] == code, "whole function")
        operands = {i.address+i.size-4-va: i for i in ins if i.disp_size == 4 or i.imm_size == 4}
        refs = []
        for offset, kind, add, ref in obj.edges(section):
            name = ref[0]
            dest = va+offset+4+signed(raw, offset)
            i = operands[offset]
            require(code[offset:offset+4] == bytes(4), "RELA source")
            item = dict(site=i.address, offset=offset, target=dest, label=name)
            if kind == 4:
                require(i.imm_size == 4 and i.mnemonic in ("call", "jmp") and add == -4, name)
                if va == ERROR:
                    require(name == "_Unwind_Resume" and dest == 0x63f0a50, "resume")
                else:
                    require(LINKS[va][offset] == dest, "direct call")
            else:
                require(i.disp_size == 4 and any(o.type == cs.x86.X86_OP_MEM and
                        o.mem.base == cs.x86.X86_REG_RIP for o in i.operands), "RIP operand")
                if kind == 2:
                    base = DATA[offset]
                    require(va == OPEN and dest == base + add + 4, "literal displacement")
                    literal(im, slots, data, obj, ref, base)
                    if add != -4:
                        require(0 <= add+4 <= len(LITERALS[base])-16, "partial load")
                    item["base"] = base
                else:
                    require(kind == 9 and add == -4, "GOT reference")
                    if dest in IMPORTS:
                        require(IMPORTS[dest] == name == import_name(im, dest), "ELF import")
                    else:
                        function, tag = GOT[dest]
                        require(slots[dest] == function and tag in name, f"slot {dest:#x}, {name}")
                        item["callee"] = function
                        checked.add(dest)
            refs.append(item)
        require([r["offset"] for r in refs] == [m["offset"] for m in masks], "all references")
        # A byte changed inside a masked field must change its bound destination.
        for ref in refs:
            off = ref["offset"]
            for pos in range(off, off+4):
                bad = bytearray(raw)
                bad[pos] ^= 1
                require(va+off+4+signed(bad, off) != ref["target"], "masked redirect")
        for pos in (0, len(raw)-1):
            if any(m["offset"] <= pos < m["offset"]+4 for m in masks):
                continue
            bad = bytearray(raw)
            bad[pos] ^= 1
            require(not compare(code, bad, masks)["relocation_qualified"], "changed opcode")
        record["references"] = refs
        rows.append(record)
    require({r["start"] for r in rows} == {*NEW, ERROR}, "incomplete source graph")
    windows = [dict(start=r["start"], end=r["end"]) for r in rows if r["start"] in NEW]
    return dict(target_sha256=SHA256, capstone=cs.__version__, records=rows,
                other_callees=other, windows=windows, facts=FACTS, calls=LINKS,
                slots={k:slots[k] for k in sorted(checked)}, imports=IMPORTS,
                data={k:v.hex() for k,v in LITERALS.items()}), bodies.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    record, bodies = build(load_image(), args.target)
    for name, text in (("records.json", json.dumps(record, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)):
        if args.write:
            (HERE/name).write_text(text)
        require((HERE/name).read_text() == text, name)
    print(SHA256, "Capstone", cs.__version__)
    rows = record["records"]
    for r in rows:
        print(hex(r["start"]), r["comparison"]["raw_equal_bytes"], "/", r["source_size"],
              "raw,", len(r["references"]), "verified references")
    print("Other callee mismatches", [hex(r["start"]) for r in record["other_callees"]
          if not r["comparison"] or not r["comparison"]["relocation_qualified"]])
    print(len(record["windows"]), "new windows,", sum(4*len(r["references"]) for r in rows),
          "masked redirects rejected")


if __name__ == "__main__":
    main()
