"""RE-009. From Rpc routes to cloned readers, key construction and hash results."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-router-callers"))
from verify_index import (Object, SHA256, at, callers, compare, import_name,
                          load_image, relative, require, sha, signed)

CLONE, DROP = 0x232e7d0, 0x22fc9b0
TX, NUM, PAIR = 0x2698760, 0x2698b20, 0x1a17fb0
XREFS = {
    CLONE: (0x2aec04a, 0x2cb766a),
    TX: (0x2a26ad5, 0x2a2712c),
    NUM: (0x232dfd9, 0x2a236b5, 0x2a23cc0, 0x2a28659, 0x2a28f9f, 0x2a29ad1),
    PAIR: (0x2698909,),
}
LOCATIONS = {0x642dc48: (452, 61), 0x6444f50: (278, 66), 0x6444fc8: (369, 66)}
SLOTS = {0x64e7428: 0x51cf360, 0x64e61b0: 0x5d35050, 0x64e61b8: 0x5d35010,
         0x64e2580: 0x348e980, 0x64e0a40: 0x5c3ee30, 0x64df6e8: 0x141e3a0,
         0x64df480: 0x6355830, 0x64df498: 0x141e264, 0x64df4a0: 0x635de30,
         0x64e20f0: 0x1697b60, 0x64df4c0: 0x1680cab}
DATA = {
    0x5c9816: b"blockNumber", 0x5c9821: b"index", 0x5c9826: b"struct EvmTxLookup with 2 elements",
    0x4325c4: b"\x0fmissing field `\xc0\x01`\0", 0x43351a: b"\x11duplicate field `\xc0\x01`\0",
    0x4304a5: b"\xc0\x02: \xc0\0",
}
# Instruction sites in complete caller and accessor FDEs. Each list covers
# the observations claimed below, without assigning ownership of the caller.
SITES = {
    0x51cf360: (0x51cf380, 0x51d04e1, 0x51d04e6, 0x51d04f9, 0x51d04fe, 0x51d0506,
                0x51d050e, 0x51d0516, 0x51d051d, 0x51d0522, 0x51d0525, 0x51d052d, 0x51d0535,
                0x51d053a, 0x51d0737, 0x51d074c, 0x51d0803, 0x51d080b, 0x51d0813, 0x51d081b,
                0x51d0820, 0x51d0823, 0x51d082b, 0x51d0833, 0x51d0838, 0x51d09b7, 0x51d09bf,
                0x51d09c4, 0x51d09c7),
    0x2a267a0: (0x2a26abb, 0x2a26ac2, 0x2a26aca, 0x2a26ad2, 0x2a26ad5, 0x2a26ada,
                0x2a26ae8, 0x2a26af0, 0x2a26b1e, 0x2a26b2c),
    0x2a26d40: (0x2a27112, 0x2a27119, 0x2a27121, 0x2a27129, 0x2a2712c, 0x2a27131,
                0x2a27149, 0x2a27152, 0x2a2715a),
    0x232df90: (0x232dfba, 0x232dfbe, 0x232dfcb, 0x232dfcf, 0x232dfd9),
    0x2a23350: (0x2a236a2, 0x2a236a6, 0x2a236b5, 0x2a236c0, 0x2a236d5),
    0x2a238e0: (0x2a23cad, 0x2a23cb1, 0x2a23cc0, 0x2a23cc5),
    0x2a28300: (0x2a28649, 0x2a2864d, 0x2a28659, 0x2a2865e),
    0x2a28c80: (0x2a28f8b, 0x2a28f90, 0x2a28f9f, 0x2a28fa4),
    0x2a29760: (0x2a29abd, 0x2a29ac2, 0x2a29ad1, 0x2a29ad6),
    TX: (0x2698777, 0x269877b, 0x2698788, 0x26987b0, 0x26987c7, 0x26987cb, 0x26987cf,
         0x26987d3, 0x2698803, 0x2698808, 0x2698843, 0x269884c, 0x2698855, 0x2698866,
         0x269886b, 0x269889a, 0x26988aa, 0x26988b0, 0x26988b5, 0x26988ce, 0x26988f8,
         0x2698909, 0x269890e, 0x2698919, 0x2698929, 0x2698937, 0x2698943, 0x2698982,
         0x2698984, 0x2698987, 0x26989c2, 0x26989cb, 0x26989dc, 0x26989e8, 0x26989fa,
         0x2698a64, 0x2698a6a, 0x2698acd),
    NUM: (0x2698b33, 0x2698b37, 0x2698b44, 0x2698b6c, 0x2698b83, 0x2698b88, 0x2698b8d,
          0x2698b91, 0x2698bc1, 0x2698bc6, 0x2698c01, 0x2698c0a, 0x2698c13, 0x2698c24,
          0x2698c29, 0x2698c58, 0x2698c68, 0x2698c6a, 0x2698c6f, 0x2698c88, 0x2698ca3,
          0x2698cb2, 0x2698d13, 0x2698d62, 0x2698d68, 0x2698d6f, 0x2698d77, 0x2698d7d,
          0x2698dce, 0x2698dd7, 0x2698de8, 0x2698df4, 0x2698e06, 0x2698e6d, 0x2698e8a,
          0x2698e8c, 0x2698e8f, 0x2698ee8),
    PAIR: (0x1a18012, 0x1a1801f, 0x1a1850d, 0x1a18517, 0x1a18527, 0x1a18538,
           0x1a1880a, 0x1a1881e, 0x1a188e9, 0x1a188f3, 0x1a188f8, 0x1a18900, 0x1a1893a,
           0x1a18944, 0x1a18949, 0x1a18951, 0x1a18e74, 0x1a18e80, 0x1a18e9f, 0x1a18fec,
           0x1a18ff6, 0x1a18ffb, 0x1a191b8, 0x1a191e3, 0x1a19296, 0x1a192a0, 0x1a192a5,
           0x1a19321, 0x1a19326, 0x1a1932b, 0x1a1936d, 0x1a19387, 0x1a193b1),
}
for base, call in zip((0x2aeaef0, 0x2cb6500), XREFS[CLONE]):
    SITES[base] = tuple(call + delta for delta in
                        (-55, -40, -37, -24, -17, -11, -3, 0, 5, 13, 125, 135, 145))

FIELDS = {
    CLONE: {37: 0x64df480, 64: 0x64df508, 155: 0x64df480, 182: 0x64df508,
            283: 0x64df480, 310: 0x64df508, 461: 0x64df498, 475: 0x64df498, 491: 0x64df498,
            506: DROP, 519: DROP, 527: 0x63f0a50, 533: 0x64df4c0},
    DROP: {20: 0x64df4a0, 44: 0x64e20f0},
}
LABELS = {0x64df480: "_rjem_malloc", 0x64df508: "memcpy", 0x64df498: "handle_error",
          DROP: "archive_index..index..Table", 0x63f0a50: "_Unwind_Resume",
          0x64df4c0: "panic_in_cleanup", 0x64df4a0: "_rjem_sdallocx", 0x64e20f0: "drop_slow"}


def inspect(im, md):
    routes = callers(im)[3:]
    rel = im.relative()
    require(all(rel[slot] == dest for slot, dest in SLOTS.items()), "GOT bindings")
    require(import_name(im, 0x64df508) == "memcpy", "copy")
    require(import_name(im, relative(im, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "unwind PLT")
    for addr, location in LOCATIONS.items():
        require(im.location(addr, rel) == ("evm_rpc/src/evm_store.rs", *location), "source location")
    for addr, value in DATA.items():
        require(at(im, addr, len(value)) == value, f"literal {addr:#x}")

    section = im.named[".text"]
    start = section["address"]
    text = at(im, start, section["size"])
    found = {x: [] for x in XREFS}
    for match in re.compile(rb"[\xe8\xe9]").finditer(text, 0, len(text)-4):
        off = match.start()
        dest = start+off+5+signed(text, off+1)
        if dest in found:
            found[dest].append(start+off)
    require(all(tuple(found[x]) == expected for x, expected in XREFS.items()), "xrefs")
    records, sites = [], {}
    for base, addresses in SITES.items():
        _, end = im.exact_fde(base)
        raw = at(im, base, end-base)
        ops = {i.address: i for i in md.disasm(raw, base)}
        require(sum(i.size for i in ops.values()) == len(raw), f"FDE {base:#x}")
        selected = []
        for address in addresses:
            i = ops[address]
            sites[address] = i
            selected.append(dict(site=address, raw=i.bytes.hex(), text=i.mnemonic+" "+i.op_str))
        records.append(dict(start=base, end=end, instructions=len(ops), sha256=sha(raw),
                            selected=selected))
    for dest, addresses in XREFS.items():
        for addr in addresses:
            require(sites[addr].bytes[0] == 0xe8 and sites[addr].op_str == hex(dest), "call")
    for dest, addresses in {
        0x64e7428: (0x2aec025, 0x2cb7645), 0x64df508: (0x51d0516, 0x51d074c),
        0x64e2580: (0x2698d62, 0x1a188e9, 0x1a1893a, 0x1a18fec, 0x1a19296),
        0x64e61b0: (0x26988ce, 0x2698c88),
        0x64e61b8: (0x2698929, 0x2698a64, 0x2698acd, 0x2698d77, 0x2698e6d, 0x2698ee8),
        0x64e0a40: (0x26989cb, 0x2698dd7), 0x64df6e8: (0x26989fa, 0x2698e06),
        0x4304a5: (0x26989e8, 0x2698df4), 0x262da70: (0x26989dc, 0x2698de8),
        0x5c9816: (0x1a18e74, 0x1a19387), 0x5c9821: (0x1a191b8, 0x1a1936d),
        0x4325c4: (0x1a18e9f, 0x1a191e3), 0x43351a: (0x1a193b1,),
        0x642dc48: (0x232dfcf, 0x2a236a6, 0x2a23cb1, 0x2a2864d, 0x2a28f90, 0x2a29ac2),
        0x6444f50: (0x2a26abb,), 0x6444fc8: (0x2a27112,),
    }.items():
        for addr in addresses:
            i = sites[addr]
            require(i.disp_size == 4 and "rip" in i.op_str and addr+i.size+i.disp == dest, "RIP")
    for dest, addresses in {
        0x231fef0: (0x2698808, 0x269886b, 0x2698bc6, 0x2698c29),
        0x2a0d810: (0x269889a, 0x2698c58), 0x26e2a80: (0x26989c2, 0x2698dce),
    }.items():
        for addr in addresses:
            require(sites[addr].bytes[0] == 0xe8 and sites[addr].op_str == hex(dest), "helper")
    return dict(routes=routes, slots=SLOTS, locations=LOCATIONS, xrefs=XREFS,
                literals={k: v.hex() for k, v in DATA.items()}, fdes=records)


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"archive-index"
    stem, = [p.name for p in deps.glob("archive_index-*") if p.samefile(binary)]
    live = {s.split()[-1]: int(s.split()[1], 16)
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary],
                                             text=True).splitlines() if len(s.split()) == 4}
    selected = {}
    for path in deps.glob(stem+".*.o"):
        if "archive_index." not in path.name:
            continue
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = Object(raw)
        for sec, (name, code, _) in obj.functions.items():
            if live.get(name) != len(code):
                continue
            if "10projection7readers17" in name:
                va = CLONE
            elif "drop_in_place$LT$archive_index..index..Table$GT$" in name:
                va = DROP
            elif "5Table4read17" in name:
                # In this build the transaction visitor is inlined in the accessor.
                va = TX if b"blockNum" in code else NUM
            else:
                continue
            require(va not in selected, f"ambiguous FUNC {va:#x}")
            selected[va] = obj, sec
    require(set(selected) == {CLONE, DROP, TX, NUM}, "live symbols")
    return selected


def verify(directory):
    im = load_image()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    evidence = inspect(im, md)
    exports = sources(directory)
    records, rebuilt = [], bytearray()
    for start in (CLONE, DROP, TX, NUM):
        obj, section = exports[start]
        label, source, fields = obj.functions[section]
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        ins = list(md.disasm(raw, start))
        require(sum(i.size for i in ins) == len(raw) and obj.data[section] == source, "extent")
        refs = []
        masks = [dict(offset=o, kind=k, addend=a, width=4) for o, k, a in fields]
        result = None
        if start in FIELDS:
            edges = FIELDS[start]
            require(len(source) == len(raw) and [o for o, _, _ in fields] == list(edges), "fields")
            for field, (off, kind, add, (name, sec, pos)) in zip(fields, obj.edges(section), strict=True):
                dest = edges[off]
                require((off, kind, add) == field and add == -4 and not pos and LABELS[dest] in name,
                        "binding")
                op, = [i for i in ins if i.address+i.size == start+off+4]
                require(source[off:off+4] == bytes(4) and start+off+4+signed(raw, off) == dest,
                        "displacement")
                if dest in (DROP, 0x63f0a50):
                    require(kind == 4 and op.mnemonic == "call" and op.imm_size == 4, "direct")
                    if dest == DROP:
                        require((obj, sec) == exports[DROP], "local table drop")
                else:
                    require(kind == 9 and op.disp_size == 4 and op.mnemonic in ("call", "jmp"),
                            "indirect")
                refs.append(dict(site=op.address, symbol=name, destination=dest))
            result = compare(source, raw, masks)
            require(result["relocation_qualified"], "body")
            for i in range(len(raw)):
                bad = bytearray(raw)
                bad[i] ^= 1
                covered = [o for o in edges if o <= i < o+4]
                require(compare(source, bad, masks)["relocation_qualified"] == bool(covered), "mask")
                if covered:
                    off, = covered
                    require(start+off+4+signed(bad, off) != edges[off], "redirect")
        else:
            require(len(source) != len(raw), "reassess reader")
        records.append(dict(start=start, end=end, instructions=len(ins), symbol=label,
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
