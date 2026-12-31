"""RE-009. Close the KVS worker's directory and both storage Display callbacks."""
import argparse
import json
from pathlib import Path
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed

PATH, WORKER, LATEST = 0x59ff960, 0x5a2edc0, 0x44dbed0
STRING, BORROW, OTHER = 0x59dbfb0, 0x1696d50, 0x43cd590
DISPLAY = {22: BORROW, 41: 0x43b857, 52: 0x64df6f0}
FIELDS = {
    PATH: {35: WORKER, 47: 0x434739, 54: 0x64df6e8, 82: STRING,
           104: 0x64e0a98, 116: 0x43aa84, 150: 0x64df4a0, 186: 0x64df4a0, 194: 0x63f0a50},
    WORKER: DISPLAY, LATEST: DISPLAY, STRING: {16: 0x64df720},
    BORROW: {19: 0x64df720}, OTHER: {16: 0x64df720},
}
DATA = {0x43b857: b"\xc0\0", 0x434739: b"\xc0\x0b/checkpoint\0", 0x43aa84: b"\xc0\x01/\xc0\0",
        0x4659e8: b"remove_dir", 0x93b168: b"receiving evm kvs for checkpoint that already exists",
        0x4470e2: b")no evm state checkpoints from yesterday: \xc0\0",
        0x445f13: b"!no tarred checkpoints to delete: \xc0\0"}
SLOTS = {
    0x64df6e8: (0x141e3a0, "format_inner"), 0x64df6f0: (0x1680500, "core3fmt5write"),
    0x64df720: (0x167fa70, "Formatter3pad"), 0x64e0a98: (0x1689420, "fmt3num3impy"),
    0x64df4a0: (0x635de30, "_rjem_sdallocx"), 0x64e0928: (0x1500a60, ""),
    0x64e0b18: (0x150b310, ""), 0x64e20c8: (0x1696b10, ""), 0x64e09e0: (0x1505a50, ""),
}
# These are contextual ranges. The windows below count only the new Rust matches.
CALLERS = {
    0x5a64aa0: {0x5a65181: PATH, 0x5a65194: 0x64e0928, 0x5a6519c: 0x5a652a9,
                0x5a651c9: 0x93b168, 0x5a65248: 0x64e0b18, 0x5a65267: 0x64e0928,
                0x5a6526f: 0x5a652a9, 0x5a65281: 0x4659e8, 0x5a65297: 0x1561530,
                0x5a6529f: 0x5a652a9, 0x5a65dc7: PATH, 0x5a69618: PATH, 0x5a69635: 0x64e20c8},
    0x1696b10: {0x1696b22: 0x1696b90, 0x1696b3b: 0x64e09e0},
    0x59ffa30: {0x59ffa66: WORKER, 0x59ffa72: 0x434739, 0x59ffa89: 0x64df6e8, 0x59ffaa5: 0x64e0928},
    0x4468e30: {0x4468e50: LATEST, 0x4468e5c: 0x434739, 0x4468e73: 0x64df6e8, 0x4468e8f: 0x64e0928},
    0x44681e0: {0x446839c: LATEST, 0x44683a8: 0x434739, 0x44683bc: 0x64df6e8,
                0x44683c7: OTHER, 0x44683dd: 0x64e0a98, 0x44683e9: 0x43aa84, 0x44683fd: 0x64df6e8},
    0x38c40f0: {0x38c4766: LATEST, 0x38c4772: 0x434739, 0x38c4784: 0x64df6e8},
    0x38c56f0: {0x38c5e47: LATEST, 0x38c5e53: 0x4470e2, 0x38c6066: LATEST,
                0x38c6072: 0x445f13, 0x38c642b: LATEST, 0x38c6437: 0x445f13},
}
FACTS = {
    0x5a6516c: "4d8db5500500004c89f74c89fe4c89e248896c2438",
    0x5a65186: "498bbd58050000498bb560050000", 0x5a6519a: "84c0",
    0x5a6524e: "488b4424184c8bb0580500004c8ba8600500004c89f74c89ee",
    0x5a6526d: "84c0", 0x5a65290: "ba0a00000031c9", 0x5a652a1: "488b084889c7ff11",
    0x5a69602: "498b9588050000498bb590050000488dbc2470030000",
    0x5a6961d: "4c8bb42478030000488b942480030000bf020000004c89f6",
}


def decode(im):
    asm = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    asm.detail = True
    fdes, code = [], {}
    for start in [*CALLERS, *FIELDS]:
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        ins = list(asm.disasm(raw, start))
        require(ins[-1].address + ins[-1].size == end, "partial disassembly")
        code.update((i.address, i) for i in ins)
        fdes.append(dict(start=start, end=end, instructions=len(ins), sha256=sha(raw)))
        for site, dest in CALLERS.get(start, {}).items():
            require(start <= site < end, "caller range")
            op = code[site]
            value = op.operands[-1]
            if value.type == cs.x86.X86_OP_MEM:
                require(value.mem.base == cs.x86.X86_REG_RIP, "not RIP relative")
                addr = site + op.size + value.mem.disp
            else:
                require(value.type == cs.x86.X86_OP_IMM, "direct edge")
                addr = value.imm
            require(addr == dest, f"edge at {site:#x}")
    for start, data in DATA.items():
        require(at(im, start, len(data)) == data, f"literal {start:#x}")
    for site, raw in FACTS.items():
        require(at(im, site, len(raw)//2).hex() == raw and site in code, "worker arguments")
    slots = im.relative()
    for addr, (dest, _) in SLOTS.items():
        require(slots[addr] == dest, f"GOT {addr:#x}")
    require(relative(im, 0x63f0a50, b"\xff\x25") == 0x64ee178 and
            import_name(im, 0x64ee178, True) == "_Unwind_Resume", "unwind PLT")
    return fdes, code


def sources(deps):
    objects = [Object(p.read_bytes()) for p in sorted(deps.glob("checkpoint_display-*.node115_db-*.o"))]
    root, = [(obj, sec) for obj in objects for sec, (name, _, _) in obj.functions.items()
             if "CheckpointHome9directory" in name]
    bound = {PATH: root}
    for start in (PATH, WORKER):
        obj, sec = bound[start]
        for off, _, _, (label, dest, pos) in obj.edges(sec):
            key = FIELDS[start][off]
            if key in FIELDS:
                require(pos == 0, "interior function")
                if dest:
                    require(dest in obj.functions, "local callback")
                    bound[key] = obj, dest
                else:
                    bound[key], = [(o, s) for o in objects for s, (n, _, _) in o.functions.items()
                                   if n == label]
    bound[LATEST] = bound[WORKER]
    bound[OTHER] = bound[STRING]
    return bound


def build(im, deps):
    fdes, code = decode(im)
    bound = sources(deps)
    records, bodies = [], bytearray()
    for start, edges in FIELDS.items():
        obj, section = bound[start]
        symbol, source, fields = obj.functions[section]
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        require(source == obj.data[section] and len(source) == len(raw), f"extent {start:#x}")
        require([off for off, _, _ in fields] == list(edges), "RELA offsets")
        refs, masks = [], []
        for off, kind, add, (name, sec, pos) in obj.edges(section):
            dest = edges[off]
            op, = [code[a] for a in range(start+off-3, start+off) if a in code
                   and a+code[a].size == start+off+4]
            require((op.imm_size if kind == 4 else op.disp_size) == 4 and
                    start+off+4+signed(raw, off) == dest, "rel32")
            require(add == -4 and source[off:off+4] == bytes(4), "operand")
            if dest in FIELDS:
                require(kind == 2 and ("6String" if dest == STRING else "$RF$T") in name,
                        "formatter reference")
            elif dest in DATA:
                literal = DATA[dest]
                require(kind == 2 and obj.data[sec][pos:pos+len(literal)] == literal, "template")
            elif dest in SLOTS:
                require(kind == 9 and SLOTS[dest][1] and SLOTS[dest][1] in name, "GOT")
            else:
                require(dest == 0x63f0a50 and kind == 4 and name == "_Unwind_Resume", "PLT")
            mask = dict(offset=off, kind=kind, width=4, addend=add)
            masks.append(mask)
            refs.append(dict(**mask, site=op.address, target=dest, symbol=name))
        require(fields == [(m["offset"], m["kind"], m["addend"]) for m in masks], "RELA fields")
        comparison = compare(source, raw, masks)
        require(comparison["relocation_qualified"], "unmasked delta")
        for i in range(len(raw)):
            bad = bytearray(raw)
            bad[i] ^= 1
            covered = [o for o in edges if o <= i < o+4]
            require(compare(source, bad, masks)["relocation_qualified"] == bool(covered), "mask")
            if covered:
                off, = covered
                require(start+off+4+signed(bad, off) != edges[off], "masked redirect")
        records.append(dict(start=start, end=end, raw=raw.hex(), symbol=symbol,
                            source_offset=len(bodies), target_body_sha256=sha(raw),
                            source_body_sha256=sha(source), relocations=masks, references=refs,
                            comparison=comparison, mutations=len(raw)))
        bodies.extend(source)
    windows = [dict(start=r["start"], end=r["end"]) for r in records
               if r["start"] in (PATH, WORKER, LATEST)]
    return dict(target_sha256=SHA256, capstone=cs.__version__, records=records, windows=windows,
                fdes=fdes, slots=SLOTS, data={k:v.hex() for k,v in DATA.items()},
                callers=CALLERS, facts=FACTS), bodies.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("target", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    result, bodies = build(load_image(), args.target / "release/deps")
    for name, text in (("records.json", json.dumps(result, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)):
        if args.write:
            (HERE/name).write_text(text)
        require((HERE/name).read_text() == text, name)
    print(SHA256, "Capstone", cs.__version__, sum(f["instructions"] for f in result["fdes"]), "instructions")
    for row in result["records"]:
        c = row["comparison"]
        print(hex(row["start"]), c["raw_equal_bytes"], "/", c["bytes"], "raw",
              c["relocation_bytes"], "relocation byte mutations detected")
    print(len(result["windows"]), "new windows,", sum(r["mutations"] for r in result["records"]), "mutations")


if __name__ == "__main__":
    main()
