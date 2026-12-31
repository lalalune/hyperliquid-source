"""RE-009. Key encoding, point result and accepted-row counting on authenticated node #115."""
import argparse
from copy import copy
import json
from pathlib import Path
import re
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed

PREFIX, KEY, CONCAT, DROP = 0x2697f20, 0x26990d0, 0x231fef0, 0x26a9b50
POINT, GET, SCAN, DECODE = 0x2698f40, 0x2a0d810, 0x2698000, 0x26985d0
CALLS = {
    0x2a1934e: 0x2b3ddb0, 0x2b2c078: POINT,
    0x2a0afd5: 0x2b3daa0, 0x2b23327: SCAN,
    0x2698f67: KEY, 0x2698f77: GET, 0x2698fc4: DECODE,
    0x2698086: KEY, 0x269809c: KEY, 0x26980a9: PREFIX, 0x2698337: DECODE,
    0x26990e4: PREFIX, 0x269913a: CONCAT, 0x2697fb9: CONCAT,
    0x269918a: DROP, 0x2697ff3: DROP, 0x2698618: 0x1968f20,
}
INDIRECT = {
    0x2a0d83b: (0x64e61a0, 0x5d34c90), 0x2a0d87c: (0x64e6f60, 0x5d34e40),
    0x2698fae: (0x64e61b0, 0x5d35050), 0x2698ff2: (0x64e61b8, 0x5d35010),
    0x2699065: (0x64e61b8, 0x5d35010), 0x26990bc: (0x64e61b8, 0x5d35010),
    0x2698140: (0x64e5ba8, 0x5d34890), 0x2698181: (0x64e5bb0, 0x5d34840),
    0x26981bf: (0x64e20a8, 0x5d34810), 0x269822a: (0x64e20b0, 0x5d34900),
    0x26982db: (0x64e20b8, 0x5d34920), 0x26981f3: (0x64e50d0, 0x5d348f0),
    0x269842e: (0x64e50e0, 0x5d348e0),
}
# Selected instructions only. These do not authorize a comparison mask.
FACTS = {
    # Point key, optional pin, decoder error and caller handoff.
    0x2b2c05c: "4c8b642448", 0x2b2c075: "4c89e2",
    0x2698f54: "4c8b76184983c610", 0x2698f7c: "4c8b7424104c89f048f7d80f8188000000",
    0x2698f8d: "837c2418010f85", 0x2698fe9: "4883fd02754e", 0x2698ff8: "48c70302000000",
    0x269901a: "48c70302000000", 0x2699036: "bd02000000eb33", 0x2699070: "48892b",
    0x2a0d93f: "4885c074464c8b7c241049894710b801000000",
    0x2a0d98a: "31c0", 0x2a0d996: "4989470848b80000000000000080498907",
    0x2a0d9c2: "4d892f4d89770849895f10",
    0x269861d: "837c2478020f85", 0x26986e4: "bae0030000",
    0x269870b: "48c743080400000048c70302000000",
    0x2b2c085: "4983fe02751548c744240800000000",
    # The key builder concatenates prefix + empty, then prefix + bswap64.
    0x2697f2b: "488b5e10", 0x2697f37: "4c8b7e08", 0x2697fb4: "ba02000000",
    0x26990e9: "bf08000000", 0x26990fc: "490fcf4c8938", 0x2699132: "ba02000000",
    0x231ff20: "4903740610", 0x231ff2b: "4883c018",
    # Range guards, seek direction, prefix, far bound, suffix, accepted count.
    0x2698021: "4c39fa771f", 0x2698035: "4885c90f94c1408874240f4084ce740b",
    0x2698146: "c644240dff", 0x2698187: "c644240d01",
    0x2698244: "4d29e50f82", 0x2698261: "85c00f85", 0x26982ad: "3a4c240d0f84",
    0x26982f2: "4d85ed74294983fd080f85", 0x2698301: "4f8b3c27490fcf",
    0x2698344: "4983fd027542", 0x26983d3: "4969ffe8030000",
    0x26983f0: "49ffc74c897c2438807c240f00", 0x2698404: "4c3b7c24687215eb3b",
    0x2698420: "807c240e000f85c5fdffff",
}

BRANCHES = {
    0x2698f92: 0x2699036, 0x2698622: 0x26986df, 0x2698247: 0x2698439,
    0x2698263: 0x2698439, 0x26982b1: 0x2698439, 0x26982fb: 0x2698420,
    0x2698326: 0x2698420,
}


def check(image):
    rel = image.relative()
    for addr, raw in FACTS.items():
        require(at(image, addr, len(raw)//2).hex() == raw, f"instruction at {addr:#x}")
    for site, addr in CALLS.items():
        require(relative(image, site, b"\xe8") == addr, f"direct call at {site:#x}")
    for site, (slot, addr) in INDIRECT.items():
        require(relative(image, site, b"\xff\x15") == slot and rel[slot] == addr, f"slot at {site:#x}")
    for site, target in BRANCHES.items():
        op = {0x2698247: "0f82", 0x26982b1: "0f84"}.get(site, "0f85")
        require(relative(image, site, bytes.fromhex(op)) == target, f"branch {site:#x}")
    for site, desc, task in [(0x2b3de71, 0x6449510, 0x2b2be60), (0x2b3db6a, 0x64494c0, 0x2b230d0)]:
        require(relative(image, site, bytes.fromhex("488d35")) == desc and rel[desc] == task, "task")
    require(relative(image, 0x2b2c061, bytes.fromhex("488d0d")) == 0x644ab80 and
            image.location(0x644ab80, rel) == ("db/src/block_reader.rs", 29, 26), "caller")
    for site, symbol in [(0x269825b, "bcmp"), (0x2698289, "memcmp"), (0x2697f63, "memcpy"),
                         (0x232000d, "memcpy")]:
        slot = relative(image, site, bytes.fromhex("ff15"))
        require(import_name(image, slot) == symbol, "import")
    require(at(image, 0x602622, 37) == b"Unable to create RocksDB read options", "read options")
    for site, text in [(0x2a19258, b"\xc0\x13 BlockReader::block\0"),
                       (0x2a0aeeb, b"\xc0# BlockReader::range_query_inclusive\0")]:
        dest = relative(image, site, bytes.fromhex("488d35"))
        require(at(image, dest, len(text)) == text, "task name")


def inventory(image):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    result = []
    boundaries = set()
    for start in (0x2a191e0, 0x2a0acc0, 0x2b3ddb0, 0x2b3daa0, 0x2b2be60,
                  0x2b230d0, POINT, GET, DECODE, SCAN, PREFIX, KEY, CONCAT, DROP):
        _, end = image.exact_fde(start)
        code = at(image, start, end-start)
        ins = list(decoder.disasm(code, start))
        require(sum(i.size for i in ins) == len(code), "partial decode")
        boundaries.update(i.address for i in ins)
        if start in (POINT, KEY, PREFIX, CONCAT):
            # Track the fourth argument to the first call or definition of RCX.
            # A call may clobber the register. Check the first callee separately.
            for i in ins:
                read, written = i.regs_access()
                require(cs.x86.X86_REG_RCX not in read, f"unexpected RCX use {i.address:#x}")
                if i.mnemonic == "call" or cs.x86.X86_REG_RCX in written:
                    break
        result.append(dict(start=start, end=end, instructions=len(ins), sha256=sha(code)))
    require((FACTS.keys() | BRANCHES.keys() | CALLS.keys() | INDIRECT.keys()) <= boundaries, "unaligned fact")
    return result


def controls(image):
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    mutations = list(FACTS) + [s+1 for s in CALLS] + [s+2 for s in INDIRECT] + [s+3 for s in BRANCHES]
    for addr in mutations:
        ix = image.offset(addr)
        changed.blob[ix] ^= 1
        try:
            check(changed)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted target change at {addr:#x}")
        changed.blob[ix] ^= 1
    print(len(mutations), "rejected changes to key, decoder, iterator, point and task paths")


def sample(path):
    lines = path.read_text().splitlines()
    expected = [(n, height) for n in (0, 1, 2, 7, 8, 15, 16, 31, 32, 255)
                for height in (0, 1, 255, 256, 0x0102030405060708, 1 << 63, (1 << 64)-1)]
    for line, (length, height) in zip(lines, expected, strict=True):
        m = re.fullmatch(r"(\d+) (\d+) \[([0-9a-f, ]+)\]", line)
        require(m and int(m[1]) == length and int(m[2]) == height, "sample label")
        # 0x26990fc..0x2699102 swaps the qword then stores it on little-endian x86-64.
        require(bytes.fromhex(m[3].replace(",", "")) == height.to_bytes(8, "little")[::-1], "key bytes")
    print(len(lines), "height suffixes agree with the bswap/store pair")


def build(image, deps):
    check(image)
    fdes = inventory(image)
    target = deps.parent / "block-table-keys"
    stem, = [p.name for p in deps.glob("block_table_keys-*") if p.samefile(target)]
    functions = {}
    for file in sorted(deps.glob(stem+".block_table_keys.*.o")):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            functions[name] = obj, sec
        for name, sec, pos in obj.labels:
            if name != sec and sec in obj.functions and not pos:
                functions[name] = obj, sec

    def root(needle):
        found, = [p for n, p in functions.items() if needle in n and n.startswith("_ZN16block_table_keys")]
        return found

    def child(source, needle):
        obj, sec = source
        (name, key, pos), = [ref for _, _, _, ref in obj.edges(sec) if needle in ref[0]]
        require(pos == 0, "interior reference")
        return (obj, key) if key else functions[name]

    records, rebuilt = [], bytearray()

    def pair(va, role, src):
        obj, sec = src
        name, code, rels = obj.functions[sec]
        _, end = image.exact_fde(va)
        native = at(image, va, end-va)
        masks = [dict(offset=o, kind=k, addend=a) for o, k, a in rels]
        result = compare(code, native, masks) if len(native) == len(code) else None
        bindings = []
        for off, kind, add, (label, key, pos) in obj.edges(sec):
            edge = dict(offset=off, symbol=label)
            bindings.append(edge)
            if not result or not result["relocation_qualified"]:
                continue
            require(kind in (2, 4, 9) and add == -4, "unexpected relocation")
            addr = va+off+4+signed(native, off)
            edge["destination"] = hex(addr)
            if kind == 9:
                if addr == 0x64df508:
                    require(label == "memcpy", "copy operand")
                    continue
                dest, tag = {0x64df480: (0x6355830, "_rjem_malloc"),
                             0x64df498: (0x141e264, "handle_error"),
                             0x64df4a0: (0x635de30, "_rjem_sdallocx"),
                             0x64df520: (0x1681da0, "panic_const_add_overflow")}[addr]
                require(image.relative()[addr] == dest and tag in label, f"slot {addr:#x}")
                edge["callee"] = hex(dest)
            elif kind == 4:
                require({PREFIX: "key_prefix", CONCAT: "6concat", DROP: "drop_in_place",
                         0x231e050: "do_reserve_and_handle", 0x63f0a50: "_Unwind_Resume"}[addr] in label,
                        "direct call")
            else:
                require(addr == 0x642d728 and image.location(addr, image.relative()) ==
                        ("library/core/src/iter/traits/accum.rs", 204, 1), "addition panic")
                require(obj.data[key][pos+8:pos+24] == at(image, addr+8, 16), "location")
                ptr, = list(obj.edges(key))
                _, path, extra = ptr[3]
                start = extra+ptr[2]
                require(b"library/core/src/iter/traits/accum.rs" in obj.data[path][start:start+100],
                        "addition source")
        if result and result["relocation_qualified"]:
            mutant = bytearray(code)
            mutant[0] ^= 1
            require(not compare(mutant, native, masks)["relocation_qualified"], "modified entry")
        records.append(dict(start=va, end=end, role=role, symbol=name, target_hex=native.hex(),
                            target_body_sha256=sha(native), source_offset=len(rebuilt),
                            source_body_sha256=sha(code), source_size=len(code), comparison=result,
                            relocations=masks, bindings=bindings))
        rebuilt.extend(code)

    key = root("BlockTable3key17")
    prefix = child(key, "10key_prefix17")
    pair(KEY, "key", key)
    pair(PREFIX, "prefix", prefix)
    concat = child(key, "6concat17")
    require(concat == child(prefix, "6concat17"), "concat helper")
    pair(CONCAT, "concat", concat)
    drop = child(key, "drop_in_place")
    require(drop == child(prefix, "drop_in_place"), "two segments")
    pair(DROP, "drop", drop)
    return dict(target_sha256=SHA256, inventory=fdes, records=records), rebuilt.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = load_image()
    directory = args.directory
    sample(directory / "keys.log")
    report, bodies = build(image, directory / "release/deps")
    print(SHA256, "Capstone", cs.__version__, len(report["inventory"]), "FDEs")
    controls(image)
    for row in report["records"]:
        result = row["comparison"]
        print(hex(row["start"]), row["role"], row["source_size"], row["end"]-row["start"],
              (result["raw_equal_bytes"], result["relocation_qualified"]) if result else "extent differs")
    for name, text in [("records.json", json.dumps(report, indent=2, sort_keys=True)+"\n"), ("rebuilt.hex", bodies)]:
        if args.write:
            (HERE / name).write_text(text)
        require((HERE / name).read_text() == text, name)


if __name__ == "__main__":
    main()
