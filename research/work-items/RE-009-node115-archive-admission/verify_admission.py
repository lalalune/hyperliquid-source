"""RE-009. Archive admission, projection and blocking task outcomes on #115."""
import argparse
from copy import copy
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in (
    "RE-009-node115-block-table-keys", "RE-009-node115-rocksdb-checkpoint-properties")]
import verify_keys
from verify_properties import (Object, SHA256, at, caption, compare, import_name, load_image,
                               relative, require, sha, signed)

# Full function starts. Resolve the upper bound using the target FDE and
# require each selected instruction to be a decoded boundary within the body.
SITES = {
    0x1968f20: (0x19690f4, 0x19693ee, 0x19693f4, 0x19693fc, 0x1969412,
                0x196973d, 0x1969b95, 0x196b2e4, 0x196b2f7, 0x196b317, 0x196b341,
                0x196b34a, 0x196b862),
    0x17b82e0: (0x17b83f0, 0x17b844e),
    0x176cc20: (0x176cc3e, 0x176cc49, 0x176cc57, 0x176cc5e, 0x176cc6c,
                0x176cc98, 0x176ccf0, 0x176ccf8, 0x176cd45, 0x176cd4c,
                0x176cd79, 0x176cd9a, 0x176cda1, 0x176cdac),
    0x176ef00: (0x176efd0, 0x176efe3, 0x176efe9, 0x176eff0, 0x176f000),
    0x41d5d90: (
        0x41d5d9d, 0x41d5da5, 0x41d5dab, 0x41d5db3, 0x41d5db7, 0x41d5dbd,
        0x41d5dc6, 0x41d5ddf, 0x41d5de7, 0x41d5df9, 0x41d5dff, 0x41d5e0c,
        0x41d5e11, 0x41d5e17, 0x41d5e1f, 0x41d5e2f, 0x41d5e34, 0x41d5e3c,
        0x41d5e47, 0x41d5e4c, 0x41d5e57, 0x41d5e5a, 0x41d5e71, 0x41d5ec0,
        0x41d5ec8, 0x41d5ecb, 0x41d5ecd, 0x41d5ed7, 0x41d5ee3, 0x41d5eee,
        0x41d5ef7, 0x41d5f13, 0x41d5f19, 0x41d5f1b, 0x41d5f24, 0x41d5f26,
        0x41d5f2f, 0x41d5f4c, 0x41d5f52, 0x41d5f54, 0x41d5f5d, 0x41d5f7d,
        0x41d5f83, 0x41d5f85, 0x41d5f8b, 0x41d5fd3, 0x41d5fd6, 0x41d5fd9,
        0x41d5fdc, 0x41d5feb, 0x41d5fef, 0x41d6007, 0x41d6009, 0x41d6011,
        0x41d6015, 0x41d601b, 0x41d6024, 0x41d6049, 0x41d604e, 0x41d6058,
        0x41d606a, 0x41d6075),
    0x1426dc0: (0x1426dfe, 0x1426e88, 0x1426ee6, 0x1426f09, 0x1426f12, 0x1426f45),
    0x1427910: (0x142798e, 0x14279af, 0x14279d0, 0x14279f1, 0x1427a12,
                0x1427a33, 0x1427a8c, 0x1427c68),
    0x432b940: (0x432b951, 0x432b954, 0x432b978, 0x432b97c, 0x432ba0f, 0x432ba1a),
    0x43140f0: (0x4314104, 0x4314246, 0x431425f, 0x4314305, 0x431431b, 0x4314447, 0x4314452),
    0x3ef37d0: (0x3ef37e8, 0x3ef37f6, 0x3ef3816, 0x3ef3826, 0x3ef3854,
                0x3ef3885, 0x3ef38aa),
    0x1439bc0: (0x1439bde, 0x143a2d7, 0x143a5ab, 0x143a5b6),
    0x2799980: (0x279999a, 0x27999a6, 0x27999b6, 0x2799bfa),
    0x27fb8e0: (0x27fb8fa, 0x27fbab0),
    0x27b4150: (0x27b4169, 0x27b4186, 0x27b4407),
    0x27dbb20: (0x27dbb39, 0x27dbd9e),
    0x2da77c0: (0x2da781b, 0x2da7820, 0x2da7830, 0x2da7836, 0x2da7842,
                0x2da7873, 0x2da7877, 0x2da789e, 0x2da78a3, 0x2da78d3,
                0x2da7915, 0x2da792b, 0x2da7940),
    0x2dabca0: (0x2dabcee, 0x2dabd33, 0x2dabd4d, 0x2dabd68, 0x2dabd6c,
                0x2dabd72, 0x2dabd76, 0x2dabd84, 0x2dabd98, 0x2dabdc9,
                0x2dabdcd, 0x2dabdf8, 0x2dabe1c),
    0x26ce820: (0x26ce8b5, 0x26ce8ea, 0x26ce919, 0x26ce91d),
    0x26985d0: (0x2698618, 0x269861d, 0x2698622, 0x26986e4, 0x269870b, 0x2698713),
    0x2698f40: (0x2698fc4, 0x2698fe9, 0x2698fed, 0x2698ff8),
    0x2b2be60: (0x2b2c05c, 0x2b2c075, 0x2b2c078, 0x2b2c085, 0x2b2c089,
                0x2b2c08b, 0x2b2c0fd, 0x2b2c105, 0x2b2c112),
    0x2a191e0: (0x2a1934e, 0x2a1936f, 0x2a1937c, 0x2a19386, 0x2a193ff,
                0x2a19436, 0x2a19449, 0x2a1944f, 0x2a1949d, 0x2a194a0, 0x2a194a4),
    0x16940b0: (0x16940bb, 0x16940ea, 0x1694156, 0x16941c2),
    0x2b230d0: (0x2b232e3, 0x2b232e8, 0x2b232f0, 0x2b232f5, 0x2b232fd,
                0x2b23309, 0x2b2331c, 0x2b23327, 0x2b23358, 0x2b2336a),
    0x2698000: (0x2698014, 0x2698018, 0x2698024, 0x269802d, 0x2698055,
                0x26982f7, 0x2698326, 0x2698337, 0x2698344, 0x2698348,
                0x26983d3, 0x26983f0, 0x2698404, 0x269848f, 0x26984c4),
    0x231bc30: (0x231bc52, 0x231bc80, 0x231bc93, 0x231bc9a, 0x231bc9e,
                0x231bca6, 0x231bcac, 0x231bd40, 0x231bd57, 0x231bd9e, 0x231bdc3),
    0x2781840: (0x2781863, 0x2781897, 0x27818ba, 0x27818e8, 0x27819a3),
    0x2a0acc0: (0x2a0ad1f, 0x2a0ad22, 0x2a0ad25, 0x2a0ad29, 0x2a0ad34, 0x2a0ad3f,
                0x2a0ad42, 0x2a0adc4, 0x2a0afd5, 0x2a0affa, 0x2a0b07b, 0x2a0b0ec,
                0x2a0b0f3, 0x2a0b0f5, 0x2a0b103, 0x2a0b116, 0x2a0b120, 0x2a0b12a,
                0x2a0b14c, 0x2a0b197, 0x2a0b1b1),
}
SLOTS = {
    0x19693ee: (0x64e25a8, 0x41d5d90), 0x1969b95: (0x64e25a8, 0x41d5d90),
    0x41d5da5: (0x64e22d8, 0x176cc20), 0x176efe3: (0x64e22b8, 0x176d6c0),
    0x41d5de7: (0x64df880, 0x1426dc0), 0x1426dfe: (0x64df888, 0x1427910),
    0x1426e88: (0x64df7c8, 0x633a380), 0x1426f45: (0x64df7d0, 0x633a460),
    0x2da7940: (0x64e8440, 0x4f43230), 0x2dabe1c: (0x64e8570, 0x4f406a0),
}
TABLES = {
    0x7bec18: (0x3ef37f8, 0x3ef38a0, 0x3ef384a, 0x3ef3878, 0x3ef381c),
    0x47b390: (0x16940cb, 0x16941a3, 0x1694137, 0x169416d, 0x1694101),
}
DATA = {
    0x457c40: bytes.fromhex("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421"),
    0x457d80: bytes.fromhex("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347"),
    0x44112c: b"\x16invalid block height: \xc0\0",
    0x431809: b"\x1bTokio spawn_blocking join: \xc0\0",
    0x43ef2c: b" could not deserialize db value: \xc0\0",
}


def check(image, slots, facts):
    for site, data in facts.items():
        require(at(image, site, len(data)) == data, f"changed instruction at {site:#x}")
    for addr, data in DATA.items():
        require(at(image, addr, len(data)) == data, f"constant at {addr:#x}")
    for site, (slot, dest) in SLOTS.items():
        require(relative(image, site, b"\xff\x15") == slot and slots[slot] == dest, f"slot {site:#x}")
    for base, dests in TABLES.items():
        for j, dest in enumerate(dests):
            require(base+signed(at(image, base+4*j, 4)) == dest, "jump table")
    require(image.location(0x6444f08, slots) == ("evm_rpc/src/evm_store.rs", 465, 39), "range caller")
    require(image.location(0x6445168, slots) == ("db/src/block_reader.rs", 45, 114), "range reader")
    require(image.location(0x6445180, slots) == ("db/src/block_reader.rs", 27, 70), "point reader")


def inspect(image):
    verify_keys.check(image)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    slots = image.relative()
    inventory, facts = [], {}
    for start, sites in SITES.items():
        _, end = image.exact_fde(start)
        code = at(image, start, end-start)
        ins = {i.address: i for i in decoder.disasm(code, start)}
        require(sum(i.size for i in ins.values()) == len(code), "incomplete function")
        for site in sites:
            require(site in ins and site not in facts, f"invalid instruction {site:#x}")
            facts[site] = bytes(ins[site].bytes)
        inventory.append(dict(start=start, end=end, instructions=len(ins), sha256=sha(code),
                              sites=[dict(address=s, raw=facts[s].hex(),
                                          text=ins[s].mnemonic+" "+ins[s].op_str) for s in sites]))
    require(import_name(image, 0x64df568) == "memmove", "row projection")
    require(import_name(image, 0x64df9f8) == "bcmp", "duplicate keys")
    require(import_name(image, 0x64dfb50) == "memcmp", "key order")
    check(image, slots, facts)
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    addresses = list(facts) + list(DATA) + [b+4*j for b, arms in TABLES.items() for j in range(len(arms))]
    for addr in addresses:
        pos = image.offset(addr)
        changed.blob[pos] ^= 1
        try:
            check(changed, slots, facts)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted change at {addr:#x}")
        changed.blob[pos] ^= 1
    for slot, dest in set(SLOTS.values()):
        try:
            check(image, {**slots, slot: dest+1}, facts)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted redirected slot {slot:#x}")
    print(len(inventory), "complete FDEs,", len(addresses), "mutations and",
          len(set(SLOTS.values())), "slot redirects rejected")
    return inventory


# These operand lists are fixed independently of the relocation masks.
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
EXPECTED = {
    0x1427910: (0x14268e0,) + (0x14275e0,)*8,
    0x26ce820: (0x64dfb50,)*2,
    0x24888d0: (0x64df568, 0x64df508),
    0x2489020: (0x64df568, 0x64df508),
    0x28262a0: (0x2781840, FREE, 0x2781840, FREE, RESUME, PANIC),
    0x2304b90: (0x230e6e0, FREE, 0x230e6e0, FREE, RESUME, PANIC),
}
for shrink, guard in ((0x24d2dd0, 0x24888d0), (0x24d42d0, 0x2489020)):
    EXPECTED[shrink] = (0x64df508, 0x64df508, 0x64df568, 0x64df588, 0x64df498, FREE, guard, RESUME)
NEW = {0x26ce820, 0x24d2dd0, 0x28262a0, 0x2304b90}
DIRECT = {
    0x14268e0: "header_payload_length", 0x14275e0: "ruint7support9alloy_rlp",
    0x24888d0: "shrink_to..Guard", 0x2489020: "shrink_to..Guard",
    0x2781840: "checked..CheckedBlock", 0x230e6e0: "checked..CheckedBlock",
    RESUME: "_Unwind_Resume",
}
GOT = {
    FREE: (0x635de30, "_rjem_sdallocx"), PANIC: (0x1680cab, "panic_in_cleanup"),
    0x64df588: (0x635a7a0, "_rjem_realloc"), 0x64df498: (0x141e264, "handle_error"),
}
IMPORTS = {0x64df508: "memcpy", 0x64df568: "memmove", 0x64dfb50: "memcmp"}


def objects(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"archive-admission"
    stem, = [p.name for p in deps.glob("archive_admission-*") if p.samefile(binary)]
    live = {s.split()[-1]: (int(s.split()[0], 16), int(s.split()[1], 16))
            for s in subprocess.check_output(["nm", "-S", "--defined-only", binary], text=True).splitlines()
            if len(s.split()) == 4}
    found = {}
    for path in sorted(deps.glob(stem+".*.o")):
        if not any(x in path.name for x in [".archive_admission.", ".node115_archive_block-", ".alloy_consensus-"]):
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


def verify(image, directory):
    inventory = inspect(image)
    exports = objects(directory)
    slots = image.relative()
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    records, rebuilt, redirects = [], bytearray(), 0
    for addr, name in IMPORTS.items():
        require(import_name(image, addr) == name, f"import {name}")
    require(import_name(image, relative(image, RESUME, b"\xff\x25"), True) == "_Unwind_Resume", "unwind")

    def root(tag):
        source, = {v for k, v in exports.items() if tag in k}
        return source

    def child(source, tag):
        obj, key = source
        found = set()
        for _, kind, add, (label, sec, pos) in obj.edges(key):
            if tag not in label or kind not in (4, 9):
                continue
            require(add == -4 and not pos, f"child {tag}")
            found.add((obj, sec) if sec in obj.functions else exports[label])
        selected, = found
        return selected

    def record(va, source, role):
        nonlocal redirects
        obj, sec = source
        label, code, rels = obj.functions[sec]
        require(label in exports, f"unused function {label}")
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        ins = list(decoder.disasm(target, va))
        require(sum(i.size for i in ins) == len(target), "partial function")
        masks = [dict(offset=x, kind=k, addend=a) for x, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        bindings = []
        if va in EXPECTED:
            require(result and result["relocation_qualified"], f"match {va:#x}")
            require(not compare(bytes([code[0]^1])+code[1:], target, masks)["relocation_qualified"],
                    "entry mutation")
            fields = {i.address-va+x for i in ins for x, size in
                      ((i.disp_offset, i.disp_size), (i.imm_offset, i.imm_size)) if size == 4}

            def targets(data):
                return tuple(va+x+4+signed(data, x) for x, _, _ in rels)

            require(targets(target) == EXPECTED[va], f"target operands {va:#x}")
            for x, kind, add, (symbol, _, pos) in obj.edges(sec):
                require(x in fields and add == -4 and not pos, "field")
                addr = va+x+4+signed(target, x)
                entry = dict(offset=x, address=addr, symbol=caption(symbol))
                if addr in DIRECT:
                    require(kind == 4 and DIRECT[addr] in symbol, f"direct {addr:#x}")
                elif addr in IMPORTS:
                    require(kind == 9 and symbol == IMPORTS[addr], "import")
                else:
                    dest, hint = GOT[addr]
                    require(kind == 9 and slots[addr] == dest and hint in symbol, f"slot {addr:#x}")
                    entry["callee"] = dest
                bindings.append(entry)
                altered = bytearray(target)
                altered[x] ^= 1
                require(compare(code, altered, masks)["relocation_qualified"] and
                        targets(altered) != EXPECTED[va], "undetected redirection")
                redirects += 1
            require(len(bindings) == len(masks), "operand count")
        else:
            require(not result or not result["relocation_qualified"], f"reassess {va:#x}")
        print(hex(va), role, len(code), len(target), result and result["raw_equal_bytes"])
        records.append(dict(start=va, end=end, role=role, symbol=caption(label),
                            source_offset=len(rebuilt), source_size=len(code),
                            source_body_sha256=sha(code), target_body_sha256=sha(target),
                            target_hex=target.hex(), relocations=masks,
                            bindings=bindings, comparison=result))
        rebuilt.extend(code)

    admission = root("..checked..CheckedBlock$u20$as$u20$core..convert..TryFrom")
    record(0x41d5d90, admission, "checked block")
    record(0x176cc20, child(admission, "8assemble17"), "wire conversion")
    record(0x1427910, child(admission, "header..Header$u20$as"), "header RLP")
    maps = {v for k, v in exports.items() if "UniqueMap" in k and "6finish17" in k}
    require(len(maps) == 2, "two map builders")
    for builder in sorted(maps, key=lambda src: len(src[0].functions[src[1]][1])):
        inner = any("bcmp" == label for _, _, _, (label, _, _) in builder[0].edges(builder[1]))
        role = "input" if inner else "address"
        record(0x2dabca0 if inner else 0x2da77c0, builder, role+" map")
        shrink = child(builder, "9shrink_to17")
        record(0x24d42d0 if inner else 0x24d2dd0, shrink, role+" ring shrink")
        record(0x2489020 if inner else 0x24888d0, child(shrink, "shrink_to..Guard"), role+" guard")
        if inner:
            record(0x26ce820, child(builder, "insertion_sort_shift_left"), "input small sort")
    scan = root("11BlockReader4scan17")
    record(0x2698f40, root("11BlockReader5point17"), "typed point")
    record(0x2698000, scan, "typed scan")
    collect = child(scan, "from_iter_in_place")
    record(0x231bc30, collect, "row projection")
    record(0x28262a0, child(collect, "into_iter..IntoIter"), "pair iterator drop")
    record(0x2304b90, child(collect, "InPlaceDstDataSrcBufDrop"), "projected buffer drop")
    require({r["start"] for r in records if r["bindings"]} == set(EXPECTED), "binding coverage")
    windows = [dict(start=r["start"], end=r["end"]) for r in records if r["start"] in NEW]
    require(len(windows) == len(NEW), "count")
    print(len(EXPECTED), "entry mutations and", redirects, "masked redirects rejected")
    return dict(target_sha256=SHA256, inventory=inventory, records=records, windows=windows), rebuilt.hex()+"\n"


def same_export(saved, fresh):
    # The probe's first-party crates are path dependencies outside this packet's
    # workspace, so Cargo hashes their absolute checkout path into crate metadata.
    # Legacy symbol hashes (17h<16 hex>E) and ThinLTO .llvm.<N> suffixes therefore
    # differ between clones; every other byte must match.
    def stable(text):
        return re.sub(r"17h[0-9a-f]{16}E", "17hE", re.sub(r"\.llvm\.[0-9]+", ".llvm", text))
    return stable(saved) == stable(fresh)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, raw = verify(load_image(), args.directory)
    for path, data in [(HERE/"records.json", json.dumps(report, indent=2)+"\n"), (HERE/"rebuilt.hex", raw)]:
        if args.write and not same_export(path.read_text(encoding="utf-8"), data):
            path.write_text(data, encoding="utf-8")
        require(same_export(path.read_text(encoding="utf-8"), data), path.name)

