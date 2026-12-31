"""RE-009. Check the Reth115 archive row read by node #115."""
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
from verify_keys import check
from verify_properties import Object, SHA256, at, caption, compare, load_image, relative, require, sha, signed

# A pair gives visit_bytes and visit_str respectively. Shorter string matches
# for other identifiers are inlined in the parent deserializer.
VISITORS = {
    "ReceiptWire": (0x1802650,),
    "BlockBodyWire": (0x18034b0,),
    "TransactionSignedWire": (0x180c7c0,),
    "TxLegacyWire": (0x1803310, 0x22dc460),
    "TxEip2930Wire": (0x18035b0, 0x22dcd90),
    "TxEip1559Wire": (0x22dc660, 0x22dc980),
    "TxEip4844Wire": (0x22dcec0, 0x22dd520),
    "TxEip7702Wire": (0x22dd6f0, 0x22ddac0),
    "Withdrawal": (0x18282d0,),
    "Header": (0x22e0b30, 0x22e15e0),
    "TxTypeWire": (0x22dc0f0, 0x22dc290),
    "ReadPrecompileResult": (0x2692850, 0x2692a20),
}
CROSS = {"TxTypeWire", "ReadPrecompileResult"}
DEPENDENCY = {"Withdrawal": "alloy_eips", "Header": "alloy_consensus"}
CALLS = {
    0x298ee09: 0x1c4bf10, 0x1c4c267: 0x18fdb70, 0x1c4c2c2: 0x2a00100,
    0x1c4c4ae: 0x29fee10, 0x29fee34: 0x19f9bc0, 0x22a799b: 0x1c49f40,
    0x26e5dc8: 0x1b772a0, 0x22e2189: 0x19f9bc0, 0x22e2244: 0x1992b90,
    0x2a00124: 0x18fdb70, 0x296762e: 0x19f9bc0,
    0x2698618: 0x1968f20, 0x19690f4: 0x17b82e0, 0x17b83f0: 0x18eabc0,
    0x18eb613: 0x1bf2a40, 0x18ebab6: 0x1b356f0,
    0x1bf345e: 0x1b09800, 0x1bf367a: 0x1a9ef20,
    0x1aa0b31: 0x22e0b30, 0x1aa0b74: 0x22e15e0,
    0x1b35def: 0x18034b0, 0x1b3618c: 0x1ac14d0,
    0x1b36677: 0x1aaa8b0, 0x1b36c4d: 0x22a9660,
    0x1ac1687: 0x2686f00, 0x2686fae: 0x1a2de80,
    0x1aaaa67: 0x2685d50, 0x2685e13: 0x1a9ef20,
    0x22a970f: 0x17e3a60, 0x17e3ce9: 0x267e080,
    0x267e133: 0x1be6a00, 0x1be7018: 0x18282d0,
    0x1a2e584: 0x180c7c0, 0x1a2e829: 0x298edb0, 0x1a2eaae: 0x17b6e60,
    0x17b6f34: 0x22dbf20, 0x22dbf3a: 0x1a3a840,
    0x1a3ac61: 0x22dc0f0, 0x1a3ad16: 0x22dc290,
    0x22dbf6a: 0x19db850, 0x22dc084: 0x1939560, 0x22dc021: 0x1b80670,
    0x22dc051: 0x1b11530, 0x22dbfe7: 0x1bf4160,
    0x19dc02b: 0x1803310, 0x19dc05c: 0x22dc460, 0x19dc338: 0x2967550,
    0x19dc362: 0x22e2140, 0x19dc387: 0x22e2200, 0x19dc3c3: 0x22e2140,
    0x19dc3ec: 0x26e5d30, 0x19dcd4d: 0x2a00100, 0x19dcda8: 0x18be2a0,
    0x1939f72: 0x18035b0, 0x1939fb3: 0x22dcd90,
    0x193a49c: 0x19f9bc0, 0x193a4c8: 0x22e2140,
    0x193a4fc: 0x22e2200, 0x193a535: 0x22e2140, 0x193af96: 0x18bbb20,
    0x1b81378: 0x22dc660, 0x1b813ac: 0x22dc980,
    0x1b8165c: 0x19f9bc0, 0x1b81688: 0x22e2140, 0x1b816b9: 0x22e2140,
    0x1b816ed: 0x22e2200, 0x1b81726: 0x22e2200, 0x1b8176f: 0x26e5d30,
    0x1b82288: 0x18bbb20, 0x18bbb48: 0x17e6e90,
    0x1b1217a: 0x22dcec0, 0x1b121ae: 0x22dd520, 0x1b127fa: 0x1b772a0,
    0x1b13844: 0x18bbb20, 0x1b13896: 0x18bac30, 0x1b138f7: 0x18b9e20,
    0x18bac4e: 0x18e9a20, 0x18b9e8f: 0x1992b90,
    0x1bf5365: 0x22dd6f0, 0x1bf5399: 0x22ddac0, 0x1bf46d6: 0x1b772a0,
    0x1bf6385: 0x18bbb20, 0x1bf63df: 0x18bd890, 0x18bd8ae: 0x1a49c60,
    0x196a54e: 0x1a3cfa0, 0x1a3d157: 0x2677f20, 0x2677fe5: 0x1c49f40,
    0x1c4a63b: 0x1802650, 0x1c4a9f6: 0x17b3720, 0x1c4aa32: 0x26328c0,
    0x1c4b86c: 0x1ae5af0, 0x1ae5ca7: 0x267be20, 0x267bf4d: 0x1ba88a0,
    0x17b385b: 0x1b67dd0, 0x1b681f1: 0x22dc0f0, 0x1b682a6: 0x22dc290,
    0x196ae60: 0x196d300, 0x196d4b7: 0x2689540, 0x268960a: 0x1be2370,
    0x1be31ed: 0x17b6e60, 0x1be366a: 0x22a7900, 0x1be3bde: 0x22a59a0,
    0x1be2f32: 0x1b772a0, 0x1be304b: 0x1c49f40,
    0x196a5f8: 0x18c9bc0, 0x18c9cf5: 0x2799980, 0x18c9da3: 0x27fb8e0,
    0x2799a49: 0x1b772a0, 0x2799aa1: 0x1bca080, 0x27fb9bf: 0x19505d0,
    0x1950789: 0x1b772a0, 0x1950832: 0x1bca080,
    0x1bca1b5: 0x27b4150, 0x1bca263: 0x27dbb20,
    0x27b424c: 0x1b8c5a0, 0x27b42ad: 0x17b0ce0, 0x27dbc18: 0x1c35ed0,
    0x1c3605c: 0x1b8c5a0, 0x1c36354: 0x17b0ce0, 0x1b8cf26: 0x18be2a0,
    0x17b0d4a: 0x2692070, 0x2692087: 0x18e9330, 0x26920b8: 0x19abd80,
    0x18e9751: 0x2692850, 0x18e9806: 0x2692a20, 0x19acd8a: 0x18be2a0,
    0x2799d19: 0x18bdb30, 0x27fbb66: 0x18bdb30, 0x27b4530: 0x18bdb30,
    0x27dbe53: 0x18bdb30,
}
FACTS = {
    0x18eb5fe: "test ebp, ebp", 0x18eb8f9: "cmp ebp, 1",
    0x1bf3446: "test ebp, ebp", 0x1bf3664: "cmp ebp, 1",
    0x1b361de: "cmp r12d, 1", 0x1b366c3: "cmp r12d, 2",
    0x1b366c7: "jne 0x1b36c42", 0x1b366e3: "mov esi, 2",
    0x1a2e816: "test ebp, ebp", 0x1a2ea9a: "cmp ebp, 1",
    0x1b09b1f: "cmp r8d, 0x20", 0x1b09d26: "cmp ebx, 0x20",
    0x1b775ed: "cmp r8d, 0x14", 0x1b777da: "cmp ebx, 0x14",
    0x19fa083: "cmp ebx, 8", 0x1993048: "cmp ebx, 0x10", 0x18fe06e: "cmp ebx, 0x20",
    0x19dc349: "cmp ebp, 1", 0x19dc373: "cmp ebp, 2", 0x19dc39a: "cmp ebp, 3",
    0x19dc3d0: "cmp ebp, 4", 0x1b81671: "cmp r15d, 1", 0x1b8169d: "cmp r15d, 2",
    0x1b816ce: "cmp r15d, 3", 0x1b81702: "cmp r15d, 4", 0x1b81743: "cmp r15d, 5",
    0x1c4aa1e: "cmp ebp, 1", 0x1c4aa5a: "cmp ebp, 2", 0x1c4b851: "cmp ebp, 3",
    0x1be2f03: "cmp al, 0xc0", 0x1be3019: "cmp al, 0xc0",
    0x1be34b7: "cmp ebx, 1", 0x1be34ba: "jne 0x1be365f",
    0x1be38ba: "cmp ebx, 2", 0x1be38bd: "jne 0x1be3bd3",
    0x18c9c15: "cmp al, 0x90", 0x18c9c1e: "jmp 0x18c9cbe",
    0x18c9c23: "cmp al, 0xa0", 0x18c9c2c: "jmp 0x18c9d6c",
    0x1bca0d5: "cmp al, 0x90", 0x1bca0de: "jmp 0x1bca17e",
    0x1bca0e3: "cmp al, 0xa0", 0x1bca0ec: "jmp 0x1bca22c",
    0x1b8cf16: "test ebp, ebp", 0x1b8d163: "cmp ebp, 1", 0x19acd79: "cmp ebp, 1",
    0x22dbf60: "jmp rax", 0x26920ae: "jmp rax",
}
LITERALS = {
    0x18eb831: b"header", 0x18ebe1f: b"body", 0x1bf399e: b"header", 0x1bf39e8: b"hash",
    0x1b3640a: b"transactions", 0x1b369a4: b"ommers", 0x1b376f1: b"withdrawals",
    0x1a2ee50: b"signature", 0x1a2f124: b"transaction",
    0x1c4ac78: b"tx_type", 0x1c4af91: b"success", 0x1c4b00e: b"cumulative_gas_used",
    0x1c4b091: b"logs", 0x1be3775: b"tx", 0x1be4465: b"from", 0x1be44b4: b"receipt",
    0x1b8d3b5: b"gas_limit", 0x1b8d506: b"input", 0x19aca24: b"gas_used", 0x19acba5: b"bytes",
    0x1aa2895: b"slotNumberstruct Header with 23 elements",
    0x2799d0d: b"duplicate key", 0x27fbb5a: b"duplicate key",
    0x27b4524: b"duplicate key", 0x27dbe47: b"duplicate key",
}
GAS = [0x1c4b833, 0x1b8d8fb, 0x19acd65]
TABLES = {
    0x22dbf52: (0x5e9648, [0x22dbf62, 0x22dc079, 0x22dc016, 0x22dc046, 0x22dbfdc]),
    0x26920a0: (0x5f2a08, [0x26920b0, 0x26921c9, 0x26920fc, 0x269216e]),
}


def inspect(image, decoder, slots):
    probes = set()
    for site, dest in CALLS.items():
        require(relative(image, site, b"\xe8") == dest, f"call {site:#x}")
        probes.add(site+1)
    for site in GAS:
        slot = relative(image, site, b"\xff\x15")
        require(slot == 0x64e2580 and slots[slot] == 0x348e980, "numeric reader")
        probes.add(site+2)
    for site, expected in FACTS.items():
        i = next(decoder.disasm(at(image, site, 15), site), None)
        require(i and i.mnemonic+" "+i.op_str == expected, f"branch or width {site:#x}")
        probes.add(site)
    for site, expected in LITERALS.items():
        dest = relative(image, site, b"\x48\x8d\x35" if expected in (b"duplicate key", b"signature") else b"\x48\x8d\x05")
        require(at(image, dest, len(expected)) == expected, f"literal {site:#x}")
        probes.add(dest)
    for site, (base, arms) in TABLES.items():
        require(relative(image, site, b"\x48\x8d\x0d") == base, "variant table")
        for j, addr in enumerate(arms):
            entry = base+j*4
            require(base+signed(at(image, entry, 4)) == addr, "dispatch arm")
            probes.add(entry)
    return probes


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"archive-block-payloads"
    stem, = [p.name for p in deps.glob("archive_block_payloads-*") if p.samefile(binary)]
    live = {line.split()[-1] for line in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if line.split()}
    found = {}
    for path in sorted(deps.glob(stem+".*.o")):
        if not any(x in path.name for x in [".archive_block_payloads.", ".node115_archive_block-"]):
            continue
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            if name not in live or "__FieldVisitor" not in name:
                continue
            for ty, addresses in VISITORS.items():
                if ".."+ty+"$GT$" not in name:
                    continue
                for method, va in zip(["visit_bytes", "visit_str"], addresses):
                    if method+"17" in name:
                        require(va not in found and DEPENDENCY.get(ty, "node115_archive_block") in name,
                                f"ambiguous visitor {ty}")
                        found[va] = ty, method, obj, sec
    for ty, addresses in VISITORS.items():
        require(set(addresses) <= found.keys(), f"missing live visitor {ty}")
    return found


def bindings(image, va, target, obj, sec, boundaries):
    # A code reference to an interior table uses section offset plus addend
    # plus four. Each table entry is itself PC32 relative to the table base.
    result = []
    for n, k, a, (_, key, pos) in obj.edges(sec):
        require(k == 2, "unclassified non-PC32 operand")
        dest = va+n+4+signed(target, n)
        idx = pos+a+4
        row = dict(offset=n, destination=dest, section_offset=idx)
        result.append(row)
        if key == ".rodata.cst16":
            raw = obj.data[key][idx:idx+16]
            require(len(raw) == 16 and raw == at(image, dest, 16), "field literal vector")
            row["literal_hex"] = raw.hex()
            continue
        require(key.startswith(".rodata.") and 0 <= idx < len(obj.data[key]), "table section")
        edges = list(obj.edges(key))
        require([e[0] for e in edges] == list(range(0, len(obj.data[key]), 4)), "partial table")
        starts = sorted(position+add+4 for _, _, add, (_, name, position) in obj.edges(sec) if name == key)
        require(starts[0] == 0 and all(s % 4 == 0 for s in starts), "table starts")
        stop = next((s for s in starts if s > idx), len(obj.data[key]))
        jumps = []
        for off, kind, add, (_, body, base) in edges[idx//4:stop//4]:
            require(kind == 2 and body == sec, "table entry target")
            entry = dest + off - idx
            address = dest + signed(at(image, entry, 4))
            require(address == va+base+add-(off-idx) and address in boundaries, f"jump {entry:#x}")
            jumps.append(dict(entry=entry, offset=off, addend=add, destination=address))
        require(len(jumps)*4 == stop-idx and jumps, "empty or partial field dispatch")
        row["jumps"] = jumps
    return result


def verify(image, directory):
    check(image)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    slots = image.relative()
    probes = inspect(image, decoder, slots)
    funcs = sources(directory)
    inventory = []
    sites = set(CALLS) | set(GAS) | set(FACTS) | set(LITERALS) | set(TABLES)
    starts = set(CALLS.values()) | {image.fde(site)[0] for site in sites}
    require(set(funcs) <= starts, "unreachable visitor")
    boundaries = set()
    for start in sorted(starts):
        _, end = image.exact_fde(start)
        raw = at(image, start, end-start)
        instructions = list(decoder.disasm(raw, start))
        require(sum(i.size for i in instructions) == len(raw), f"incomplete FDE {start:#x}")
        boundaries.update(i.address for i in instructions)
        inventory.append(dict(start=start, end=end, sha256=sha(raw), instructions=len(instructions)))
    require(sites <= boundaries and all(set(arms) <= boundaries for _, arms in TABLES.values()),
            "interior instruction")
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    for addr in probes:
        off = image.offset(addr)
        changed.blob[off] ^= 1
        try:
            inspect(changed, decoder, slots)
        except ValueError:
            pass
        else:
            raise ValueError(f"undetected change {addr:#x}")
        changed.blob[off] ^= 1
    print(len(inventory), "complete FDEs,", len(probes), "call, branch, literal and variant controls")
    rebuilt = bytearray()
    rows, windows = [], []
    controls = 0
    for va, (ty, method, obj, sec) in sorted(funcs.items()):
        name, code, rels = obj.functions[sec]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        refs = []
        if ty not in CROSS:
            require(result and result["relocation_qualified"], f"body mismatch {va:#x}")
            refs = bindings(image, va, target, obj, sec, boundaries)
            require(len(refs) == len(masks), "missed reference")
            windows.append(dict(start=va, end=end))
            corrupt = bytes([code[0]^1])+code[1:]
            require(not compare(corrupt, target, masks)["relocation_qualified"], "entry check")
            for ref in refs:
                for addr in ([j["entry"] for j in ref["jumps"]] if "jumps" in ref else [ref["destination"]]):
                    off = image.offset(addr)
                    changed.blob[off] ^= 1
                    try:
                        bindings(changed, va, target, obj, sec, boundaries)
                    except ValueError:
                        controls += 1
                    else:
                        raise ValueError(f"undetected linked data change {addr:#x}")
                    changed.blob[off] ^= 1
        rows.append(dict(start=va, end=end, type=ty, method=method, symbol=caption(name),
                         target_hex=target.hex(), target_body_sha256=sha(target),
                         source_offset=len(rebuilt), source_size=len(code), source_body_sha256=sha(code),
                         comparison=result, relocations=masks, bindings=refs))
        rebuilt.extend(code)
        print(hex(va), ty, method, len(code), len(target), result and result["raw_equal_bytes"])
    print(len(windows), "field visitors,", controls, "linked data mutations rejected")
    return dict(target_sha256=SHA256, inventory=inventory, records=rows, windows=windows), rebuilt.hex()+"\n"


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
    parser.add_argument("directory",type=Path)
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    print(SHA256,"Capstone",cs.__version__)
    report,raw = verify(load_image(),args.directory)
    for path,data in [(HERE/"records.json",json.dumps(report,indent=2, sort_keys=True)+"\n"),(HERE/"rebuilt.hex",raw)]:
        if args.write and not same_export(path.read_text(),data):
            path.write_text(data)
        require(same_export(path.read_text(),data),path.name)
