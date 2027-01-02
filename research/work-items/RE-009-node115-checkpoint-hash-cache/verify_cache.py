"""RE-009. JSON input, fallback, pretty output and cache record comparisons."""
import argparse
from copy import copy
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-rocksdb-checkpoint-properties"))
from verify_properties import Object, SHA256, at, compare, import_name, load_image, relative, require, sha, signed, stable

READ, OUTER, INNER, BYTES = 0x3ef1790, 0x411f770, 0x40833f0, 0x3fd2880
WRITE, RECORD, ENTRY, ARRAY, NUMBER = 0x38c2230, 0x36c5cf0, 0x46545c0, 0x4670ae0, 0x4648c20
CALLS = {
    0x38c2749: 0x422e730, 0x422e88c: 0x159fca0, 0x422e97a: READ, 0x3ef17d9: OUTER,
    0x411f95b: INNER, 0x411fe62: INNER, 0x411ffbc: INNER,
    0x411fd41: INNER, 0x411fda1: INNER, 0x411fe01: INNER,
    0x40835f9: 0x3ef3110, 0x4083b6f: 0x3ef3110, 0x4083bb2: 0x36c5fa0,
    0x4083ad0: 0x3ef3110, 0x4083b0a: 0x3ef3110, 0x4083a13: BYTES,
    0x36c5fc7: BYTES, 0x3fd2a16: 0x3f4cb30, 0x3fd2a35: 0x3f86140,
    0x3fd2ab4: 0x3ef3560, 0x5c56f56: 0x5c55f50,
    0x38c284a: 0x3d4cbe0, 0x38c287c: 0x3d4c7c0, 0x38c28ae: 0x3d4d000,
    0x38c2867: 0x3c27f30, 0x38c2899: 0x3c284f0, 0x38c28c8: 0x3c28210,
    0x38c292d: 0x38c2580, 0x38c263b: 0x422f030, 0x422f124: 0x159fca0,
    0x422f1f8: WRITE, 0x38c22da: RECORD, 0x38c2346: RECORD, 0x38c23b5: RECORD,
    0x36c5d5a: NUMBER, 0x36c5d88: NUMBER, 0x36c5db2: ENTRY,
    0x46545cb: 0x4713ba0, 0x465460e: ARRAY,
}
GOT = {
    0x422e8ea: (0x64e09c0, 0x5ca4940), 0x5ca4c25: (0x64dfca8, 0x16815e0),
    0x3fd292b: (0x64ea668, 0x5c56f10), 0x38c2947: (0x64df508, "memcpy"),
}
FACTS = {
    0x422e887: "mov ecx, 3", 0x422e893: "je 0x422e8d8",
    0x5ca4c2b: "cmp qword ptr [rbp - 0x1e0], 0", 0x5ca4c33: "je 0x5ca4c4d",
    0x5ca4c44: "mov r12d, 1", 0x422e906: "jno 0x422e949",
    0x422e919: "mov qword ptr [rbx], 1", 0x422e987: "cmp dword ptr [rsp + 0x80], 1",
    0x422e98f: "jne 0x422ea3b", 0x422e9a6: "mov qword ptr [rbx], 1",
    0x3ef17fd: "movabs rdi, 0x100002600", 0x3ef1816: "cmp r8, 0x20",
    0x3ef181a: "ja 0x3ef185e", 0x3ef181c: "bt rdi, r8", 0x3ef1820: "jae 0x3ef185e",
    0x411f833: "cmp esi, 0x5b", 0x411f836: "je 0x411f8f2",
    0x411f83c: "cmp esi, 0x7b", 0x411f83f: "jne 0x41201ce",
    0x4083495: "cmp esi, 0x5b", 0x4083498: "je 0x4083589",
    0x408349e: "cmp esi, 0x7b", 0x40834a1: "jne 0x4083e34",
    0x3fd2904: "cmp r8, 0x22", 0x3fd2908: "jne 0x3fd294d",
    0x3fd2931: "cmp dword ptr [rsp + 0x38], 2", 0x3fd293b: "jne 0x3fd2aed",
    0x5c56f51: "xor esi, esi", 0x5c56f89: "cmp eax, 0x22", 0x5c56f91: "cmp eax, 0x5c",
    0x3fd2af2: "cmp rdi, 0x800", 0x3fd2af9: "jne 0x3fd2c2e",
    0x3fd294d: "cmp r8d, 0x5b", 0x3fd2a27: "jne 0x3fd2b98",
    0x3fd2a46: "mov byte ptr [rsp + r15 + 0x38], al",
    0x3fd2a4e: "cmp r15, 0x800", 0x3fd2a55: "jne 0x3fd2a10",
    0x3f86233: "cmp ecx, 1", 0x3f86238: "cmp ecx, 2", 0x3f8623d: "cmp rax, 0x100",
    0x3f86243: "jb 0x3f86259", 0x3f86251: "cmp rax, 0x100", 0x3f86257: "jae 0x3f86298",
    0x38c274e: "cmp dword ptr [rsp + 0x930], 1", 0x38c2756: "jne 0x38c27af",
    0x38c2760: "mov qword ptr [rsp + 0x2450], 0", 0x38c2783: "mov edx, 0x818",
    0x38c2796: "mov edx, 0x818", 0x38c27aa: "jmp 0x38c2836",
    0x38c27ec: "mov qword ptr [rsp + 0x3570], 1", 0x38c280b: "mov qword ptr [rsp + 0x3d88], 1",
    0x38c282a: "mov qword ptr [rsp + 0x2450], 1",
    0x38c2842: "mov esi, 0x1a", 0x38c2874: "mov esi, 0x1b", 0x38c28a6: "mov esi, 0x1c",
    0x38c293a: "mov edx, 0x1b20", 0x38c2640: "test rax, rax",
    0x38c2643: "je 0x38c264d", 0x38c264b: "call qword ptr [rcx]",
    0x422f11f: "mov ecx, 3", 0x422f12b: "je 0x422f19e", 0x422f19e: "mov edi, 0x80",
    0x422f1d9: "mov qword ptr [rsp + 0x48], 2", 0x422f1e2: "mov qword ptr [rsp + 0x50], 0",
    0x38c2252: "inc rax", 0x38c230e: "lea rdi, [rbx + 0x810]", 0x38c237a: "add rbx, 0x1020",
    0x38c2478: "mov byte ptr [rax + rsi], 0x7d",
    0x36c5d44: "lea rcx, [rbx + 0x800]", 0x36c5d72: "lea rcx, [rbx + 0x808]",
    0x36c5daf: "mov rcx, rbx", 0x4654603: "mov ecx, 0x800",
    0x4670b25: "mov byte ptr [rax + r14], 0x5b", 0x4670b81: "mov byte ptr [rax + r14], 0xa",
    0x4670bb8: "call r13", 0x4670bc2: "dec rbp", 0x4670bc5: "jne 0x4670ba0",
    0x4670c04: "mov word ptr [rax + r14], 0xa2c", 0x4670d73: "mov byte ptr [rax + r14], 0xa",
    0x4670de7: "mov byte ptr [rax + r14], 0x5d",
}
for pc in (0x38c22c6, 0x38c2335, 0x38c23a1, 0x46545f1):
    FACTS[pc] = "mov word ptr [rax + rsi], 0x203a"
for pc in (0x38c27e4, 0x38c2800, 0x38c281f, 0x38c25e8, 0x38c2602, 0x38c2619):
    FACTS[pc] = "mov edx, 0x810"

DATA = {
    0x44f3c9: (b"\xc0\x0f/lt_hashes.json\0", [0x38c2718, 0x38c25be]),
    0x7c95c0: (b"rmp", [0x422e880]), 0x4659e5: (b"rmp", [0x422f118]),
    0x7c809e: (b"  ", [0x422f1cd]),
    0x7c1f91: (b"accounts_hash", [0x41200d9, 0x4120212]),
    0x7c1f9e: (b"contracts_hash", [0x412011c, 0x412022f]),
    0x7c1fac: (b"storage_hash", [0x4120139, 0x41201f5]),
    0x7c263e: (b"n_elements", [0x4083d6d, 0x4083e7b]),
    0x7c2648: (b"n_bytes", [0x4083da2, 0x4083e5e]),
    0x459eb4: (b"hash", [0x4083dbf, 0x4083e98, 0x36c5da0]),
    0x7a1422: (b"accounts_hash", [0x38c2285]), 0x7a142f: (b"contracts_hash", [0x38c22ed]),
    0x7a143d: (b"storage_hash", [0x38c2359]), 0x79da94: (b"n_elements", [0x36c5d4b]),
    0x79da9e: (b"n_bytes", [0x36c5d79]), 0x79dc79: (b"\n", [0x36c5dfe]),
    0x7db8e6: (b"internal error: entered unreachable code", [0x4654620]),
}


def trace(im):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    slots = im.relative()
    require(import_name(im, 0x64df508) == "memcpy", "copy relocation")
    refs = {pc: addr for addr, (_, locs) in DATA.items() for pc in locs}

    def inspect(image):
        for pc, dest in CALLS.items():
            require(relative(image, pc, b"\xe8") == dest, f"call {pc:#x}")
        for pc, (slot, dest) in GOT.items():
            require(relative(image, pc, b"\xff\x15") == slot and
                    slots.get(slot, "memcpy" if slot == 0x64df508 else None) == dest, f"GOT {pc:#x}")
        for pc, fact in FACTS.items():
            i = next(decoder.disasm(at(image, pc, 15), pc), None)
            require(i and i.mnemonic+" "+i.op_str == fact, f"fact {pc:#x}")
        for addr, (raw, _) in DATA.items():
            require(at(image, addr, len(raw)) == raw, f"literal {addr:#x}")
        for pc, addr in refs.items():
            i = next(decoder.disasm(at(image, pc, 15), pc), None)
            require(i and i.mnemonic == "lea" and i.operands[1].mem.base == cs.x86.X86_REG_RIP and
                    pc+i.size+i.disp == addr, f"reference {pc:#x}")

    inspect(im)
    sites = set(CALLS) | set(GOT) | set(FACTS) | set(refs)
    starts = {im.fde(pc)[0] for pc in sites} | set(CALLS.values())
    inventory, boundaries = [], set()
    for start in sorted(starts):
        _, end = im.exact_fde(start)
        raw = at(im, start, end-start)
        ins = list(decoder.disasm(raw, start))
        require(sum(i.size for i in ins) == end-start, f"incomplete {start:#x}")
        boundaries.update(i.address for i in ins)
        inventory.append(dict(start=start, end=end, sha256=sha(raw), instructions=len(ins)))
    require(sites <= boundaries, "interior instruction")
    bad = copy(im)
    bad.blob = bytearray(im.blob)
    controls = [pc + next(decoder.disasm(at(im, pc, 15), pc)).size - 1 for pc in FACTS]+list(DATA)+[pc+1 for pc in CALLS]+[pc+2 for pc in GOT]+[pc+3 for pc in refs]
    for pc in controls:
        off = im.offset(pc)
        bad.blob[off] ^= 1
        try:
            inspect(bad)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted change {pc:#x}")
        bad.blob[off] ^= 1
    print(len(inventory), "complete FDEs,", len(controls), "mutated instructions, calls and literals rejected")
    return inventory


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"checkpoint-hash-cache"
    stem, = [p.name for p in sorted(deps.glob("checkpoint_hash_cache-*")) if p.samefile(binary)]
    live = {line.split()[-1] for line in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if line.split()}
    functions = {}
    for path in sorted(deps.glob(stem+".*.o")):
        if not any(x in path.name for x in [".checkpoint_hash_cache.", ".node115_checkpoint_hash-"]):
            continue
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            if name in live and any(s in name for s in (
                "from_trait", "deserialize_struct", "cache..Record$GT$9serialize",
                "deserialize_bytes", "serialize_entry", "write_byte_array",
            )):
                require(name not in functions, "duplicate live symbol")
                functions[name] = obj, sec

    def find(needle):
        name, = [n for n in functions if needle in n]
        return functions[name]

    def children(f, needle):
        obj, sec = f
        return [functions[name] for _, _, _, (name, _, _) in obj.edges(sec) if needle in name]

    read = find("serde_json2de10from_trait")
    outer, = children(read, "deserialize_struct")
    inner, = set(children(outer, "deserialize_struct"))
    record = find("cache..Record$GT$9serialize")
    n1, n2, entry = children(record, "serialize_entry")
    require(n1 == n2 and entry != n1, "numeric and byte entries")
    array, = children(entry, "write_byte_array")
    return {READ: read, OUTER: outer, INNER: inner, BYTES: find("deserialize_bytes17"),
            RECORD: record, NUMBER: n1, ENTRY: entry, ARRAY: array}


LOCATIONS = {0x6493ad0: (664, 42), 0x646a190: (2022, 9), 0x646a160: (2032, 9)}
HELPERS = {0x3ef1a90: "peek_error", 0x63f0a50: "_Unwind_Resume",
           0x3d984d0: "extend_from_slice", 0x43bd910: "do_reserve_and_handle",
           0x4713ba0: "serialize_key"}
SLOTS = {0x64df4a0: ("_rjem_sdallocx", 0x635de30), 0x64df508: ("memcpy", None),
         0x64e0b08: ("Error6syntax", 0x5c54800), 0x64df520: ("panic_const_add_overflow", 0x1681da0),
         0x64df848: ("panic_const_sub_overflow", 0x1681e40), 0x64df730: ("panicking5panic", 0x1680e60)}


def binding(im, slots, funcs, obj, dest, kind, label, key):
    if kind == 4:
        if dest in funcs:
            child, sec = funcs[dest]
            require(child.functions[sec][0] == label, "child identity")
        else:
            require(HELPERS[dest] in label, "helper role")
    elif kind == 9:
        name, address = SLOTS[dest]
        require(name in label and (slots[dest] == address if address else import_name(im, dest) == name),
                "GOT role")
    elif dest in LOCATIONS:
        file, line, col = im.location(dest, slots)
        require(file.endswith("z_vendor/serde_json/src/ser.rs") and (line, col) == LOCATIONS[dest],
                "target location")
        (edge,) = list(obj.edges(key))
        off, k, addend, (_, text, pos) = edge
        size = int.from_bytes(obj.data[key][8:16], "little")
        path = obj.data[text][pos+addend:pos+addend+size]
        require((off, k) == (0, 1) and path.endswith(b"serde_json-1.0.157/src/ser.rs") and
                obj.data[key][16:24] == at(im, dest+16, 8), "source location")
    else:
        require(obj.data[key] == DATA[dest][0], "source literal")


def verify(im, directory):
    inventory = trace(im)
    funcs = sources(directory)
    slots = im.relative()
    require(import_name(im, relative(im, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "unwind PLT")
    records, raw = [], bytearray()
    for start, (obj, sec) in funcs.items():
        _, end = im.exact_fde(start)
        target = at(im, start, end-start)
        name, code, rels = obj.functions[sec]
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        equal = len(code) == len(target)
        result = compare(code, target, masks) if equal else None
        refs = []
        if start in (READ, RECORD, ENTRY):
            require(result and result["relocation_qualified"], f"body {start:#x}")
            for n, k, a, (label, key, pos) in obj.edges(sec):
                require(a == -4 and k in (2, 4, 9) and pos == 0, "unexpected mask")
                dest = start+n+4+signed(target, n)
                binding(im, slots, funcs, obj, dest, k, label, key)
                refs.append(dict(offset=n, destination=dest, symbol=stable(label)))
            require(len(refs) == len(masks), "edge count")
            changed = bytes([code[0]^1])+code[1:]
            require(not compare(changed, target, masks)["relocation_qualified"], "damaged entry")
        else:
            require(not equal, "reassess changed comparison")
        print(hex(start), len(target), len(code), result["raw_equal_bytes"] if result else "size mismatch")
        records.append(dict(start=start, end=end, symbol=stable(name), target_body_sha256=sha(target),
                            target_hex=target.hex(), source_offset=len(raw), source_size=len(code),
                            source_body_sha256=sha(code), relocations=masks, comparison=result, bindings=refs))
        raw.extend(code)
    windows = [dict(start=ENTRY, end=im.exact_fde(ENTRY)[1])]
    return dict(target_sha256=SHA256, inventory=inventory, records=records, windows=windows), raw.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, raw = verify(load_image(), args.directory)
    for path, data in [(HERE/"records.json", json.dumps(report, indent=2)+"\n"), (HERE/"rebuilt.hex", raw)]:
        if args.write:
            path.write_text(data)
        require(path.read_text() == data, path.name)
