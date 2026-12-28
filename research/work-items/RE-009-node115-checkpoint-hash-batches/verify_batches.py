"""RE-009. Trace the three checkpoint scan chains and recover hash element input bytes."""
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

ACCOUNT, CODE, SLOT = 0x3c29090, 0x3c29210, 0x3c29370
CONCAT, DROP, REVERSE, RESERVE = 0x3d9e820, 0x3d102b0, 0x43bee90, 0x43bd910
ROOTS = {ACCOUNT: "account_element", CODE: "contract_element", SLOT: "storage_element"}
# Each loop has a full-batch and a nonempty-tail call to the same fold.
CALLS = {
    0x38c2867: 0x3c27f30, 0x38c2899: 0x3c284f0, 0x38c28c8: 0x3c28210,
    0x3c27fdf: 0x3d4acf0, 0x3c2859f: 0x3d4b410, 0x3c282bf: 0x3d4a640,
    0x3d4af52: 0x3d48330, 0x3d4b675: 0x3d484f0, 0x3d4a8b3: 0x3d48180,
    0x3d4837b: 0x3262b90, 0x3d48536: 0x3916520, 0x3d481d1: 0x3151e90,
    0x3262fcd: 0x3151e90, 0x3916538: 0x31a0a10,
    0x3d4b0fd: 0x3d4be10, 0x3d4b23f: 0x3d4be10,
    0x3d4b72c: 0x3d4bb90, 0x3d4b8e7: 0x3d4bb90,
    0x3d4a9dd: 0x3d4c090, 0x3d4ab1f: 0x3d4c090,
    0x3d4bea6: 0x3d9c4c0, 0x3d4bc26: 0x3d9d480, 0x3d4c126: 0x3d9da90,
    0x3d9c56b: 0x3ebe630, 0x3d9d52b: 0x3ec15a0, 0x3d9db3b: 0x3ebe950,
    0x3ebe6cf: 0x43d79b0, 0x3ec163c: 0x43d7720, 0x3ebe9e8: 0x43d7470,
    0x43d7a83: ACCOUNT, 0x43d77f5: CODE, 0x43d7560: SLOT,
    0x43d7a9b: 0x36c6100, 0x43d780d: 0x36c6100, 0x43d7578: 0x36c6100,
    0x3c29184: CONCAT, 0x3c292da: CONCAT, 0x3c2942a: CONCAT,
    0x3c291e8: DROP, 0x3c29347: DROP, 0x3c29480: DROP,
    0x3c293e9: REVERSE, 0x3d9e916: RESERVE, 0x43bd96f: 0x43bd550,
}
INDIRECT = {
    0x3d4aed8: (0x64df9f8, "bcmp"), 0x3d4b5f8: (0x64df9f8, "bcmp"),
    0x3d4a820: (0x64df9f8, "bcmp"), 0x3d9e93d: (0x64df508, "memcpy"),
    0x391661d: (0x64e6d88, 0x5bde030), 0x326353a: (0x64e2580, 0x348e980),
    0x3263fff: (0x64e2580, 0x348e980), 0x36c61d5: (0x64df510, 0x160b3a0),
    0x36c6219: (0x64e1978, 0x1609f60),
}
FACTS = {
    0x3d4aec6: "ja 0x3d4b21a", 0x3d4aee0: "jne 0x3d4b21a",
    0x3d4aee6: "lea rax, [r13 + 0x14]", 0x3d4aef5: "jne 0x3d4ae70",
    0x3d4b5e6: "ja 0x3d4b8c2", 0x3d4b600: "jne 0x3d4b8c2",
    0x3d4b606: "lea rax, [r13 + 0x20]", 0x3d4b60d: "jne 0x3d4b590",
    0x3d4a80c: "ja 0x3d4aafa", 0x3d4a828: "jne 0x3d4aafa",
    0x3d4a82e: "lea rax, [r13 + 0x34]", 0x3d4a835: "jne 0x3d4a7b0",
    0x3d4af57: "cmp dword ptr [rsp + 0xc0], 1", 0x3d4af5f: "jne 0x3d4afa3",
    0x3d4b682: "cmp rax, 5", 0x3d4b686: "jne 0x3d4b887",
    0x3d4a8b8: "cmp dword ptr [rsp + 0xd0], 1", 0x3d4a8c0: "jne 0x3d4a904",
    0x3d48365: "mov word ptr [rsp + 0x42], 0x20",
    0x3d48525: "mov word ptr [rsp + 0x42], 0x20",
    0x3d481b5: "mov word ptr [rsp + 0x4a], 0x20",
    0x391656b: "cmp r14, 2", 0x39165e7: "cmp word ptr [rsi], 0x1ef",
    0x39166d6: "cmp r14, 0x17", 0x39166da: "jne 0x39167c2",
    0x39166eb: "cmp byte ptr [rsi + 2], 0", 0x39166ef: "jne 0x39167cb",
    0x39167ae: "mov byte ptr [rbx], 9", 0x3d4853b: "cmp byte ptr [rsp + 0x60], 9",
    0x3d4854b: "mov eax, 5",
    0x3d4a850: "mov rax, qword ptr [rbx + r13 + 0x14]",
    0x3d4a85a: "mov r12, qword ptr [rbx + r13 + 0x1c]",
    0x3d4a85f: "mov r14, qword ptr [rbx + r13 + 0x24]",
    0x3d4a864: "mov rbp, qword ptr [rbx + r13 + 0x2c]",
    0x3d4a954: "bswap rbp", 0x3d4a957: "bswap r14", 0x3d4a95a: "bswap r12",
    0x3d4a962: "bswap rcx", 0x3d4a96a: "imul rax, rbx, 0x58",
    0x3d4a96e: "mov qword ptr [rdx + rax], rbp",
    0x3d4a972: "mov qword ptr [rdx + rax + 8], r14",
    0x3d4a977: "mov qword ptr [rdx + rax + 0x10], r12",
    0x3d4a97c: "mov qword ptr [rdx + rax + 0x18], rcx",
    0x3d4a994: "movups xmmword ptr [rdx + rax + 0x20], xmm0",
    0x3d4a9ab: "movdqu xmmword ptr [rdx + rax + 0x38], xmm0",
    0x3d4a9b1: "movdqu xmmword ptr [rdx + rax + 0x48], xmm1",
    0x43d7a60: "lea rdx, [r12 + 0x18]", 0x43d7ba1: "add r12, 0x60",
    0x43d77d0: "lea rdx, [r12 + 0x20]", 0x43d7911: "add r12, 0x28",
    0x43d7520: "lea rdx, [r12 + 0x38]", 0x43d7681: "add r12, 0x58",
    0x3c29126: "mov qword ptr [r15 + 0x20], rbp",
    0x3c29136: "movups xmmword ptr [r15 + 0x28], xmm0",
    0x3c2913b: "movups xmmword ptr [r15 + 0x38], xmm1",
    0x3c29252: "mov rdx, qword ptr [rax + 0x40]",
    0x3c29256: "mov r15, qword ptr [rax + 0x50]", 0x3c2925d: "ja 0x3c29313",
    0x3c2927a: "mov r13, qword ptr [rax + 0x38]",
    0x3c293cf: "mov qword ptr [r14 + 0x14], rbx",
    0x3c293db: "mov qword ptr [r14 + 0x2c], r13",
    0x3d9e850: "add rsi, qword ptr [r14 + rax + 0x10]",
    0x3d9e85b: "add rax, 0x18", 0x3d9e946: "add r13, rbp",
    0x36c61e3: "mov edx, 0x800", 0x36c6214: "mov edx, 0x800",
}
for base in (0x3c27f30, 0x3c284f0, 0x3c28210):
    FACTS[base+0x2c] = "cmp dword ptr [rdx], 1"
    FACTS[base+0x5c] = "mov edx, 0x810"
    FACTS[base+0xa4] = "mov edx, 0xf4240"
for addresses, fact in [
    ((0x3d4ad2b, 0x3d4b44b, 0x3d4a67b), "mov qword ptr [rsp + 0x28], rdx"),
    ((0x3d4b0e7, 0x3d4b70e, 0x3d4a9bf), "cmp rbx, qword ptr [rsp + 0x28]"),
    ((0x3d4be4e, 0x3d4bbce, 0x3d4c0ce), "shr rax, 0xa"),
    ((0x3c29177, 0x3c292d2, 0x3c2941e), "mov edx, 2"),
    ((0x43d7a90, 0x43d7802, 0x43d756d), "mov r14, qword ptr [rsp + 0x48]"),
    ((0x43d7aa0, 0x43d7812, 0x43d757d), "mov qword ptr [rsp + 0x2890], 1"),
    ((0x43d7aac, 0x43d781e, 0x43d7589), "mov qword ptr [rsp + 0x2898], r14"),
]:
    FACTS.update(dict.fromkeys(addresses, fact))


def inspect(image, decoder, resolved):
    for site, addr in CALLS.items():
        require(relative(image, site, b"\xe8") == addr, f"direct call {site:#x}")
    for site, (slot, expected) in INDIRECT.items():
        require(relative(image, site, b"\xff\x15") == slot and resolved[slot] == expected,
                f"indirect call {site:#x}")
    for site, fact in FACTS.items():
        i = next(decoder.disasm(at(image, site, 15), site), None)
        require(i and i.mnemonic+" "+i.op_str == fact, f"instruction {site:#x}")


def trace(image):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    slots = image.relative()
    resolved = {slot: slots[slot] if slot in slots else import_name(image, slot)
                for slot, _ in INDIRECT.values()}
    inspect(image, decoder, resolved)
    sites = set(CALLS) | set(FACTS) | set(INDIRECT)
    starts = set(CALLS.values()) | {image.fde(site)[0] for site in sites}
    boundaries, inventory = set(), []
    for start in sorted(starts):
        _, end = image.exact_fde(start)
        raw = at(image, start, end-start)
        instructions = list(decoder.disasm(raw, start))
        require(sum(i.size for i in instructions) == len(raw), f"partial FDE {start:#x}")
        boundaries.update(i.address for i in instructions)
        inventory.append(dict(start=start, end=end, instructions=len(instructions), sha256=sha(raw)))
    require(sites <= boundaries, "interior instruction")
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    controls = list(FACTS)+[v+1 for v in CALLS]+[v+2 for v in INDIRECT]
    for addr in controls:
        off = image.offset(addr)
        changed.blob[off] ^= 1
        try:
            inspect(changed, decoder, resolved)
        except ValueError:
            pass
        else:
            raise ValueError(f"accepted mutation {addr:#x}")
        changed.blob[off] ^= 1
    print(len(inventory), "complete FDEs,", len(controls), "branch, width, counter and call changes rejected")
    return inventory


def sources(directory):
    deps = directory/"release/deps"
    binary = deps.parent/"checkpoint-hash-batches"
    stem, = [p.name for p in deps.glob("checkpoint_hash_batches-*") if p.samefile(binary)]
    live = {line.split()[-1] for line in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if line.split()}
    funcs = {}
    for path in sorted(deps.glob(stem+".*.o")):
        if not any(x in path.name for x in [".checkpoint_hash_batches.", ".node115_checkpoint_hash-",
                                            ".node115_abci-"]):
            continue
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            if name in live and any(key in name for key in (*ROOTS.values(), "6concat17", "do_reserve_and_handle", "storage_value", "drop_in_place$LT$$u5b$alloc..vec..Vec$LT$u8")):
                require(name not in funcs, f"ambiguous live definition {name}")
                funcs[name] = (obj, sec)

    def child(parent, needle):
        obj, sec = parent
        (ref,) = [r for _, _, _, r in obj.edges(sec) if needle in r[0]]
        name, key, pos = ref
        require(pos == 0, "symbol interior")
        if not key:
            return funcs[name]
        require(obj.functions[key][0] in live, "dead reference")
        return obj, key

    found = {}
    for va, label in ROOTS.items():
        found[va], = [v for name, v in funcs.items() if "node115_checkpoint_hash" in name and label+"17" in name]
    for dest, key in [(CONCAT, "6concat17"), (DROP, "drop_in_place")]:
        found[dest], = {child(found[va], key) for va in ROOTS}
    found[REVERSE] = child(found[SLOT], "storage_value")
    found[RESERVE] = child(found[CONCAT], "do_reserve_and_handle")
    return found


GOT = {
    0x64df480: ("_rjem_malloc", 0x6355830), 0x64df4a0: ("_rjem_sdallocx", 0x635de30),
    0x64df498: ("handle_error", 0x141e264), 0x64df520: ("panic_const_add_overflow", 0x1681da0),
    0x64df570: ("slice_index_fail", 0x16817e0), 0x64df508: ("memcpy", None),
}
LOCATIONS = {
    0x646ec98: ("revm-bytecode/src/bytecode/mod.rs", 342, 25),
    0x647a740: ("library/core/src/iter/traits/accum.rs", 204, 1),
}


def location(image, slots, obj, sec, dest):
    tail, line, column = LOCATIONS[dest]
    file, lineno, col = image.location(dest, slots)
    require(file.endswith(tail) and (lineno, col) == (line, column), "target panic location")
    (edge,) = list(obj.edges(sec))
    off, kind, add, (_, text, pos) = edge
    length = int.from_bytes(obj.data[sec][8:16], "little")
    path = obj.data[text][pos+add:pos+add+length].decode()
    require((off, kind) == (0, 1) and path.endswith(tail.replace("revm-bytecode/", "")) and
            obj.data[sec][16:24] == at(image, dest+16, 8), "source panic location")
    if dest == 0x646ec98:
        require("revm-bytecode-41.0.0/" in path, "dependency path")
    return dict(path_suffix=tail, line=line, column=column)


def verify(image, directory):
    inventory = trace(image)
    funcs = sources(directory)
    slots = image.relative()
    require(import_name(image, relative(image, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "PLT unwind binding")
    rows, windows = [], []
    rebuilt = bytearray()
    for va, (obj, sec) in sorted(funcs.items()):
        name, code, rels = obj.functions[sec]
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        print(hex(va), len(code), len(target), result and result["raw_equal_bytes"],
              result and result["non_relocation_difference_offsets"][:8])
        refs = []
        require(result and result["relocation_qualified"], f"body {va:#x}")
        for n, k, a, (label, key, pos) in obj.edges(sec):
            require(a == -4 and k in (2, 4, 9) and pos == 0, "unexpected mask")
            dest = va+n+4+signed(target, n)
            item = dict(offset=n, destination=dest, symbol=stable(label))
            refs.append(item)
            if k == 9:
                needle, addr = GOT[dest]
                require(needle in label, "GOT role")
                if addr is None:
                    require(import_name(image, dest) == needle, "import")
                else:
                    require(slots[dest] == addr, "GOT destination")
                    item["resolved"] = addr
            elif k == 2:
                item["location"] = location(image, slots, obj, key, dest)
            elif dest == 0x43bd550:
                require(va == RESERVE and "finish_grow" in label, "reserve slow path")
            elif dest == 0x63f0a50:
                require(label == "_Unwind_Resume", "unwind")
            else:
                require(dest in funcs, "unbound helper")
                child, section = funcs[dest]
                require((child is obj and section == key) or child.functions[section][0] == label,
                        f"helper binding {dest:#x}")
        require(len(refs) == len(masks), "missing edge")
        bad = bytes([code[0]^1])+code[1:]
        require(not compare(bad, target, masks)["relocation_qualified"], "modified entry")
        if va not in (REVERSE, RESERVE):
            windows.append(dict(start=va, end=end))
        rows.append(dict(start=va, end=end, symbol=stable(name),
                         target_hex=target.hex(), target_body_sha256=sha(target),
                         source_offset=len(rebuilt), source_size=len(code), source_body_sha256=sha(code),
                         comparison=result, relocations=masks, bindings=refs))
        rebuilt.extend(code)
    return dict(target_sha256=SHA256, inventory=inventory, records=rows, windows=windows), rebuilt.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory",type=Path)
    parser.add_argument("--write",action="store_true")
    args = parser.parse_args()
    print(SHA256,"Capstone",cs.__version__)
    report,raw = verify(load_image(),args.directory)
    for path,data in [(HERE/"records.json",json.dumps(report,indent=2)+"\n"),(HERE/"rebuilt.hex",raw)]:
        if args.write:
            path.write_text(data, encoding="utf-8")
        require(path.read_text(encoding="utf-8")==data,path.name)
