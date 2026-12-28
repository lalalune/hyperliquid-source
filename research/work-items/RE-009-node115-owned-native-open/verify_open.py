"""RE-009. Bind the #115 default-family paths and database release to offline Rust objects."""
import argparse
from copy import copy
import json
from pathlib import Path
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / name) for name in (
    "RE-009-node115-rocksdb-checkpoint-properties", "RE-009-node115-db-router-callers")]
from verify_properties import (GOT, Object, SHA256, at, caption, compare, load_image,
                               relative, require, sha, signed)
from verify_index import SITES, ROUTERS, routes

EVM, CORE, OPEN, DROP = 0x4524660, 0x57c6530, 0x3d5ed10, 0x1697b60
# Each entry links a native operation to its node slot, final destination
# and call sites, in EVM then core order where both paths have the call.
NATIVE = {
    "block_based_options_create": (0x64eab28, 0x5d34b20, 0x4524716, 0x57c65e9),
    "cache_create_lru": (0x64eab30, 0x5d35250, 0x452476f, 0x57c6643, 0x45249cd, 0x57c6baf),
    "block_based_options_set_block_cache": (0x64eab38, 0x5d35ae0, 0x45247bb, 0x57c6691),
    "block_based_options_set_block_size": (0x64eab40, 0x5d34c40, 0x45247f7, 0x57c66cb),
    "options_create": (0x64e6c58, 0x5d35660, 0x45247fd, 0x57c66d1),
    "options_set_create_if_missing": (0x64e7378, 0x5d34c50, 0x4524828, 0x57c670d),
    "options_set_write_buffer_size": (0x64eab48, 0x5d34c60, 0x4524836, 0x57c6720),
    "options_set_block_based_table_factory": (0x64eab50, 0x5d356e0, 0x4524843, 0x57c6733),
    "open": (0x64e6f90, 0x5d33cb0, 0x3d5f2c3, 0x582896e),
    "open_column_families": (0x64e96d0, 0x5d39590, 0x3d5f652),
    "options_destroy": (0x64e4fb8, 0x5d35930, 0x45248d2, 0x57c6aec),
    "block_based_options_destroy": (0x64eab58, 0x5d35410, 0x45248fc),
    "close": (0x64e20f8, 0x5d35a10, 0x1697b7c),
}
SLOTS = {
    **GOT, **{slot: (va, "rocksdb_"+name) for name, (slot, va, *_) in NATIVE.items()},
    0x64e20a0: (0x5d343c0, "rocksdb_column_family_handle_destroy"),
    0x64e20f0: (DROP, "drop_slow"), 0x64e2100: (0x1697d00, "drop_slow"),
    0x64e2120: (0x5c414a0, "drop_slow"), 0x64e2128: (0x5c41470, "drop_slow"),
    0x64eab60: (0x5d35150, "rocksdb_cache_destroy"),
    0x64ec450: (0x5d34dc0, "rocksdb_env_destroy"),
    0x64e0940: (0x5c8f4c0, "DirBuilder7__create"),
}
CALLS = {
    0x452470c: 0x44699c0, 0x57c65df: 0x5a007c0, 0x4524882: OPEN, 0x57c69b4: 0x5828940,
    0x3d5edb7: 0x37bee70, 0x3d5ee94: 0x457d4d0, 0x3d5ef59: 0x3d57fc0, 0x3d60046: 0x3d57fc0,
    0x45248dd: 0x4534ac0, 0x57c6af7: 0x57e2fe0, 0x4524aac: 0x45346c0, 0x57c7085: 0x57e2c00,
    0x1697b73: 0x5c40c00, 0x1697b85: 0x16955d0, 0x1697bbd: 0x169ae80,
}
INDIRECT = {site: slot for slot, _, *sites in NATIVE.values() for site in sites}
INDIRECT.update({0x3d5eef6: 0x64e0940, 0x1697bf3: 0x64e2100, 0x4524ac7: 0x64e2100,
                 0x57c70a0: 0x64e2100})
FACTS = {
    0x45246f4: "mov r12, qword ptr [rax + rdi*8 + 8]",
    0x45246f9: "lock inc qword ptr [r12]",
    0x4524732: "and r14b, 1",
    0x4524739: "shr rax, 0x36",
    0x4524740: "shl r15, 0xa",
    0x4524747: "mov edi, 0x800",
    0x452474c: "cmovne rdi, r15",
    0x4524753: "shr rax, 0x2c",
    0x452475d: "jne 0x45249bc",
    0x4524765: "jne 0x45249c6",
    0x452476b: "shl rdi, 0x14",
    0x45249c6: "mov rdi, 0xffffffffffffffff",
    0x45247f2: "mov esi, 0x4000",
    0x4524823: "mov esi, 1",
    0x452482e: "mov esi, 0x8000000",
    0x452486b: "mov rdx, qword ptr [r12 + 0x18]",
    0x4524870: "mov rcx, qword ptr [r12 + 0x20]",
    0x452487f: "xor r8d, r8d",
    0x4524889: "cmp rax, qword ptr [rsp + 0x68]",
    0x452488e: "jo 0x452497e",
    0x45248c9: "mov qword ptr [rbx + 0x50], r12",
    0x57c65c4: "mov r12, qword ptr [rax + rdi*8 + 8]",
    0x57c65c9: "lock inc qword ptr [r12]",
    0x57c661b: "mov edi, 0x4000",
    0x57c6620: "cmovne rdi, r15",
    0x57c663f: "shl rdi, 0x14",
    0x57c6ba8: "mov rdi, 0xffffffffffffffff",
    0x57c66c6: "mov esi, 0x8000",
    0x57c6708: "mov esi, 1",
    0x57c671b: "mov esi, 0x8000000",
    0x57c6787: "mov r15, qword ptr [r12 + 0x18]",
    0x57c678c: "mov rbp, qword ptr [r12 + 0x20]",
    0x57c67a9: "mov qword ptr [rsp + 0x158], 0",
    0x57c699f: "mov rsi, qword ptr [rsp + 0x98]",
    0x57c69af: "mov rdx, qword ptr [rsp + 8]",
    0x57c6ac8: "mov rax, qword ptr [rsp + 0x58]",
    0x57c6ae0: "mov qword ptr [rbx + 0x50], rax",
    0x3d5ed24: "mov r14, r8",
    0x3d5ed48: "test r8, r8",
    0x3d5ed4b: "je 0x3d5ed68",
    0x3d5ed68: "mov eax, 8",
    0x3d5ed6d: "xor ecx, ecx",
    0x3d5ed7f: "lea rcx, [rsp + 0x158]",
    0x3d5ed87: "mov qword ptr [rsp + 0x158], 0",
    0x3d5ed9b: "mov qword ptr [rsp + 0x78], rcx",
    0x3d5eda0: "mov qword ptr [rsp + 0x80], 0",
    0x3d5edac: "lea rdx, [rsp + 0x78]",
    0x3d5edb1: "mov rdi, r14",
    0x37bee7e: "mov r12, qword ptr [rdx]",
    0x37bee81: "mov rbp, qword ptr [rdx + 8]",
    0x37bee85: "test rdi, rdi",
    0x37bee88: "je 0x37bef53",
    0x37bef53: "mov qword ptr [r12], rbp",
    0x3d5edcc: "mov rax, qword ptr [rsp + 0x158]",
    0x3d5edd4: "mov qword ptr [rsp + 0x110], rax",
    0x3d5ee28: "mov rbp, qword ptr [rsp + 0x110]",
    0x3d5f0af: "test rbp, rbp",
    0x3d5f0b2: "je 0x3d5f2a8",
    0x3d5f2a8: "mov rdi, qword ptr [r12 + 0x20]",
    0x3d5f2b6: "lea rdx, [rsp + 0x60]",
    0x3d5f2c0: "mov rsi, r14",
    0x1697b6c: "lea r15, [rbx + 0x48]",
    0x1697b78: "mov rdi, qword ptr [rbx + 0x40]",
    0x1697b9f: "mov rdi, qword ptr [rbx + 0x30]",
    0x1697bb6: "lea r15, [rdi + 0x20]",
    0x1697be0: "mov rax, qword ptr [rbx + 0x60]",
    0x1697be4: "test rax, rax",
    0x1697be7: "je 0x1697bf9",
    0x1697be9: "lock dec qword ptr [rax]",
    0x1697bed: "jne 0x1697bf9",
    0x1697bef: "lea rdi, [rbx + 0x60]",
    0x1697c06: "mov esi, 0x68",
}


def inspect(image, slots, decoder):
    for site, dest in CALLS.items():
        require(relative(image, site, b"\xe8") == dest, f"call {site:#x}")
    for site, slot in INDIRECT.items():
        require(relative(image, site, b"\xff\x15") == slot and slots[slot] == SLOTS[slot][0],
                f"indirect call {site:#x}")
    require(slots[0x64e20f0] == DROP, "handle drop")
    for site, expect in FACTS.items():
        ins = next(decoder.disasm(at(image, site, 15), site), None)
        require(ins and ins.mnemonic+" "+ins.op_str == expect, f"field or branch {site:#x}")


def verify_paths(image, slots, decoder):
    kinds = [row.split("\t") for row in routes(image).splitlines()]
    for (site, kind, name, prefix, register), router in zip(SITES[:3], ROUTERS):
        require(register == "r13" and at(image, site-8, 8) == b"\xbe"+kind.to_bytes(4,"little")+b"\x4c\x89\xea"
                and relative(image, site, b"\xe8") == router, "shared router argument")
        require(kinds[kind][:4] == [str(kind), name, prefix, "2"], "EVM key prefix")
    inspect(image, slots, decoder)
    changed = copy(image)
    changed.blob = bytearray(image.blob)
    changes = [s+1 for s in CALLS] + [s+2 for s in INDIRECT] + list(FACTS)
    for va in changes:
        n = image.offset(va)
        changed.blob[n] ^= 1
        try:
            inspect(changed, slots, decoder)
        except ValueError:
            pass
        else:
            raise ValueError(f"missed instruction mutation {va:#x}")
        changed.blob[n] ^= 1
    for slot in set(INDIRECT.values()) | {0x64e20f0}:
        try:
            inspect(image, {**slots, slot: slots[slot]^1}, decoder)
        except ValueError:
            continue
        raise ValueError(f"missed slot mutation {slot:#x}")
    print(len(changes), "instruction changes and", len(set(INDIRECT.values()))+1, "slot redirects rejected")


def objects(directory):
    deps = directory / "release/deps"
    binary = deps.parent / "owned-native"
    stem, = [p.name for p in deps.glob("owned_native-*") if p.samefile(binary)]
    live = {l.split()[-1] for l in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if l.split()}
    exports = {}
    for file in sorted(deps.glob(stem+".*.o")):
        if not any(n in file.name for n in (".rocksdb-", ".node115_", ".owned_native.")):
            continue
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for sec, (name, _, _) in obj.functions.items():
            exports[name] = obj, sec
        for name, sec, pos in obj.labels:
            if name and sec in obj.functions and not pos and name != sec:
                exports[name] = obj, sec
    return exports, live


def body(source):
    return source[0].functions[source[1]]


def rebuild(image, directory):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    slots = image.relative()
    verify_paths(image, slots, decoder)
    exports, live = objects(directory)

    def root(tag, size):
        src, = {src for name, src in exports.items()
                if name in live and tag in name and len(body(src)[1]) == size}
        return src

    def child(source, off):
        obj, sec = source
        (label, key, pos), = [ref for n, k, a, ref in obj.edges(sec) if n == off and a == -4 and k in (4,9)]
        require(not pos, "interior child")
        return (obj, key) if key in obj.functions else exports[label]

    evm = root("OwnedHome$LT$_$GT$4open17", 1143)
    core = root("OwnedHome$LT$_$GT$4open17", 1148)
    common = child(evm, 544)
    require(child(core, 549) == common and "7open_cf17" in body(common)[0], "open_cf")
    release = root("9drop_slow17", 409)
    # Separate codegen units can contain locally named copies of a drop.
    # Bind the body through the actual operand in each parent.
    queue = [(EVM, evm), (CORE, core), (OPEN, common), (DROP, release),
             (0x4534ac0, child(evm, 635)), (0x45346c0, child(evm, 1097)),
             (0x57e2fe0, child(core, 640)), (0x57e2c00, child(core, 1102)),
             (0x457d4d0, child(common, 389)), (0x3d92480, child(common, 670))]
    seen, records, rebuilt = {}, [], bytearray()
    while queue:
        va, source = queue.pop(0)
        obj, sec = source
        name, code, rels = body(source)
        if va in seen:
            require(seen[va] == (code, rels), f"child inconsistency {va:#x}")
            continue
        seen[va] = code, rels
        _, end = image.exact_fde(va)
        target = at(image, va, end-va)
        masks = [dict(offset=n, kind=k, addend=a) for n, k, a in rels]
        result = compare(code, target, masks) if len(code) == len(target) else None
        bindings = []
        refs = {n: (k, a, ref[0]) for n, k, a, ref in obj.edges(sec)}
        if va in (EVM, CORE):
            require(result is None, "revisit unequal open")
            # The native operations before the Rust open share a common order.
            config = list(NATIVE)[:8]
            ops = [(n, label[8:]) for n, (k,a,label) in sorted(refs.items())
                   if label.startswith("rocksdb_") and n < 544 and (k,a) == (9,-4)]
            require([op for _, op in ops] == config, "options calls")
            for n, op in ops:
                slot, dest, *sites = NATIVE[op]
                bindings.append(dict(offset=n, site=sites[int(va == CORE)], slot=slot, callee=dest))
        elif va == OPEN:
            require(result["non_relocation_difference_offsets"] == [581, 4914], "open_cf differences")
            for n in (581, 4914):
                require(code[n] == 0x8b and target[n] == 0x8d, "directory error argument")
            for n, op in [(1461, "open"), (2372, "open_column_families")]:
                slot, dest, site, *_ = NATIVE[op]
                require(refs[n] == (9, -4, "rocksdb_"+op) and va+n == site+2, op)
                bindings.append(dict(offset=n, site=site, slot=slot, callee=dest))
        else:
            require(result and result["relocation_qualified"], f"comparison {va:#x}")
            for n, k, add, (label, key, index) in obj.edges(sec):
                require(k in (2,4,9) and add == -4, "relocation type")
                addr = va + n + 4 + signed(target, n)
                row = dict(offset=n, destination=addr, symbol=caption(label))
                bindings.append(row)
                if k == 9:
                    dest, hint = SLOTS[addr]
                    require(slots[addr] == dest and hint in label, f"reference {addr:#x}")
                    row["callee"] = dest
                    if addr in (0x64e2128, 0x64e2120):
                        queue.append((dest, child(source,n)))
                elif k == 4:
                    if addr == 0x63f0a50:
                        require(label == "_Unwind_Resume", "unwind")
                    else:
                        queue.append((addr, child(source,n)))
                elif addr in slots:
                    loc = image.location(addr, slots)
                    raw = obj.data[key][index:]
                    require(raw[8:24] == at(image, addr+8, 16), "location fields")
                    _, _, offset, (_, path, base), = next(r for r in obj.edges(key) if r[0] == index)
                    data = obj.data[path][base+offset:]
                    length = int.from_bytes(raw[8:16], "little")
                    require(data[:length] == at(image, slots[addr], length), "location path")
                    row["location"] = loc
                else:
                    require(addr == 0x432965 and key, "path literal")
                    raw = obj.data[key][index:]
                    require(raw and at(image,addr,len(raw)) == raw, "NUL diagnostic")
                    row["literal_hex"] = raw.hex()
            mutant = bytearray(code)
            mutant[0] ^= 1
            require(not compare(mutant,target,masks)["relocation_qualified"], "entry mutation")
        records.append(dict(start=va, end=end, symbol=caption(name), source_size=len(code),
                            target_hex=target.hex(), target_body_sha256=sha(target),
                            source_offset=len(rebuilt), source_body_sha256=sha(code), comparison=result,
                            bindings=bindings, relocations=masks,
                            labels={n: caption(r[2]) for n,r in refs.items()}))
        rebuilt.extend(code)
        print(hex(va), len(code), len(target), result and result["raw_equal_bytes"],
              bool(result and result["relocation_qualified"]))
    inventory = []
    checked = CALLS.keys() | INDIRECT.keys() | FACTS.keys()
    starts = seen.keys() | {image.fde(va)[0] for va in checked}
    boundaries = set()
    for va in sorted(starts):
        _, end = image.exact_fde(va)
        raw = at(image, va, end-va)
        ins = list(decoder.disasm(raw, va))
        require(sum(i.size for i in ins) == len(raw), "incomplete FDE")
        boundaries.update(i.address for i in ins)
        inventory.append(dict(start=va, end=end, sha256=sha(raw), instructions=len(ins)))
    require(checked <= boundaries, "interior site")
    print(len(inventory), "complete FDEs decoded")
    # Peer censuses read windows as new claims. Keep all comparisons in records.
    prior = {0x1694ab0, 0x16955d0, 0x5c40c00, 0x5c40d00}
    windows = [dict(start=r["start"], end=r["end"]) for r in records
               if r["comparison"] and r["comparison"]["relocation_qualified"] and r["start"] not in prior]
    return dict(target_sha256=SHA256, inventory=inventory, records=records, windows=windows), rebuilt.hex()+"\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("directory", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print(SHA256, "Capstone", cs.__version__)
    report, raw = rebuild(load_image(), args.directory)
    for path, data in [(HERE/"records.json", json.dumps(report, indent=2)+"\n"), (HERE/"rebuilt.hex",raw)]:
        if args.write:
            path.write_text(data, encoding="utf-8")
        require(path.read_text(encoding="utf-8") == data, path.name)
