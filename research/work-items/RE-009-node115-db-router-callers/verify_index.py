"""RE-009. Bind the six typed DbHub results to their node #115 consumers."""
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys

import capstone as cs

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-db-router-construction"))
from verify_routes import ROUTERS, STRIDES, TREES, validate
from verify import (Object, SHA256, at, compare, import_name, load_image,
                    relative, require, routes, sha, signed)

GROUP = 0x5b57a00
LEAF = b"evm_block_and_receipts"
# Indexed like ROUTERS. Include the hub register move as well as the selector.
SITES = [
    (0x38c287c, 27, "EvmStateContracts", "Ec", "r13"),
    (0x38c284a, 26, "EvmStateAccounts", "Ea", "r13"),
    (0x38c28ae, 28, "EvmStateStorage", "Es", "r13"),
    (0x5b57a26, 21, "EvmTxs", "Et", "r15"),
    (0x51d04e1, 23, "EvmBlocks", "Eb", "r12"),
    (0x5b57a3b, 22, "EvmBlockNumbers", "En", "r15"),
]
WRAPS = [
    (0x38c2899, 0x3c284f0, 0x3d88, 0x3d4b410),
    (0x38c2867, 0x3c27f30, 0x3570, 0x3d4acf0),
    (0x38c28c8, 0x3c28210, 0x2450, 0x3d4a640),
]
DROPS = [0x5b0d4b0, 0x5b0a510, 0x5b27940]
# Relocation field -> type, expected symbol fragment, RIP destination.
REFS = {
    0x27: (4, "rpc_index5route17", ROUTERS[3]),
    0x3c: (4, "rpc_index5route17", ROUTERS[5]),
    0x52: (9, "memcpy", 0x64df508),
    0x59: (2, ".rodata", 0x93ed59),
    0x6c: (9, "db_router6Writer5daily", 0x64e0f98),
    0x7d: (9, "db_router6Writer6hourly", 0x64e0fa0),
    0x96: (9, "memcpy", 0x64df508),
    0x10b: (4, "rpc_index..Route$LT$4_usize", DROPS[1]),
    0x118: (4, "rpc_index..Route$LT$8_usize", DROPS[2]),
    0x127: (4, "rpc_index..Route$LT$8_usize", DROPS[0]),
    0x134: (4, "rpc_index..Route$LT$4_usize", DROPS[1]),
    0x13c: (4, "_Unwind_Resume", 0x63f0a50),
    0x142: (9, "panic_in_cleanup", 0x64df4c0),
}


def callers(image):
    list(validate(image))
    kinds = [row.split("\t") for row in routes(image).splitlines()]
    section = image.named[".text"]
    start, size = section["address"], section["size"]
    code = at(image, start, size)
    candidates = set()
    for match in re.compile(rb"[\xe8\xe9]").finditer(code, 0, size-4):
        offset = match.start()
        dest = start + offset + 5 + signed(code, offset+1)
        if dest in ROUTERS:
            candidates.add((start+offset, dest))
    require(candidates == {(s[0], r) for s, r in zip(SITES, ROUTERS)}, "direct references")
    require(set(ROUTERS).isdisjoint(image.relative().values()), "additional relative slots")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoded = {}

    def decode(va, size):
        if va not in decoded:
            require(image.exact_fde(va) == (va, va+size), "FDE")
            body = at(image, va, size)
            ins = list(decoder.disasm(body, va))
            require(sum(i.size for i in ins) == size, "incomplete disassembly")
            decoded[va] = {i.address: i.mnemonic+" "+i.op_str for i in ins}
        return decoded[va]

    ins = decode(0x51cf360, 7184)
    require(ins[0x51d04d1] == "lea rdi, [rsp + 0x288]" and
            ins[0x51d04ee] == "lea rdx, [rsp + 0x288]" and ins[0x51d04f6] == "mov rsi, r12"
            and ins[0x51d04f9] == f"call {GROUP:#x}", "blocks and hub")
    require(relative(image, 0x51d06e4, b"\x48\x8d\x35") == 0x91fd49 and
            at(image, 0x91fd49, 22) == LEAF and ins[0x51d0737] == "mov ebx, 2",
            "alternate writer path")
    records = []
    for i, (site, kind, name, prefix, register) in enumerate(SITES):
        parent = image.fde(site)[0]
        ins = decode(parent, {GROUP: 326, 0x51cf360: 7184, 0x38c2690: 942}[parent])
        require(ins[site-8] == f"mov esi, {kind:#x}" and ins[site-3] == f"mov rdx, {register}"
                and ins[site] == f"call {ROUTERS[i]:#x}", "selector or direct call")
        require(kinds[kind][:4] == [str(kind), name, prefix, str(2 if i < 3 else 1)], "mapping")
        record = dict(site=site, parent=parent, router=ROUTERS[i], kind=kind,
                      name=name, prefix=prefix, stride=STRIDES[i], tree_drop=TREES[i])
        if i < 3:
            call, wrap, arg, helper = WRAPS[i]
            require(ins[site-16] == "lea rdi, [rsp + 0x930]" and
                    ins[call-16] == "lea rsi, [rsp + 0x930]" and
                    ins[call-8] == f"lea rdx, [rsp + {arg:#x}]" and
                    ins[call] == f"call {wrap:#x}", "route and sidecar")
            wrapper = decode(wrap, 736)
            for off, instruction in [
                (0x2c, "cmp dword ptr [rdx], 1"), (0x39, "add rdx, 8"),
                (0x47, "mov edx, 0xf8"), (0x52, "call r12"), (0x55, "lea rdi, [rbx + 0xf8]"),
                (0x5c, "mov edx, 0x810"), (0x64, "call r12"), (0x8c, "mov edx, 0x810"),
                (0xa4, "mov edx, 0xf4240"), (0xaf, f"call {helper:#x}"),
            ]:
                require(wrapper[wrap+off] == instruction, "sidecar operation")
            require(relative(image, wrap+0x3d, b"\x4c\x8b\x25") == 0x64df508 and
                    relative(image, wrap+0x96, b"\xff\x15") == 0x64df750, "sidecar slots")
            record.update(wrapper=wrap, sidecar_stack_offset=arg, fallback=helper)
        else:
            drop = DROPS[i-3]
            cleanup = decode(drop, 153)
            for off, target in [(0x3b, 0x5b1f1c0), (0x6f, 0x5b1f1c0), (0x86, TREES[i])]:
                require(cleanup[drop+off] == f"call {target:#x}", "cleanup")
            require(cleanup[drop+0x54] == f"jmp {TREES[i]:#x}" and
                    relative(image, drop+0x16, b"\xff\x15") == 0x64df4a0 and
                    relative(image, drop+0x2a, b"\xff\x15") == 0x64e20f0, "release order")
            record.update(route_drop=drop)
        records.append(record)
    return records


def rebuild(image, deps):
    sites = callers(image)
    rel = image.relative()
    require(import_name(image, 0x64df508) == "memcpy" and
            import_name(image, 0x64df750) == "memset" and
            import_name(image, relative(image, 0x63f0a50, b"\xff\x25"), True) == "_Unwind_Resume",
            "import")
    for slot, target in [(0x64e0f98, 0x1546700), (0x64e0fa0, 0x1546000), (0x64df4c0, 0x1680cab)]:
        require(rel[slot] == target, "indirect destination")
    binary = deps.parent / "rpc-index"
    stem, = [p.name for p in sorted(deps.glob("rpc_index-*")) if p.samefile(binary)]
    live = set(line.split()[-1] for line in subprocess.check_output(
        ["nm", "--defined-only", binary], text=True).splitlines() if line.split())
    exports = {}
    for file in sorted(deps.glob(stem+".rpc_index.*.o")):
        data = file.read_bytes()
        if data.startswith(b"\x7fELF"):
            obj = Object(data)
            for key, (name, _, _) in obj.functions.items():
                exports[name] = (obj, key)
    root, = [src for name, src in exports.items() if name in live and "rpc_index5index17" in name]
    obj, sec = root
    children = {}
    bindings = []
    _, end = image.exact_fde(GROUP)
    target = at(image, GROUP, end-GROUP)
    edges = list(obj.edges(sec))
    require([o for o, *_ in edges] == list(REFS), "all relocations")
    for off, kind, add, (label, key, pos) in edges:
        expected, fragment, dest = REFS[off]
        require((kind, add, pos) == (expected, -4, 0) and fragment in label, "operand type")
        require(GROUP + off + 4 + signed(target, off) == dest, "operand destination")
        edge = dict(offset=off, destination=dest, symbol=re.sub(r"anon\.[0-9a-f]{32}", "anon", label))
        if kind == 2:
            require(obj.data[key] == LEAF == at(image, dest, len(LEAF)), "leaf")
        elif kind == 9 and dest != 0x64df508:
            edge.update(resolved=rel[dest])
        elif kind == 4 and dest != 0x63f0a50:
            source = (obj, key) if key in obj.functions else exports[label]
            require(children.setdefault(dest, source) == source, "two different block drops")
        bindings.append(edge)
    rows, bodies = [], bytearray()
    for va, (owner, key) in [(GROUP, root), *children.items()]:
        name, code, relocations = owner.functions[key]
        _, end = image.exact_fde(va)
        raw = at(image, va, end-va)
        fields = [dict(offset=n, kind=k, addend=a) for n, k, a in relocations]
        result = compare(code, raw, fields) if len(code) == len(raw) else None
        role = "index" if va == GROUP else "router" if va in ROUTERS else "release"
        row = dict(start=va, end=end, role=role, symbol=name, source_offset=len(bodies),
                   source_size=len(code), source_body_sha256=sha(code), target_hex=raw.hex(),
                   target_body_sha256=sha(raw), relocations=fields, comparison=result)
        if va == GROUP:
            require(result and result["relocation_qualified"], "index comparison")
            row["bindings"] = bindings
            for i in range(len(raw)):
                changed = bytearray(raw)
                changed[i] ^= 1
                match = compare(code, changed, fields)["relocation_qualified"]
                bound = all(va+o+4+signed(changed, o) == d for o, (_, _, d) in REFS.items())
                require(not (match and bound), f"accepted mutation at {va+i:#x}")
        rows.append(row)
        bodies.extend(code)
    return dict(target_sha256=SHA256, sites=sites, records=rows), bodies.hex()+"\n"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("deps", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    report, bodies = rebuild(load_image(), args.deps)
    print(SHA256, "capstone", cs.__version__, "six router callers, 326 mutations rejected")
    for row in report["records"]:
        result = row["comparison"]
        print(hex(row["start"]), row["role"], row["source_size"], row["end"] - row["start"],
              (result["raw_equal_bytes"], result["relocation_qualified"]) if result else "extent differs")
    for name, text in [("records.json", json.dumps(report, indent=2)+"\n"), ("rebuilt.hex", bodies)]:
        path = HERE / name
        if args.write:
            path.write_text(text)
        require(path.read_text() == text, name)


if __name__ == "__main__":
    main()
