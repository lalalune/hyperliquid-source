"""RE-011 #3918. Resolve compiler edges in two offline builds and node #115."""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "entry-dispatch-3918"))
from replay import ENTRY, KEY, data, read_image, rel, v

SEED = 0x64FFE90
SLOT = 0x64DFA78
REMOVE = {
    ENTRY: {1549: 0x5BE3340, 1094: SEED},
    0x5BE3340: {22: 0x5BE2460, 48: SEED, 74: 0x5BE2D40, 139: 0x5BE1140},
    0x5BE2460: {17: SEED},
    0x5BE2D40: {},
    0x5BE1140: {},
}


def inspect(t, directory, graph):
    ref = json.loads((HERE.parent / "object.json").read_text())["functions"][KEY]
    elf, root, fn = read_image(directory, ref)
    objects = list((Path(directory) / "release/deps").glob(v.BIN + "-*.o"))
    symbols = elf.get_section_by_name(".symtab")
    pointers = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    pending = {ENTRY: (root, fn)}
    rows = []
    for va, expected in graph.items():
        start, fn = pending[va]
        native = t.body(va)
        linked = data(elf, ".text", start, len(native))
        code = bytes.fromhex(fn["hex"])
        fields = {r["offset"]: r for r in fn["relocations"]}
        for body in (native, linked):
            check = v.compare_tls(code, body, list(fields.values()))
            v.require(not check["unmasked_difference_offsets"], "instruction mismatch")
        if va != ENTRY:
            v.require(set(expected) == set(fields), "unaccounted relocation")
        edges = []
        rebound = bytearray(code)
        for off, dest in expected.items():
            r = fields[off]
            name = r["symbol"].removeprefix(".text.")
            symbol, = symbols.get_symbol_by_name(name)
            addr = symbol["st_value"]
            edge = v.decode(t, va, native, r)
            v.require(edge["destination"] == dest, "target edge")
            src = rel(linked, start, r)
            if r["kind"] == 9:
                v.require(pointers[src] == addr, "linked GOT")
                if dest == SEED:
                    v.require("GLOBAL_SEED_STORAGE" in name and edge["slot"] == SLOT, "seed alias")
                    bss = t.sections[".bss"]
                    v.require(bss["sh_addr"] <= dest < bss["sh_addr"] + bss["sh_size"], "seed section")
            else:
                v.require(r["kind"] == 4 and src == addr and native[off-1] == 0xe8, "linked call")
            if dest != SEED:
                v.require(symbol["st_size"] == len(t.body(dest)), "linked extent")
                child = v.functions(objects, name)
                v.require(child["symbol"] == name, "callee symbol")
                v.require(pending.setdefault(dest, (addr, child)) == (addr, child), "alias mismatch")
            endpoint = SLOT if dest == SEED else dest
            struct.pack_into("<i", rebound, off, endpoint + r["addend"] - (va + off))
            # A changed displacement survives ordinary masking. Check its resolved endpoint.
            changed = bytearray(native)
            changed[off] ^= 1
            bad = rel(changed, va, r)
            v.require(bad != endpoint, "corruption undetected")
            edges.append(dict(edge, linked_symbol=hex(addr), changed_operand_target=hex(bad),
                              field=native[off:off+4].hex(), addend=r["addend"]))
        row = dict(va=hex(va), end=hex(t.fde(va)), symbol=fn["symbol"], edges=edges,
                   target_sha256=v.sha(native), linked_sha256=v.sha(linked), object_sha256=v.sha(code))
        if va != ENTRY:
            v.require(rebound == native, "layout replay failed")
            row.update(rebound_sha256=v.sha(rebound),
                       controls=v.corruption(code, fn["relocations"], va, native, t),
                       target=native.hex(), compiler=code.hex(),
                       comparison=v.compare(code, native, v.bare(fn["relocations"])))
        rows.append(row)
    v.require(set(pending) == set(graph), "incomplete graph")
    return rows


def run(graph):
    paths = [Path(p).resolve() for p in sys.argv[1:]]
    v.require(len(set(paths)) == len(paths) == 2, "two build directories required")
    t = v.Target()
    first, second = (inspect(t, path, graph) for path in paths)
    v.require(first == second, "builds disagree")
    print(json.dumps(dict(target=v.TARGET_SHA, builds=2, functions=first), indent=2, sort_keys=True))


if __name__ == "__main__":
    run(REMOVE)
