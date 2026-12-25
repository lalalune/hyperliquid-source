"""Static pairing of both transient maps in JournalEntry::revert on Linux #115."""
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "entry-dispatch-3918"))
from replay import ENTRY, KEY, data, read_image, rel, v

OUTER, INNER = 0x5BE1E70, 0x5BE1FD0
ADDRESS, STORAGE = 0x5BE16E0, 0x5BE12A0
SEED = 0x64FFE90
SLOTS = {ADDRESS: 0x64E6D78, STORAGE: 0x64EC280, SEED: 0x64DFA78}


def compare(t, path):
    ref = json.loads((HERE.parent / "object.json").read_text())["functions"][KEY]
    elf, start, root = read_image(path, ref)
    symtab = elf.get_section_by_name(".symtab")
    got = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8}
    objects = list((path / "release/deps").glob(v.BIN + "-*.o"))
    nodes = {ENTRY: (start, root)}
    rows = []
    for va, calls in [(ENTRY, {969: OUTER, 1581: INNER}),
                      (OUTER, {20: SEED, 329: ADDRESS}),
                      (INNER, {23: SEED, 435: 0x450790, 562: STORAGE}),
                      (ADDRESS, {}), (STORAGE, {})]:
        addr, fn = nodes[va]
        target = t.body(va)
        code = bytes.fromhex(fn["hex"])
        linked = data(elf, ".text", addr, len(target))
        fields = {r["offset"]: r for r in fn["relocations"]}
        for body in (target, linked):
            check = v.compare_tls(code, body, fn["relocations"])
            v.require(not check["unmasked_difference_offsets"], "body differs")
        rebound = bytearray(code)
        edges = []
        for off, dest in calls.items():
            r = fields[off]
            edge = v.decode(t, va, target, r)
            v.require(edge["destination"] == dest, "wrong target")
            src = rel(linked, addr, r)
            if dest == 0x450790:
                literal = data(elf, ".rodata", src, 16)
                v.require(r["kind"] == 2 and r["addend"] == -5 and
                          literal == t.read(".rodata", dest, 16) == struct.pack("<qq", 0, -1), "counter lanes")
                edge.update(literal=literal.hex(), linked_literal=hex(src))
            else:
                name = r["symbol"].removeprefix(".text.")
                sym, = symtab.get_symbol_by_name(name)
                value = sym["st_value"]
                if dest in SLOTS:
                    v.require(r["kind"] == 9 and edge["slot"] == SLOTS[dest] and got[src] == value, "GOT")
                else:
                    v.require(r["kind"] == 4 and src == value and target[off-1] == 0xe8, "direct")
                edge.update(linked_symbol=hex(value))
                if dest == SEED:
                    v.require("GLOBAL_SEED_STORAGE" in name, "seed")
                else:
                    child = v.functions(objects, name)
                    v.require(child["symbol"] == name and sym["st_size"] == len(t.body(dest)), "extent")
                    nodes[dest] = (value, child)
            endpoint = SLOTS.get(dest, dest)
            struct.pack_into("<i", rebound, off, endpoint + r["addend"] - va - off)
            v.require(rebound[off:off+4] == target[off:off+4], "operand")
            changed = bytearray(target)
            changed[off] ^= 1
            v.require(rel(changed, va, r) != endpoint, "flip")
            edges.append(dict(edge, addend=r["addend"], mutated_endpoint=hex(rel(changed, va, r))))
        if va == ENTRY:
            rows.append(dict(caller=hex(va), edges=edges))
            continue
        if calls:
            v.require(set(calls) == set(fields) and rebound == target, "incomplete binding")
        rows.append(dict(va=hex(va), end=hex(t.fde(va)), symbol=fn["symbol"], target=target.hex(),
                         compiler=code.hex(), linked_sha256=v.sha(linked), fields=list(fields.values()),
                         edges=edges, matched_after_binding=bool(calls),
                         comparison=v.compare_tls(code, target, fn["relocations"]),
                         controls=v.corruption(code, fn["relocations"], va, target, t)))
    for a, b in [(ADDRESS, STORAGE), (STORAGE, ADDRESS)]:
        wrong = nodes[b][1]
        misses = v.compare_tls(bytes.fromhex(wrong["hex"]), t.body(a), wrong["relocations"])
        v.require(misses["unmasked_difference_offsets"], "reserve crossover")
        rows.append(dict(rejected=hex(b), at=hex(a), differences=misses["unmasked_difference_offsets"]))
    return rows, (elf, nodes, objects)


def run(check):
    paths = [Path(x).resolve() for x in sys.argv[1:]]
    v.require(len(paths) == len(set(paths)) == 2, "two builds")
    t = v.Target()
    a, b = (check(t, p) for p in paths)
    v.require(a == b, "build disagreement")
    print(json.dumps(dict(target=v.TARGET_SHA, builds=2, results=a), indent=2))


if __name__ == "__main__":
    run(lambda t, p: compare(t, p)[0])
