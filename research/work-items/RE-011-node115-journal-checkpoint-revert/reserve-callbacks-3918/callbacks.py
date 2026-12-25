"""Connect both transient reserve paths to their concrete compiler callbacks."""
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "transient-insert-3918"))
from insert import ADDRESS, STORAGE, SEED, SLOTS, compare, data, rel, run, v

REHASH = 0x5BE0CB0
OUTER, INNER = 0x5BE1B20, 0x5BE1BA0
ADDR_HASH, KEY_HASH = 0x5BE2E00, 0x5BE2D40
GRAPH = {
    ADDRESS: {141: OUTER, 158: REHASH, 635: ADDR_HASH},
    STORAGE: {141: INNER, 153: REHASH, 635: KEY_HASH},
    OUTER: {41: SEED, 64: ADDR_HASH},
    INNER: {41: SEED, 64: KEY_HASH},
    ADDR_HASH: {}, KEY_HASH: {}, REHASH: {},
}


def check(t, path):
    _, (elf, nodes, objects) = compare(t, path)
    symbols = elf.get_section_by_name(".symtab")
    pointers = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                if r["r_info_type"] == 8}
    rows = []
    for va, expected in GRAPH.items():
        start, fn = nodes[va]
        native = t.body(va)
        linked = data(elf, ".text", start, len(native))
        code = bytes.fromhex(fn["hex"])
        fields = {r["offset"]: r for r in fn["relocations"]}
        for body in (native, linked):
            c = v.compare_tls(code, body, fn["relocations"])
            v.require(not c["unmasked_difference_offsets"], "body mismatch")
        rebound = bytearray(code)
        edges = []
        for off, dest in expected.items():
            r = fields[off]
            name = r["symbol"].removeprefix(".text.")
            sym, = symbols.get_symbol_by_name(name)
            addr = sym["st_value"]
            edge = v.decode(t, va, native, r)
            v.require(edge["destination"] == dest, "wrong destination")
            src = rel(linked, start, r)
            if dest == SEED:
                v.require(edge["slot"] == SLOTS[SEED] and pointers[src] == addr and
                          "GLOBAL_SEED_STORAGE" in name, "seed mismatch")
            else:
                v.require(src == addr and sym["st_size"] == len(t.body(dest)), "symbol mismatch")
                if dest in (OUTER, INNER):
                    v.require(r["kind"] == 2 and native[off-3:off] == bytes.fromhex("488d15"), "lea rdx")
                else:
                    v.require(r["kind"] == 4 and native[off-1] == 0xe8, "direct call")
                if dest in nodes:
                    v.require(nodes[dest][0] == addr and nodes[dest][1]["symbol"] == name, "split alias")
                else:
                    child = v.functions(objects, name)
                    v.require(child["symbol"] == name, "wrong object")
                    nodes[dest] = (addr, child)
            endpoint = SLOTS.get(dest, dest)
            struct.pack_into("<i", rebound, off, endpoint + r["addend"] - va - off)
            v.require(rebound[off:off+4] == native[off:off+4], "layout mismatch")
            edges.append(dict(edge, linked_symbol=hex(addr), addend=r["addend"]))
        row = dict(start=hex(va), end=hex(t.fde(va)), symbol=fn["symbol"], edges=edges)
        if va not in (ADDRESS, STORAGE):
            if va != REHASH:
                v.require(set(fields) == set(expected) and rebound == native, "incomplete binding")
            row.update(target=native.hex(), compiler=code.hex(), linked_sha256=v.sha(linked),
                       fields=fn["relocations"], comparison=v.compare_tls(code, native, fn["relocations"]),
                       controls=v.corruption(code, fn["relocations"], va, native, t))
        rows.append(row)
    for parent, a, b in [(ADDRESS, OUTER, INNER), (STORAGE, INNER, OUTER)]:
        other = nodes[b][1]
        mask = v.compare_tls(bytes.fromhex(other["hex"]), t.body(a), other["relocations"])
        v.require(not mask["unmasked_difference_offsets"], "expected ambiguous callback")
        reserve = nodes[parent][1]
        fields = {r["offset"]: r for r in reserve["relocations"]}
        changed = bytearray(t.body(parent))
        struct.pack_into("<i", changed, 141, b + fields[141]["addend"] - parent - 141)
        masked = v.compare_tls(bytes.fromhex(reserve["hex"]), changed, reserve["relocations"])
        v.require(not masked["unmasked_difference_offsets"], "swap must pass ordinary masking")
        redirected = v.decode(t, parent, changed, fields[141])["destination"]
        v.require(redirected == b, "bad control")
        wrong = v.decode(t, redirected, t.body(redirected), other["relocations"][1])["destination"]
        direct = v.decode(t, parent, changed, fields[635])["destination"]
        v.require(wrong != direct, "callback swap survived")
        rows.append(dict(reserve=hex(parent), original=hex(a), masked_swap_passed=hex(redirected),
                         changed_field=changed[141:145].hex(), direct=hex(direct), rejected_hash=hex(wrong)))
    body = t.body(REHASH)
    v.require(body[14:19].hex() == "4889542408" and body[265:269].hex() == "ff542408", "callback dispatch")
    return rows


if __name__ == "__main__":
    run(check)
