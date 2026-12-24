"""Targeted RE-008 dispatch controls. Mutations live in memory only."""
import json
import sys
from pathlib import Path
from struct import pack, iter_unpack

from check import (OLD, MEM, RPC, Target, compiled_model, decode, endpoint, graph, objects, require,
                   typed_sources, check_operand, plans)


def reject(test, reason):
    try:
        test()
    except ValueError as e:
        require(reason in str(e), (reason, e))
    else:
        raise ValueError("accepted " + reason)
    print("rejected", reason)


def run(path):
    t = Target()
    fs, inline = objects(path / "first"), objects(path / "inline1")
    labels = json.loads((OLD / "records.json").read_text())["error_map"]["labels"]
    names = [row["name"] for row in labels]
    buf, entries, refs = compiled_model(fs)

    def object_graph(body, starts):
        return graph(body, 0, starts, set(), names, lambda i, n: refs[i.address + i.size - 4][2][:n])

    totals = object_graph(buf, entries)[2]
    wrong = entries.copy()
    wrong[7], wrong[8] = wrong[8], wrong[7]
    reject(lambda: object_graph(buf, wrong), "wrong variant")
    reject(lambda: object_graph(buf, [entries[0] + 1] + entries[1:]), "off instruction")
    reject(lambda: object_graph(buf + b"\xcc", entries), "unreachable")
    reject(lambda: object_graph(buf[:-1], entries), "partial decode")
    targets = []
    for addr, table, stops in [(MEM, 0x5f0c44, {0x25fd77c, 0x25fe4de}), (RPC, 0x939740, set())]:
        starts = [table + d for d, in iter_unpack("<i", t.read(table, 184))]
        body = t.body(addr)
        targets.append(graph(body, addr, starts, stops, names)[2])
    for counts, width in zip((totals, *targets), (10575, 10646, 10812), strict=True):
        require(sum(counts.values()) == width, "extent control")
        print("bytes", width, "exclusive 16/33/40/41", *(counts[k,] for k in (16, 33, 40, 41)),
              "shared only 40+41", counts[40, 41])
    rpc = targets[1]
    unique = [tag for tag in range(46) if totals[tag,] != rpc[tag,]]
    require(unique == [40, 41], unique)
    numeric = [(40,), (41,), (40, 41)]
    require(sum(rpc[g] - totals[g] for g in numeric) == 237, "numeric contribution")
    require(sum(rpc[g] - totals[g] for g in rpc.keys() | totals.keys() if g not in numeric) == 0,
            "other groups do not net to zero")
    print("RPC vs normal: 44/46 single-tag byte counts agree, 237 B net delta in numeric groups")
    mem = decode(t.body(MEM), MEM)
    for site, key, width, text in [(0x25fbd67, 0x25fbd53, 0x25fbd62, b"tx_hash"),
                                   (0x25fceae, 0x25fce9a, 0x25fcea9, b"tx_hash"),
                                   (0x25fced7, 0x25fcec0, 0x25fcecf, b"existing_tx_hash"),
                                   (0x25fd2ef, 0x25fd2db, 0x25fd2ea, b"tx_hash")]:
        addr = key + mem[key].size + mem[key].disp
        require(mem[key].op_str.startswith("rsi, [rip") and mem[width].op_str.startswith("edx, ")
                and mem[width].operands[1].imm == len(text) and t.read(addr, len(text)) == text
                and endpoint(mem[site]) == 0x262ca60, ("tx field", hex(site)))
        print("field", hex(site), mem[site].bytes.hex(), hex(addr), text.decode())
    probes, _ = typed_sources(fs, inline)
    for va, role, dests in plans():
        if va != 0x262ca60:
            continue
        raw, rels = probes[role]
        placed = bytearray(raw)
        for (p, kind, symbol, literal), dst in zip(rels, dests, strict=True):
            check_operand(t, kind, symbol, literal, dst)
            placed[p:p+4] = pack("<i", dst - va - p - 4)
        target = t.body(va)
        require(placed == target, "placement")
        for i in range(len(placed)):
            wrong = placed.copy()
            wrong[i] ^= 1
            require(wrong != target, "changed byte accepted")
        require(placed[:-1] != target and placed + b"\x00" != target, "extent")
        print("0x262ca60 rejected 430 one-bit mutations, truncation and extension after placement")
        bad = probes["ConsensusTxHash"][1][3]
        reject(lambda: check_operand(t, *bad[1:], dests[3]), "panic coordinate")
    t.fp.close()


if __name__ == "__main__":
    run(Path(sys.argv[1]))
