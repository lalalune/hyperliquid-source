#!/usr/bin/env python3
"""Place the two #115 archive row writers without reading either writer during prediction."""
import argparse
from collections import Counter
import json
from pathlib import Path
import re
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

assert __debug__, "do not disable checks"
HERE = Path(__file__).resolve().parent
ROW = HERE.parent / "RE-009-i3910-storage-dec24-row-writes"
COUNT = HERE.parent / "RE-009-i3910-table-entry-count"
sys.path.insert(0, str(HERE.parent / "RE-009-i3910-archive-tx-placement"))
from check import addresses, frame, one, sha, word, SHA
from visitor import data, function, read, rows, secs

EXPECTED = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert SHA == EXPECTED == sha(data)
FRAMES = {f["start"]: f["fde"] for f in rows}
DYN, RESUME = addresses(data, secs)
HEIGHT, TX, LAST = 0x57c49f0, 0x57c5120, 0x57c58cf
NAMES = {HEIGHT: "put_height", TX: "put_place"}
GOT = {"rocksdb_writebatch_create", "rocksdb_writebatch_destroy", "rocksdb_writebatch_put",
       "memcmp", "memcpy", "malloc", "sdallocx", "handle_error", "Utc::now"}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
PROTECTED = [(HEIGHT, LAST), (0x1376924, 0x13769cc), (0x3cd85c, 0x3cd90c),
             (0x103d604, 0x103d624)]


def disjoint(start, size):
    assert size > 0 and all(start + size <= lo or start >= hi for lo, hi in PROTECTED)
    return read(start, size)


def decode(buf, addr=0):
    ins = list(MD.disasm(buf, addr))
    assert sum(i.size for i in ins) == len(buf)
    return ins


def target(addr):
    pos = FRAMES[addr]
    fde = disjoint(pos, word(disjoint(pos, 4), 0) + 4)
    assert pos + 8 + word(fde, 8) == addr
    return fde, disjoint(addr, word(fde, 12))


def edges(addr):
    return {i.address: i.address + 5 + word(i.bytes, 1)
            for i in decode(target(addr)[1], addr) if i.bytes[0] == 0xe8 and i.size == 5}


def role(name):
    if name in GOT or name == "_Unwind_Resume":
        return name
    if name in ("_rjem_malloc", "_rjem_sdallocx"):
        return name.removeprefix("_rjem_")
    patterns = {
        "clock": r"4unix4timeNt\w*8Timespec3now",
        "entry": r"5EntryAhj20_\w*7tracker4RowsuEE14or_insert_with",
        "concat": r"6ConcathE6concat",
        "Utc::now": r"5clock7utc_now$",
        "journal": r"3row6recordAhj20_u",
        "write_uint": r"4uint10write_uint",
        "pair": r"5Place\w*9serialize",
        "io_drop": r"13drop_in_placeNtNtNt\w*5ErrorE",
        "vecs_drop": r"13drop_in_placeAINt\w*3VechEj2_",
        "DB::write": r"7rocksdb\w*3RawE5write",
        "handle_error": r"7raw_vec12handle_error$",
    }
    return one(k for k, pat in patterns.items() if re.search(pat, name))


def table(buf):
    assert buf[:3] == b"\xff\xff\x01" and buf[3] < 128
    end = 4 + buf[3]
    assert len(buf) == (end + 3) & ~3 and not any(buf[end:])
    it = iter(buf[4:end])

    def number():
        n = 0
        for j in range(5):
            b = next(it)
            n |= (b & 127) << (7 * j)
            if b < 128:
                return n
        raise ValueError("oversize call site")

    result = []
    for _ in range(100):
        try:
            start = number()
        except StopIteration:
            break
        row = [start, number(), number(), number()]
        assert row[-1] == 0
        result.append(row)
    return result


def cie(path, name, fde):
    """Find the object's CIE and prove both links of the personality indirection."""
    hits = []
    for item in path.glob("*.rcgu.o"):
        with item.open("rb") as f:
            elf = ELFFile(f)
            if not elf.get_section_by_name(".text." + name):
                continue

            def rels(section):
                r = elf.get_section_by_name(".rela" + section)
                s = elf.get_section(r["sh_link"])
                for x in r.iter_relocations():
                    sym = s.get_symbol(x["r_info_sym"])
                    yield x["r_offset"], (sym.name or elf.get_section(sym["st_shndx"]).name,
                                          x["r_info_type"], x["r_addend"])

            eh = elf.get_section_by_name(".eh_frame").data()
            links = dict(rels(".eh_frame"))
            off = one(k for k, val in links.items() if val == (".text." + name, 2, 0)) - 8
            assert frame(eh, off) == fde
            assert links[off + 17] == (".gcc_except_table." + name, 2, 0)
            pos = off + 4 - word(fde, 4)
            src = frame(eh, pos)
            assert src[9:14] == b"zPLR\0" and src[18:25] == bytes.fromhex("9b000000001b1b")
            assert links[pos + 19] == ("DW.ref.rust_eh_personality", 2, 0)
            assert one(rels(".data.DW.ref.rust_eh_personality")) == (0, ("rust_eh_personality", 1, 0))
            hits.append(src)
    return one(hits)


def objects(path):
    result = {}
    for addr, name in NAMES.items():
        body, rel, fde, lsda = function(path, name)
        ins = decode(body)
        by_end = {i.address + i.size: i for i in ins}
        fields = []
        used = set()
        for off, (symbol, kind, addend) in sorted(rel.items()):
            sym = symbol.removeprefix(".text.")
            i = by_end[off + 4]
            label = role(sym)
            assert addend == -4 and body[off:off+4] == bytes(4)
            assert kind == (9 if label in GOT else 4)
            if kind == 4:
                assert i.bytes[0] == 0xe8 and i.size == 5
            else:
                assert "rip" in i.op_str and i.mnemonic in ("mov", "call")
            fields.append([off, label, sym, kind, addend])
            used.update(range(off, off + 4))
        assert len(used) == 4 * len(rel)
        assert {i.address + i.size - 4 for i in ins if i.bytes[0] == 0xe8 or "rip" in i.op_str} == set(rel)
        assert len(rel) == (39 if addr == HEIGHT else 40)
        assert word(fde, 12) == len(body) and fde[16] == 4
        assert word(fde, 8) == word(fde, 17) == 0
        result[addr] = dict(symbol=name, body_hex=body.hex(), fields=fields, length=len(body),
                            instructions=len(ins), sha256=sha(body), cie_hex=cie(path, name, fde).hex(),
                            fde_hex=fde.hex(), lsda_hex=lsda.hex(), call_sites=table(lsda))
    assert result[HEIGHT]["length"] == TX - HEIGHT and result[TX]["length"] == LAST - TX
    return result


def sym(store, label):
    return one({s for _, role, s, *_ in store["fields"] if role == label})


def check_child(path, name, address):
    """Independent second check on the actual typed object that the store references."""
    v, rel, _, _ = function(path, name)
    t = target(address)[1]
    assert len(t) == len(v)
    mask = set()
    for off, (_, kind, _) in rel.items():
        assert kind in (2, 4, 9) and v[off:off+4] == bytes(4)
        mask.update(range(off, off + 4))
    assert len(mask) == 4 * len(rel)
    assert all(byte == t[i] for i, byte in enumerate(v) if i not in mask)
    return dict(raw_sha256=sha(v), bytes=len(t), compared=len(t)-len(mask),
                masked_offsets=sorted(rel))


def entries(active):
    """Check *both* disjoint candidate copies from the existing source. Do not use caller data."""
    doc = json.loads((COUNT / "match.json").read_text())
    assert doc["target_sha256"] == SHA
    blob = (COUNT / "rebuilt.bin").read_bytes()
    choices = []
    for addr in active:
        row = one(r for r in doc["records"] if r["start"] == addr)
        i = row["source_offset"]
        b = blob[i:i + row["bytes"]]
        assert len(b) == 1438 and sha(b) == row["source_body_sha256"]
        linked = bytearray(b)
        fields = []
        for x in row["relocations"]:
            off = x["offset"]
            assert b[off:off+4] == bytes(4)
            dest = int(x["destination"], 16)
            struct.pack_into("<i", linked, off, dest + x["addend"] - (addr + off))
            fields.append([off, x["type"], dest, x["addend"]])
        assert linked == target(addr)[1]
        choices.append((sha(b), fields))
    assert choices[0] == choices[1]
    return dict(source_sha256=choices[0][0], fields=choices[0][1])


def order(path, original, stores):
    """Independently test the typed Entry and journal order in the *compiler* output."""
    # This is a layout hypothesis. No address from either target writer is read.
    for entry in NAMES:
        for key in ("body_hex", "lsda_hex", "call_sites", "cie_hex"):
            assert stores[entry][key] == original[entry][key]
        x, y = [bytes.fromhex(s[entry]["fde_hex"]) for s in (original, stores)]
        assert x[:4] + x[8:] == y[:4] + y[8:]
        for x, y in zip(original[entry]["fields"], stores[entry]["fields"], strict=True):
            if x[1] == "entry":
                assert x[:2] + x[3:] == y[:2] + y[3:]
            else:
                assert x == y
    result = {}
    for kind in ("entry", "journal"):
        names = {sym(v, kind): k for k, v in stores.items()}
        assert len(names) == 2
        pair = {}
        for n, addr in names.items():
            assert ("7archive5Place" in n) == (addr == TX)
            if kind == "entry" and addr == HEIGHT:
                assert re.search(r"5entryyB\w*_uE", n)
            if kind == "journal" and addr == HEIGHT:
                assert "3row6recordAhj20_uyE" in n
        for item in path.glob("*.rcgu.o"):
            with item.open("rb") as f:
                elf = ELFFile(f)
                for s in elf.get_section_by_name(".symtab").iter_symbols():
                    if s.name in names and s["st_info"]["type"] == "STT_FUNC" and s["st_size"]:
                        k = names[s.name]
                        assert k not in pair and s["st_value"] == 0
                        pair[k] = (item.name, s["st_shndx"], s["st_size"])
        assert pair.keys() == NAMES.keys() and pair[TX][0] == pair[HEIGHT][0]
        with (path / "app").open("rb") as f:
            elf = ELFFile(f)
            addr = {names[s.name]: s["st_value"] for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if s.name in names}
        assert addr.keys() == NAMES.keys()
        indices = {k: pair[k][1] for k in pair}
        assert len(set(indices.values())) == len(set(addr.values())) == 2
        assert sorted(addr, key=addr.get) == sorted(indices, key=indices.get)
        result[kind] = [dict(store=NAMES[k], symbol=sym(stores[k], kind),
                             section=indices[k], extent=pair[k][2], linked=hex(addr[k]))
                        for k in sorted(indices, key=indices.get)]
    assert [r["store"] for r in result["entry"]] == [r["store"] for r in result["journal"]]
    return result


def normalize(symbol):
    # As in the registered row probe, erase Cargo path-dependent crate hash
    # and v0 back-reference indices after validating the full input symbols.
    return re.sub(r"(Cs|B)[0-9A-Za-z]*_(?=[\dA-Z]|$)", r"\1_", symbol)


def predict(path):
    base = objects(path / "a")
    assert objects(path / "b") == base
    original = (ROW / "bodies.bin").read_bytes()
    assert b"".join(bytes.fromhex(r["body_hex"]) for r in base.values()) == original
    assert sym(base[HEIGHT], "entry") == sym(base[TX], "entry")
    ranks = {}
    for label in ("split", "reverse"):
        ranks[label] = order(path / label, base, objects(path / label))
    assert ranks["split"] == ranks["reverse"]
    order_by_role = ranks["split"]
    anchors = json.loads((HERE / "anchors.json").read_text())
    va = {k: int(r["start"], 16) for k, r in anchors.items()}
    for key, info in anchors.items():
        body = target(va[key])[1]
        assert len(body) == info["size"] and sha(body) == info["target_body_sha256"], key

    # Incoming endpoints come from a different complete FDE. Neither root is read.
    forward = edges(va["forward"])
    addr = {r: forward[p] for r, p in ((HEIGHT, 0x5b57909), (TX, 0x5b57973))}
    assert addr == {k: k for k in NAMES}

    # The counted-row initializers form an unordered candidate set at this stage.
    twins = sorted([va["entry_a"], va["entry_b"]])
    twin_records = entries(twins)
    external = {}
    for label, refs in {
        "clock": [(e, e + 0x63) for e in twins],
        "concat": [(0x57c4710, 0x57c47bd), (0x57c4870, 0x57c48ad)],
        "vecs_drop": [(0x57c4710, 0x57c4836), (0x57c4870, 0x57c48dc)],
        "DB::write": [(0x5828a30, 0x5828e9a), (0x5a64aa0, 0x5a69439)],
        "io_drop": [(0x57c6530, 0x57c6c7b), (0x57d0b70, 0x57d0bb6)],
        "write_uint": [(va["pair"], 0x5b577dc), (va["pair"], 0x5b57819)],
    }.items():
        for p, at in refs:
            assert edges(p)[at] == va[label]
        external[label] = [[hex(p), hex(at), hex(va[label])] for p, at in refs]
    children = {}
    for label in ("clock", "concat", "pair", "io_drop"):
        name = one({s for r in base.values() for _, k, s, *_ in r["fields"] if k == label})
        children[label] = check_child(path / "a", name, va[label])

    # Distinguish the two writers by their actual outgoing formatters.
    journal = {}
    for p in (va["journal_a"], va["journal_b"]):
        line = edges(p)[p + 0x13c]
        first, second = list(edges(line).values())[:2]
        assert first == 0x4e2d7f0
        if second == va["itoa"]:
            assert line == va["uint_line"]
            entry = HEIGHT
        else:
            assert line == va["pair_line"] and second == va["json_place"]
            entry = TX
        assert entry not in journal
        journal[entry] = [p, line, second]
    assert journal.keys() == NAMES.keys()
    # The JSON serializer has the same two field names as the MessagePack object.
    for p in (va["json_place"], va["pair"]):
        strings = []
        for ins in decode(target(p)[1], p):
            if ins.mnemonic == "lea" and "rip" in ins.op_str:
                strings.append(ins.address + ins.size + word(ins.bytes, ins.size - 4))
        assert [disjoint(q, len(k)) for q, k in zip(strings, (b"blockNumber", b"index"), strict=True)] == [
            b"blockNumber", b"index"]
    for k in NAMES:
        assert ("7archive5Place" in sym(base[k], "journal")) == (k == TX)
    assert "3row6recordAhj20_uyE" in sym(base[HEIGHT], "journal")

    # Check the compiled ordering hypothesis first on two disjoint, type-labelled
    # journals. The identical tracker twins have no such independent type label.
    seq = [NAMES[k] for k in sorted(journal, key=lambda k: journal[k][0])]
    assert [r["store"] for r in order_by_role["journal"]] == seq
    natural = {r["store"]: p for r, p in zip(order_by_role["entry"], twins, strict=True)}

    got = {}
    g = secs[".got"]
    for label in sorted(GOT):
        expected = ("glob", label) if label in {"memcmp", "memcpy"} else ("relative", va[label])
        slot = one(k for k, v in DYN.items() if v == expected and
                   g["address"] <= k <= g["address"] + g["size"] - 8)
        assert slot % 8 == 0
        got[label] = slot
    jump = one(k for k, v in DYN.items() if v == ("jump", "_Unwind_Resume"))
    assert disjoint(RESUME, 2) == b"\xff\x25" and RESUME + 6 + word(disjoint(RESUME, 6), 2) == jump

    placements = {}
    for k, r in base.items():
        b = bytearray.fromhex(r["body_hex"])
        fields = []
        for off, label, name, kind, addend in r["fields"]:
            if kind == 9:
                destination = got[label]
            elif label == "journal":
                destination = journal[k][0]
            elif label == "_Unwind_Resume":
                destination = RESUME
            elif label == "entry":
                destination = natural[NAMES[k]]
            else:
                destination = va[label]
            signed = destination + addend - addr[k] - off
            struct.pack_into("<i", b, off, signed)
            fields.append(dict(offset=off, role=label, kind=kind, addend=addend, symbol=normalize(name),
                               model_order_only=label == "entry", destination=hex(destination),
                               value_hex=b[off:off+4].hex()))
        placements[k] = dict(symbol=NAMES[k], start=hex(k), length=len(b),
                             object_sha256=r["sha256"], placed_sha256=sha(b),
                             fields=fields, body_hex=b.hex())
    return dict(target_sha256=SHA, forward={hex(site): hex(va) for site, va in forward.items()},
                ranks=ranks, twins=twin_records, external=external, children=children,
                journal={NAMES[k]: list(map(hex, chain)) for k, chain in journal.items()},
                got={k: [hex(s), *DYN[s]] for k, s in got.items()}, unwind=[hex(RESUME), hex(jump)],
                stores=list(placements.values()), frames=frames(base, addr))


def frames(stores, addresses):
    # Neighbour CIE and table lengths constrain each placement without consulting
    # either target FDE, either LSDA or the shared target CIE.
    left, right = 0x57c48f0, 0x57c58d0
    before, after = target(left)[0], target(right)[0]
    f, g = FRAMES[left], FRAMES[right]
    assert before[16] == after[16] == 4
    cie_va = f + 4 - word(before, 4)
    assert cie_va == g + 4 - word(after, 4)
    l = f + 17 + word(before, 17)
    aligned = (4 + disjoint(l, 4)[3] + 3) & ~3
    table(disjoint(l, aligned))
    l += aligned
    f += len(before)
    p = 0x5cad7b0
    assert len(target(p)[1]) == 1439
    slot = one(k for k, val in DYN.items() if val == ("relative", p))
    cie_bytes = bytearray.fromhex(stores[HEIGHT]["cie_hex"])
    assert cie_bytes.hex() == stores[TX]["cie_hex"]
    struct.pack_into("<i", cie_bytes, 19, slot - (cie_va + 19))
    result = [dict(name="CIE", address=hex(cie_va), source_hex=stores[HEIGHT]["cie_hex"],
                   placed_hex=cie_bytes.hex(), links=[[19, hex(slot), hex(p)]])]
    for entry, r in stores.items():
        src = bytearray.fromhex(r["fde_hex"])
        assert f == FRAMES[entry]
        loc = bytes.fromhex(r["lsda_hex"])
        struct.pack_into("<i", src, 4, f + 4 - cie_va)
        struct.pack_into("<i", src, 8, addresses[entry] - f - 8)
        struct.pack_into("<i", src, 17, l - f - 17)
        result.append(dict(name=f"{r['symbol']}.FDE", address=hex(f), source_hex=r["fde_hex"],
                           placed_hex=src.hex(), links=[[4, hex(cie_va)], [8, hex(addresses[entry])],
                                                       [17, hex(l)]]))
        result.append(dict(name=f"{r['symbol']}.LSDA", address=hex(l), source_hex=loc.hex(),
                           placed_hex=loc.hex(), links=[]))
        f += len(src)
        l += len(loc)
    assert f == g and l == g + 17 + word(after, 17)
    return result


def controls(doc):
    """Corrupt each field and flip one bit at every byte. Return actual differences."""
    store_info = json.loads((ROW / "records.json").read_text())
    original = (ROW / "bodies.bin").read_bytes()
    summary = []
    disasm = ["root\tpc\tobject_bytes\tplaced_bytes\ttarget_bytes\ttarget_instruction"]
    totals = Counter()
    choices = [int(x["destination"], 16) for row in doc["stores"] for x in row["fields"]
               if x["model_order_only"]]
    for p in doc["stores"]:
        k = int(p["start"], 16)
        linked = bytes.fromhex(p["body_hex"])
        real = read(k, p["length"])
        record = one(r for r in store_info["records"] if r["start"] == k)
        i = record["source_offset"]
        raw = original[i:i + len(real)]
        assert sha(raw) == p["object_sha256"] == record["source_body_sha256"]
        assert sha(real) == record["target_body_sha256"]
        assert len(raw) == len(real) == len(linked)
        assert len(p["fields"]) == len(record["relocations"])
        unknown = one(f for f in p["fields"] if f["model_order_only"])
        residual = unknown["offset"]
        mixed = bytearray(linked)
        mixed[residual:residual+4] = bytes(4)
        other = one(v for v in choices if v != int(unknown["destination"], 16))
        swap = bytearray(linked)
        struct.pack_into("<i", swap, residual, other - (k + residual + 4))
        diff = [i for i, (a, b) in enumerate(zip(swap, real)) if a != b]
        assert diff and all(residual <= o < residual + 4 for o in diff)
        assert sum(x == y for x, y in zip(raw, real)) == record["raw_equal_bytes"]
        assert linked == real and sha(real) == p["placed_sha256"]
        mask = set()
        for x, y in zip(p["fields"], record["relocations"], strict=True):
            off = x["offset"]
            normalized = normalize(x["symbol"])
            assert (off, x["kind"], x["addend"], normalized) == (
                y["offset"], y["kind"], y["addend"], y["symbol"])
            assert y["width"] == 4
            mask.update(range(off, off + 4))
            corrupted = bytearray(linked)
            struct.pack_into("<i", corrupted, off, word(corrupted, off) + 1)
            assert corrupted != real
            totals["shifted_code_relocation"] += 1
        assert all(raw[o] == b for o, b in enumerate(real) if o not in mask)
        assert len(mask) == 4 * len(p["fields"])
        assert mixed[:residual] + mixed[residual+4:] == real[:residual] + real[residual+4:]
        for j in range(len(linked)):
            broken = bytearray(linked)
            broken[j] ^= 1
            assert broken != real
            totals["code_bit_flip"] += 1
        for ins in decode(real, k):
            start = ins.address - k
            end = start + ins.size
            disasm.append("\t".join([hex(k), hex(ins.address), raw[start:end].hex(),
                                     linked[start:end].hex(), ins.bytes.hex(),
                                     (ins.mnemonic + " " + ins.op_str).rstrip()]))
        totals["swapped_entry"] += 1
        summary.append(dict(start=hex(k), bytes=len(real), raw_equal=record["raw_equal_bytes"],
                            outside_relocations=len(real)-len(mask), fields=len(p["fields"]),
                            direct_evidence_fields=len(p["fields"])-1, direct_evidence_bytes=len(real)-4,
                            requires_layout=[hex(residual), hex(residual+4)],
                            predicted_equal=len(real), swapped_mismatches=list(map(hex, diff))))
    for record in doc["frames"]:
        raw, linked = [bytes.fromhex(record[k]) for k in ("source_hex", "placed_hex")]
        va = int(record["address"], 16)
        real = read(va, len(linked))
        assert real == linked and len(raw) == len(linked), record["name"]
        assert read(va+1, len(linked)) != linked
        for off in range(len(linked)):
            broken = bytearray(linked)
            broken[off] ^= 1
            assert broken != real
            totals["eh_bit_flip"] += 1
        totals["eh_shift"] += 1
        record["bytes"] = len(real)
        record["raw_equal"] = sum(x == y for x, y in zip(raw, real))
    return dict(stores=summary, controls=dict(totals)), "\n".join(disasm) + "\n"


def put(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=1) + "\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("objects", type=Path)
    p.add_argument("out", type=Path)
    args = p.parse_args()
    print(f"RE-009 #3910 Linux x86-64 #115 {SHA}")
    prediction = predict(args.objects)
    put(args.out / "prediction.json", prediction)
    print("sealed prediction", sha((args.out / "prediction.json").read_bytes()))
    report, instructions = controls(prediction)
    report.update(target_sha256=SHA, frames=prediction["frames"])
    put(args.out / "comparison.json", report)
    (args.out / "instructions.tsv").write_text(instructions)
    for r in report["stores"]:
        print(r)
    for r in report["frames"]:
        print(r["name"], r["address"], "raw", r["raw_equal"], "placed", r["bytes"])
    print(report["controls"])


if __name__ == "__main__":
    main()
