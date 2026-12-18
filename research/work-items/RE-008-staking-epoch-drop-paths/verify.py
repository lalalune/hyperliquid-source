"""Follow both EpochTracker drop trees from the node #115 CStaking JSON reader."""
import argparse
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
base = runpy.run_path("research/work-items/RE-008-staking-cstaking-json-map/verify.py")
profile, state, visitors, sha, v = (base[k] for k in ("profile", "state", "visitors", "sha", "v"))
ROOTS = {0x1d95f80: "16CValidatorStakes", 0x1d9de50: "8BTreeSet"}
GOT = {0x64df4a0: ("_rjem_sdallocx", 0x635de30), 0x64df4c0: ("panic_in_cleanup", 0x1680cab),
       0x64df830: ("unwrap_failed", 0x1680c10)}
SOURCE = b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/navigate.rs"


def location(t, obj, s, addr, defs):
    if not isinstance(s["st_shndx"], int):
        obj, s = defs[s.name]
    i, pos, _ = obj.referent(s, 0)
    data = obj.bytes(i)
    assert not pos and len(data) == 24 and data == t.read(addr, 24)
    offset = {0x642fba8: (600, 48), 0x642fc20: (198, 39)}
    assert struct.unpack_from("<QII", data, 8) == (len(SOURCE), *offset[addr])
    (x, (k, sym, add)), = obj.relocs[i].items()
    assert x == 0 and k == 1 and t.rel[addr] == 0x43a956
    j, at, _ = obj.referent(sym, add)
    assert obj.bytes(j)[at:at+len(SOURCE)] == SOURCE == t.read(t.rel[addr], len(SOURCE))
    assert t.read(t.rel[addr]+1, len(SOURCE)) != SOURCE
    return dict(data=data.hex(), path=SOURCE.decode(), pointer=hex(t.rel[addr]))


def padded_unwind(t, a, obj, section):
    # Preserve the last FDE's extra bytes in the 11-unit object.
    assert a == 0x2483b90
    hdr = t.sec[".eh_frame_hdr"][0]
    pc, fde = struct.unpack("<ii", t.read(hdr+12+8*t.starts.index(a), 8))
    fde += hdr
    assert pc+hdr == a == visitors.rel(t, fde+8)-4
    native = t.read(fde, 4+struct.unpack("<I", t.read(fde, 4))[0])
    assert native[16] == 4 and struct.unpack_from("<I", native, 12)[0] == t.fde[a]-a
    lsda = visitors.rel(t, fde+17)-4
    eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
    x, = [x for x, (k, s, d) in obj.relocs[eh].items() if (k, s["st_shndx"], d) == (2, section, 0)]
    data = obj.bytes(eh)
    size = 4+struct.unpack_from("<I", data, x-8)[0]
    assert x-8+size == len(data) and len(data) % 8 == 0
    built = data[x-8:]
    assert built[12:17] == native[12:17]
    assert built[21:] == native[21:]+bytes(4) and built[21:] != native[21:]
    k, s, d = obj.relocs[eh][x+9]
    index = s["st_shndx"]
    table = obj.bytes(index)
    assert k == 2 and s["st_value"]+d == 0 and not obj.relocs.get(index)
    assert table and table == t.read(lsda, len(table))
    return dict(fde=hex(fde), cfi=native[21:].hex(), lsda=hex(lsda), table=table.hex(),
                object_fde=built.hex(), native_fde=native.hex())


def walk(t, path, root, eleven=False):
    _, funcs, defs = profile["load"](path)
    (parent, outer), = [pair for n, pair in funcs.items() if "8CStaking" in n and "9visit_map" in n
                        and "7StrRead" in n and "9MapAccess" in n]

    def label(o, s):
        return s.name or o.sections[s["st_shndx"]].name.removeprefix(".text.")

    edges = [(x-1, label(parent, s)) for x, k, s, d in outer[2] if k == 4]
    sites = [(x, n) for x, n in edges if ROOTS[root] in n and "12EpochTracker" in n and "drop_in_place" in n]
    name, = {n for x, n in sites}
    ops = profile["shared"]["instructions"](t, base["A"])
    refs = {hex(pc): q.bytes.hex() for pc, q in ops.items()
            if q.bytes[0] == 232 and v.destination(q) == root}
    assert len(refs) == len(sites) == 4
    records, seen = [], {}

    def visit(a, n):
        if n in seen:
            assert seen[n] == a
            return
        seen[n] = a
        obj, fn = funcs[n]
        _, code, fields, sec, pos = fn
        assert pos == 0 and 0x1400000 <= a < 0x2feb3b0 and t.fde[a] == a+len(code)
        native = t.read(a, len(code))
        h = profile["shared"]["helper"](t, a, fn)
        item = dict(address=hex(a), symbol=n, source=code.hex(), **h)
        records.append(item)
        if not h["qualified"]:
            assert a == 0x1db3b50
            assert code[20:22] == bytes.fromhex("7018") and native[20:22] == bytes.fromhex("710b")
            item["target"] = native.hex()
            return
        assert not visitors.matches(code, native[:-1], h["fields"])
        assert not visitors.matches(code, t.read(a+1, len(code)), h["fields"])
        assert not visitors.matches(code, bytes([native[0]^1])+native[1:], h["fields"])
        placed = bytearray(code)
        ins = v.instructions(native, a)
        pcs = {v.field(q)-a: q for q in ins.values()
               if 'rip' in q.op_str or (q.mnemonic in ('call', 'jmp') and q.bytes[0] in (232, 233)
                                       and not a <= v.destination(q) < t.fde[a])}
        assert sorted(pcs) == [x for x, *_ in fields], (hex(a), sorted(pcs), [x for x, *_ in fields])
        for dst, (x, k, s, d) in zip(h["fields"], fields, strict=True):
            target = v.destination(pcs[x])
            sym = label(obj, s)
            assert d == -4 and code[x:x+4] == bytes(4)
            dst.update(symbol=sym, destination=hex(target), instruction=pcs[x].bytes.hex())
            struct.pack_into("<i", placed, x, target+d-a-x)
            if k == 4:
                if sym == "_Unwind_Resume":
                    assert target == 0x63f0a50
                else:
                    visit(target, sym)
            elif k == 9:
                token, p = GOT[target]
                assert token in sym and p == t.rel[target]
                dst["pointee"] = hex(p)
            else:
                assert k == 2
                dst["location"] = location(t, obj, s, target, defs)
        assert placed == native
        placed[fields[0][0]] ^= 1
        assert placed != native and visitors.matches(code, placed, h["fields"])
        item.update(raw_equal=sum(x == y for x, y in zip(code, native)), nonfield=len(code)-4*len(fields),
                    unwind=(padded_unwind if eleven and a == 0x2483b90 else visitors.unwind)(t, a, obj, sec))

    visit(root, name)
    return dict(root=hex(root), parent=sha(outer[1]), calls=refs, compiled_sites=[x for x, n in sites],
                records=records)


def placements(*paths):
    refs = {}
    for path in paths:
        for item in path["records"]:
            for field in item["fields"]:
                if field["destination"] in ("0x2428250", "0x246e3a0"):
                    name = field["symbol"]
                    refs.setdefault(name, []).append([item["address"], field["offset"], field["destination"]])
    return {key: sites for key, sites in refs.items() if len({a for _, _, a in sites}) > 1}


def check_cies(t, folder, paths):
    _, funcs, _ = profile["load"](folder)
    rows = {}
    for path in paths:
        for item in path["records"]:
            obj, fn = funcs[item["symbol"]]
            eh, = [i for i, s in enumerate(obj.sections) if s.name == ".eh_frame"]
            x, = [x for x, (k, s, d) in obj.relocs[eh].items() if (k, s["st_shndx"], d) == (2, fn[3], 0)]
            data = obj.bytes(eh)
            offset = x-4-struct.unpack_from("<I", data, x-4)[0]
            code = data[offset:offset+4+struct.unpack_from("<I", data, offset)[0]]
            fde = int(item["unwind"]["fde"], 16)
            cie = fde+4-struct.unpack("<I", t.read(fde+4, 4))[0]
            native = t.read(cie, 4+struct.unpack("<I", t.read(cie, 4))[0])
            refs = [(i-offset, k, s, d) for i, (k, s, d) in obj.relocs[eh].items()
                    if offset <= i < offset+len(code)]
            record = dict(address=hex(cie), source=code.hex(), target=native.hex())
            if item["unwind"]["lsda"] is None:
                assert cie == 0xca6ed8 and not refs and code == native
            else:
                assert cie == 0x103d604 and code[18] == 0x9b and code[19:23] == bytes(4)
                (pos, kind, ref, add), = refs
                assert (pos, kind, ref.name, add) == (19, 2, "DW.ref.rust_eh_personality", 0)
                section = ref["st_shndx"]
                assert ref["st_value"] == 0 and obj.bytes(section) == bytes(8)
                (at, (k, sym, d)), = obj.relocs[section].items()
                assert (at, k, sym.name, d) == (0, 1, "rust_eh_personality", 0)
                slot = 0x64efa28
                delta = slot-cie-pos
                assert code[:pos]+struct.pack("<i", delta)+code[pos+4:] == native
                assert struct.pack("<i", delta-4) != native[pos:pos+4]
                assert t.rel[slot] == 0x5cad7b0
                record.update(slot=hex(slot), pointee=hex(t.rel[slot]), symbol=sym.name)
            assert rows.setdefault(item["address"], record) == record
    assert len(rows) == 18 and {r["address"] for r in rows.values()} == {"0xca6ed8", "0x103d604"}
    return rows


def check(t, rounds, normal, original, resolved, proposals):
    val, jailed = [walk(t, path, a) for a, path in zip(ROOTS, (rounds, rounds), strict=True)]
    assert len(val["records"]) == 13 and len(jailed["records"]) == 9
    # The actual PLT import is independent of any inferred cleanup name.
    slot = 0x64ee178
    assert t.read(0x63f0a50, 2) == b'\xff\x25' and visitors.rel(t, 0x63f0a52) == slot
    with open("artifacts/node/115/hl-node", "rb") as stream:
        elf = ELFFile(stream)
        sym = elf.get_section_by_name(".dynsym").get_symbol(6)
        assert sym.name == "_Unwind_Resume"
        assert struct.pack("<QQq", slot, 6 << 32 | 7, 0) in elf.get_section_by_name(".rela.plt").data()
    unique = {}
    for q in val["records"]+jailed["records"]:
        a = q['address']
        if a in unique:
            old = unique[a]
            assert old['source'] == q['source'] and old['unwind'] == q['unwind']
            assert [(f['offset'], f['destination']) for f in q['fields']] == [
                (f['offset'], f['destination']) for f in old['fields']]
        unique[a] = q
    assert len(unique) == 18
    assert not placements(val) and not placements(jailed)
    conflicts = placements(val, jailed)
    assert list(conflicts.values()) == [[["0x24398e0", 198, "0x2428250"],
                                        ["0x1d9de50", 309, "0x246e3a0"]]]
    # These are relocations against one defined symbol in one object.
    _, funcs, _ = profile["load"](rounds)
    owners, targets = [], []
    for address, field, expected in next(iter(conflicts.values())):
        obj, fn = funcs[unique[address]["symbol"]]
        owners.append(obj)
        (symbol,) = [sym for x, k, sym, add in fn[2] if (x, k, add) == (field, 4, -4)]
        assert symbol.name == next(iter(conflicts))
        assert symbol["st_info"]["bind"] == "STB_GLOBAL"
        assert symbol["st_other"]["visibility"] == "STV_HIDDEN"
        assert symbol["st_size"] == 139 and isinstance(symbol["st_shndx"], int)
        targets.append(symbol.entry)
        pc = int(address, 16)+field
        alternate = 0x246e3a0 if expected == "0x2428250" else 0x2428250
        assert t.read(pc, 4) != struct.pack("<i", alternate-pc-4)
    assert owners[0] is owners[1] and targets[0] == targets[1]
    symbols = {}
    for item in val["records"]+jailed["records"]:
        symbols.setdefault(item["symbol"], set()).add(item["address"])
    assert {k for k, values in symbols.items() if len(values)>1} == set(conflicts)
    assert all(r["qualified"] for r in unique.values())
    # Distinguish the 8-byte-shifted pair destructor and the alternate set drop.
    entry, pair, current = [unique[x] for x in ("0x24398e0", "0x24aaaa0", "0x1db3b50")]
    assert entry['length'] == pair['length'] == current['length'] == 216
    assert all(q['qualified'] for q in (entry, pair))
    assert '5Round' in pair['symbol'] and '5Round' not in entry['symbol']
    assert entry['symbol'].split('.llvm.')[0] == current['symbol']
    assert entry['fields'][3]['destination'] == '0x2428250' and pair['fields'][3]['destination'] == '0x246e3a0'
    assert bytes.fromhex(entry['source'])[13] == 16 and bytes.fromhex(pair['source'])[13] == 24
    assert not visitors.matches(bytes.fromhex(entry['source']), t.read(0x24aaaa0, 216), entry['fields'])
    # A twin fits the mask at the current-value site, but its placement differs.
    assert visitors.matches(bytes.fromhex(entry['source']), t.read(0x1db3b50, 216), entry['fields'])
    assert visitors.rel(t, 0x1db3b50+0xc6) == 0x246e3a0
    assert entry['target_sha256'] != current['target_sha256']
    one, two = (unique[x] for x in ('0x2428250', '0x246e3a0'))
    assert one['source'] == two['source'] and one['target_sha256'] != two['target_sha256']
    assert current['source'] == entry['source']
    assert current['fields'][3]['destination'] == '0x246e3a0'
    control = walk(t, original, 0x1d95f80)
    nine = walk(t, normal, 0x1d95f80)
    assert control["parent"] == nine["parent"] != val["parent"] == jailed["parent"]
    assert control["compiled_sites"] == nine["compiled_sites"]
    assert val["parent"] == "c4aab67ab6518a59cbf311fe253b9719e2b3245d453350db449550370fb2a406"
    assert control["parent"] == "e9f57eafdf472bbec40ac4019e5251b07a2d6f9a703ae861a6571a7f93ddda18"
    assert len(nine["records"]) == 13 and all(q["qualified"] for q in nine["records"])
    assert [(q["source"],q["address"]) for q in nine["records"]] == [
        (q["source"],q["address"]) for q in val["records"]]
    assert {r["address"] for r in control["records"] if not r["qualified"]} == {"0x1db3b50"}
    current, = [r for r in control["records"] if r["address"] == "0x1db3b50"]
    # The inverted overflow predicate reverses tree and ring block order.
    op, orig = [v.instructions(bytes.fromhex(current[k]), 0) for k in ('source','target')]
    assert op[20].op_str == '0x2e' and orig[20].op_str == '0x21'
    assert op[0x16].mnemonic == orig[0x21].mnemonic == 'jae'
    assert op[0x16].op_str == orig[0x21].op_str == '0x37'
    assert op[0x2c].op_str == orig[0x1f].op_str == '0x37'
    assert op[0x32].mnemonic == orig[0x1a].mnemonic == 'call'
    assert op[0x26].bytes[:2] == orig[0x31].bytes[:2] == b'\xff\x15'
    assert v.destination(orig[0x1a])+0x1db3b50 == 0x246e590
    assert v.destination(orig[0x31])+0x1db3b50 == 0x64df4a0
    # Compare the suffix using the actual fields, never the mismatched prefix.
    assert all(x == y or any(f['offset'] <= i < f['offset']+4 for f in current['fields'])
               for i, (x,y) in enumerate(zip(bytes.fromhex(current['source']),
                                             bytes.fromhex(current['target']))) if i >= 0x37)
    ok = [q for q in unique.values() if q['qualified']]
    totals = {k: sum(q[k] for q in ok) for k in ('length', 'raw_equal', 'nonfield')}
    totals.update(distinct_sources=len({r["source"] for r in ok}), fields=len([f for r in ok for f in r['fields']]),
                  cfi=sum(len(q['unwind']['cfi'])//2 for q in ok),
                  lsda=sum(len(q['unwind']['table'])//2 for q in ok))
    def consistent(folder, padded):
        paths = [walk(t, folder, root, eleven=padded) for root in ROOTS]
        seen = {}
        for path, control_path in zip(paths, (val, jailed), strict=True):
            assert path["parent"] == control_path["parent"]
            assert path["compiled_sites"] == control_path["compiled_sites"]
            assert {q["address"] for q in path["records"]} == {q["address"] for q in control_path["records"]}
            for item in path["records"]:
                address = item["address"]
                previous = unique[address]
                assert item["qualified"] and item["source"] == previous["source"]
                assert all(item["unwind"][k] == v for k, v in previous["unwind"].items())
                assert [(f["offset"], f["destination"]) for f in item["fields"]] == [
                    (f["offset"], f["destination"]) for f in previous["fields"]]
                assert seen.setdefault(item["symbol"], address) == address
        assert not placements(*paths)
        assert len(set(seen.values())) == 18
        return paths

    paths = consistent(resolved, True)
    exact = consistent(proposals, False)
    for path in exact:
        for item in path["records"]:
            assert item["unwind"] == unique[item["address"]]["unwind"]
            if item["address"] == "0x1d9de50":
                field, = [f for f in item["fields"] if f["offset"] == 0x135]
                assert "7CSigner" in field["symbol"] and "8BTreeMap" in field["symbol"]
                assert field["destination"] == "0x246e3a0"
    cies = check_cies(t, proposals, exact)
    return dict(cies=cies, proposals=exact, eleven_unit=paths, nine_unit_no_rounds=nine, target_sha256=state.SHA, validators=val, signers=jailed,
                four_unit_control=control, conflicting_symbol_placements=conflicts, totals=totals)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("requires assertions")
    p = argparse.ArgumentParser()
    p.add_argument('paths', nargs=10, type=Path)
    p.add_argument('--write', action='store_true')
    a = p.parse_args()
    t = state.Target()
    doc = check(t, *a.paths[:5])
    assert doc == check(t, *a.paths[5:])
    data = (json.dumps(doc, sort_keys=True, indent=1)+'\n').encode()
    file = HERE/"records.json"
    if a.write:
        file.write_bytes(data)
    assert file.read_bytes() == data
    print("node #115 Linux x86-64", state.SHA)
    print("records.json", sha(data))
    print("18/18 FDEs agree outside fields", doc['totals'])
    print("Nine units, cross-root conflict at 0x24398e0+0xc6 and 0x1d9de50+0x135")
    print("Eleven units, consistent callee placements. Extra four CFI bytes at 0x2483b90.")
    print("With proposal iteration, consistent callee placements and exact CFI and LSDA bytes.")
    print("18 FDE to CIE references checked, personality slot 0x64efa28 to 0x5cad7b0.")
    print("Four-unit validator control fails at 0x1db3b50. Field, placement, type and boundary controls passed.")
