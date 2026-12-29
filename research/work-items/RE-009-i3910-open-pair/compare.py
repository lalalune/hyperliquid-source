"""RE-009 #3910. Pin both complete functions, compare Rust objects and verify child roles."""
import importlib.util
import json
import struct
import sys
from collections import Counter
from pathlib import Path

from elftools.elf.elffile import ELFFile
from verify import HEIGHT, TX, STORES, WRITER, LOOKUP, ENCODER, IMPORTS, SLOTS, SHA256

# Reuse the static FDE, ELF and RELA readers in the existing archive work.
spec = importlib.util.spec_from_file_location(
    "scan", "research/work-items/RE-009-i3910-checkpoint-rayon/census.py")
scan = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan)
from check import SHA, sha, word
from visitor import function, read

FORWARD = 0x5B57860
SITES = {HEIGHT: 0x5B57909, TX: 0x5B57973}
FRAMES = {HEIGHT: 0x1376924, TX: 0x1376978}
LSDAS = {HEIGHT: 0x3CD85C, TX: 0x3CD8B4}
scan.SIZE.update({start: end - start for start, end in STORES.items()})
scan.SIZE.update({FORWARD: 406, 0x5B57740: 274, 0x5B3DF10: 406})
SLOT_NAMES = {
    0x64E7390: "rocksdb_writebatch_create", 0x64E7398: "rocksdb_writebatch_put",
    0x64E6F80: "rocksdb_writebatch_destroy", 0x64E0990: "Utc::now",
    0x64DF480: "malloc", 0x64DF498: "handle_error", 0x64DF4A0: "sdallocx",
    0x64DF508: "memcpy", 0x64DFB50: "memcmp",
}

def decode(body, start):
    ins = list(scan.md.disasm(body, start))
    assert sum(i.size for i in ins) == len(body)
    return ins

def instructions(rows):
    return {hex(i.address): [i.bytes.hex(), (i.mnemonic + " " + i.op_str).rstrip()] for i in rows}

def direct(i):
    assert i.bytes[0] == 0xE8 and i.size == 5
    return i.address + 5 + word(i.bytes, 1)

def role(sym):
    patterns = {
        "Timespec3now": "clock", "14or_insert_with": "entry",
        "6concat17h": "concat", "Utc3now": "Utc::now", "7archive4emit": "journal",
        "write_uint17h": "write_uint", "9serialize17h": "pair",
        "7archive7discard": "io_drop", "DBCommon": "DB::write",
        "67drop_in_place": "vecs_drop", "raw_vec12handle_error": "handle_error",
    }
    if sym in SLOT_NAMES.values() or sym == "_Unwind_Resume":
        return sym
    label, = [name for tag, name in patterns.items() if tag in sym]
    return label

def lsda(data):
    # LPStart and TType omitted, uleb128 call-site table. Decode four fields per row.
    assert data[:3] == b"\xff\xff\x01" and data[3] < 128
    end = 4 + data[3]
    assert end <= len(data)
    at = 4
    result = []
    while at < end:
        row = []
        for _ in range(4):
            value, shift = 0, 0
            while at < end:
                b = data[at]
                at += 1
                value |= (b & 127) << shift
                if b < 128:
                    break
                shift += 7
            else:
                raise ValueError("short ULEB")
            row.append(value)
        assert row[3] == 0
        result.append(row)
    return result

def native(entry):
    fde, body = scan.target(entry)
    va = scan.frames[entry]
    assert va == FRAMES[entry] and fde[16] == 4
    landing = va + 17 + word(fde, 17)
    assert landing == LSDAS[entry]
    table = read(landing, 87)
    assert table[:4] == b"\xff\xff\x01\x53"
    labels = {
        0x5C842E0: "clock", LOOKUP[entry]: "entry", 0x5B3DF10: "concat",
        WRITER[entry]: "journal", ENCODER[entry]: "pair" if entry == TX else "write_uint",
        0x57E1970: "io_drop", 0x58287C0: "DB::write", 0x57D8780: "vecs_drop",
        0x63F0A50: "_Unwind_Resume",
    }
    assert scan.resume == 0x63F0A50
    ins = decode(body, entry)
    incoming, = [i for i in decode(scan.target(FORWARD)[1], FORWARD)
                 if i.bytes[0] == 0xE8 and direct(i) == entry]
    assert incoming.address == SITES[entry]
    refs = []
    compared = None
    calls = []
    for i in ins:
        if i.bytes[0] == 0xE8:
            to = direct(i)
            label = labels[to]
            refs.append([hex(i.address), label, hex(to)])
            calls.append(to)
        elif "rip" in i.op_str:
            slot = i.address + i.size + word(i.bytes, i.size - 4)
            label = SLOT_NAMES[slot]
            binding = scan.dyn[slot]
            if slot in IMPORTS:
                assert binding == ("glob", IMPORTS[slot])
            elif slot == 0x64DF498:
                assert binding == ("relative", 0x141E264)
            else:
                assert binding == ("relative", SLOTS[slot][0])
            refs.append([hex(i.address), label, hex(slot), binding])
            if label == "memcmp":
                assert i.mnemonic == "mov"
                compared = i.op_str.split(",")[0]
        elif i.mnemonic == "call":
            assert i.op_str == compared
            memcmp_call = hex(i.address)
    encoder_drop = [ENCODER[entry], 0x57E1970, ENCODER[entry]] if entry == HEIGHT else [
        ENCODER[entry], ENCODER[entry], 0x57E1970]
    assert calls == [0x5C842E0, LOOKUP[entry], 0x5B3DF10, 0x5B3DF10, WRITER[entry],
                     *encoder_drop, 0x58287C0, 0x57D8780, 0x63F0A50, 0x63F0A50]
    return dict(start=hex(entry), end=hex(STORES[entry]), from_forward=instructions([incoming]),
                fde=hex(va), fde_hex=fde.hex(), lsda=hex(landing), call_table_hex=table.hex(),
                call_sites=lsda(table), body_hex=body.hex(), sha256=sha(body), length=len(body),
                instructions=len(ins), calls_and_rip=refs, memcmp_call=memcmp_call)

def stores(folder):
    result = {}
    for path in folder.glob("*.rcgu.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            for s in obj.get_section_by_name(".symtab").iter_symbols():
                if "7archive5store17h" not in s.name or s["st_info"]["type"] != "STT_FUNC":
                    continue
                section = obj.get_section(s["st_shndx"])
                assert s["st_value"] == 0 and s["st_size"] == section.data_size
                body, refs, fde, ls = function(folder, s.name)
                assert section.name == ".text." + s.name and section.data() == body
                assert word(fde, 12) == len(body) and fde[16] == 4
                ins = decode(body, 0)
                by_offset = {i.address + i.size - 4: i for i in ins}
                roles = []
                for off, (sym, kind, addend) in sorted(refs.items()):
                    i = by_offset[off]
                    assert body[off:off + 4] == bytes(4) and addend == -4
                    assert (kind == 4 and i.bytes[0] == 0xE8) or (kind == 9 and "rip" in i.op_str)
                    roles.append([off, role(sym), sym, kind, addend])
                tags = Counter(r[1] for r in roles)
                entry = TX if tags["pair"] else HEIGHT
                assert entry not in result
                result[entry] = dict(symbol=s.name, body_hex=body.hex(), length=len(body),
                                     instructions=len(ins), sha256=sha(body), fields=roles,
                                     fde_hex=fde.hex(), lsda_hex=ls.hex(), call_sites=lsda(ls))
    assert result.keys() == STORES.keys()
    return result

def pair_child(folder, stores):
    # Use the serializer symbol actually referenced twice by the rebuilt transaction store.
    symbols = {sym for _, label, sym, _, _ in stores[TX]["fields"] if label == "pair"}
    symbol, = symbols
    body, refs, fde, ls = function(folder, symbol)
    native_fde, target = scan.target(0x5B57740)
    assert len(body) == len(target) == 274 and not ls
    assert fde[12:] == native_fde[12:]
    edges = [
        ("write_map_len", 0x57CE100), ("write_array_len", 0x57CEBA0),
        ("blockNumber", 0x93E70C), ("write_str", 0x57CF860), ("write_uint", 0x57D00B0),
        ("index", 0x93E2A0), ("write_str", 0x57CF860), ("write_uint", 0x57D00B0),
    ]
    fields = []
    placed = bytearray(body)
    masked = set()
    height, = {sym for _, name, sym, _, _ in stores[HEIGHT]["fields"] if name == "write_uint"}
    for (off, (sym, kind, addend)), (label, dest) in zip(sorted(refs.items()), edges, strict=True):
        assert addend == -4 and body[off:off + 4] == bytes(4)
        if label in ("blockNumber", "index"):
            literal, aux = scan.lookup(folder, sym, False)
            assert kind == 2 and aux is None and literal == label.encode() == read(dest, len(label))
        else:
            assert kind == 4 and label + "17h" in sym and body[off-1] == 0xE8
            if label == "write_uint":
                assert sym == height
        struct.pack_into("<i", placed, off, dest - 0x5B57740 - off + addend)
        masked.update(range(off, off + 4))
        fields.append([off, label, sym, kind, addend, hex(dest)])
    assert len(masked) == 32 and placed == target
    for off in refs:
        bad = placed.copy()
        struct.pack_into("<i", bad, off, word(bad, off) + 1)
        assert bad != target
    return dict(symbol=symbol, fields=fields, raw_equal=sum(a == b for a, b in zip(body, target)),
                body_hex=body.hex(), sha256=sha(body), at="0x5b57740", target_sha256=sha(target),
                placed_equal=len(target))

def concat_child(folder, stores):
    symbol, = {sym for store in stores.values()
               for _, label, sym, _, _ in store["fields"] if label == "concat"}
    body, refs, fde, ls = function(folder, symbol)
    address = 0x5B3DF10
    tf, target = scan.target(address)
    assert len(body) == len(target) == 406
    assert fde[12:17] == tf[12:17] and fde[21:] == tf[21:]
    assert read(scan.frames[address] + 17 + word(tf, 17), len(ls)) == ls and len(ls) == 24
    edges = [
        ("handle_error", 9, 0x64DF498), ("malloc", 9, 0x64DF480),
        ("do_reserve_and_handle", 4, 0x5963A10), ("memcpy", 9, 0x64DF508),
        ("location", 2, 0x64BCAE8), ("panic_const_add_overflow", 9, 0x64DF520),
        ("handle_error", 9, 0x64DF498), ("sdallocx", 9, 0x64DF4A0),
        ("_Unwind_Resume", 4, 0x63F0A50),
    ]
    fields, placed = [], bytearray(body)
    for (off, (sym, kind, addend)), (label, expected, dest) in zip(sorted(refs.items()), edges, strict=True):
        assert kind == expected and addend == -4 and body[off:off+4] == bytes(4)
        if label == "location":
            location, path = scan.lookup(folder, sym, False)
            assert scan.dyn[dest] == ("relative", 0x43DAE7)
            assert read(dest, 24) == location and read(0x43DAE7, len(path)) == path
            assert path.endswith(b"/core/src/iter/traits/accum.rs")
            assert location[8:] == struct.pack("<QII", len(path), 204, 1)
        else:
            assert label in sym
        if label == "panic_const_add_overflow":
            assert scan.dyn[dest] == ("relative", 0x1681DA0)
        struct.pack_into("<i", placed, off, dest - address - off + addend)
        fields.append([off, label, sym, kind, addend, hex(dest)])
    assert placed == target
    for off in refs:
        bad = placed.copy()
        struct.pack_into("<i", bad, off, word(bad, off) + 1)
        assert bad != target
    return dict(symbol=symbol, fields=fields, raw_equal=sum(a == b for a, b in zip(body, target)),
                body_hex=body.hex(), sha256=sha(body), at=hex(address), target_sha256=sha(target),
                placed_equal=len(target), fde_hex=fde.hex(), lsda_hex=ls.hex(),
                location_hex=location.hex(), location_path=path.decode())

def main(out):
    assert SHA == SHA256
    for slot, (va, _) in SLOTS.items():
        assert scan.dyn[slot] == ("relative", va)
    for slot, symbol in IMPORTS.items():
        assert scan.dyn[slot] == ("glob", symbol)
    a, b = (stores(out / label) for label in ("a", "b"))
    assert a == b
    child = pair_child(out / "a", a)
    assert child == pair_child(out / "b", b)
    concat = concat_child(out / "a", a)
    assert concat == concat_child(out / "b", b)
    print("Sibling Rust compilations agree on both store bodies, fields, frames and transaction writer")
    report = {"target_sha256": SHA, "transaction_encoder": child, "concat": concat, "stores": []}
    listing = []
    for entry in STORES:
        t, r = native(entry), a[entry]
        target = bytes.fromhex(t["body_hex"])
        source = bytes.fromhex(r["body_hex"])
        expected_roles = Counter(row[1] for row in t["calls_and_rip"])
        actual_roles = Counter(row[1] for row in r["fields"])
        missing = Counter(sdallocx=1) if entry == HEIGHT else Counter()
        assert expected_roles == actual_roles + missing, (expected_roles - actual_roles, actual_roles - expected_roles)
        # No displaced or shifted body comparison is accepted.
        assert len(source) != len(target)
        mismatches = [i for i, (x, y) in enumerate(zip(target, source)) if x != y]
        raw = min(len(target), len(source)) - len(mismatches)
        for title, data, base in (("target", target, entry), ("rust", source, 0)):
            listing.append(f"{entry:#x} {title}")
            for site, (encoding, text) in instructions(decode(data, base)).items():
                listing.append(f"{site} {encoding} {text}")
        report["stores"].append(dict(target=t, rust=r, common_offset_raw_equal=raw,
                                     first_difference=mismatches[0], normalization=None, fewer_roles=missing))
        print(f"{entry:#x} FDE {len(target)} B, Rust {len(source)} B, equal at {raw} common offsets, "
              f"first difference +{mismatches[0]:#x}, full match false, no mask")
        print(len(r["fields"]), "RELA fields, fewer role occurrences", dict(missing), "no placement claim")
    print(f"Existing transaction encoder {child['at']}: {child['raw_equal']}/274 raw, 274/274 after "
          "six call and two checked name placements, eight redirects rejected")
    print(f"Existing concat {concat['at']}: {concat['raw_equal']}/406 raw, 406/406 after "
          "nine placements, nine redirects rejected")
    (out / "records.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out / "disasm.txt").write_text("\n".join(listing) + "\n", encoding="utf-8")

if __name__ == "__main__":
    main(Path(sys.argv[1]))
