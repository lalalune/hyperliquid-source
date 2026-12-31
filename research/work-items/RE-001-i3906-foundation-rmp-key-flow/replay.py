"""RE-001 #3906. Compare two full reader symbols and trace their successful key copies."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parents[2] / "tools")]
import unwind_compare_115 as unwind
from rmp_key_flow import check, decode, trace

# VA, symbol length, key name, value candidate, first PC after key call,
# value call, growth call, unequal byte count outside relocations.
READERS = (
    (0x5970900, 1268, "CValidator", "PublisherVisorVersionReport", 0x192, 0x22E, 0x302, 21),
    (0x5973D20, 1349, "User", "EvmUserState", 0x1A4, 0x241, 0x353, 19),
)


def frame(record):
    return json.loads(json.dumps({k: record[k] for k in (*unwind.FIELDS, "sites", "filters")},
                                 default=bytes.hex))


def extract(build):
    records = {}
    for path in sorted(build.glob("*.rcgu.o")):
        obj = unwind.Object(path.read_bytes())
        for names, sec, start, n in obj.functions():
            for va, length, key, value, *_ in READERS:
                if not any(all(word in name for word in ("visit_map", "L1Map", key, value))
                           for name in names):
                    continue
                check(n == length and hex(va) not in records, "symbol count or size")
                body, spans = obj.body(sec, start, n)
                fields = []
                for pos, (kind, sym, add) in sorted(obj.relocations(sec).items()):
                    if not start <= pos < start + n:
                        continue
                    check(kind in (2, 4, 9) and add == -4, "relocation type or addend")
                    field = {"offset": pos - start, "kind": kind, "symbol": obj.symbol(sym)}
                    if kind == 2:
                        _, _, section, at, size = obj.syms[sym]
                        field["text"] = obj.section(section)[at:at + size].decode("ascii")
                    fields.append(field)
                check(tuple((f["offset"], 4) for f in fields) == spans, "field widths")
                records[hex(va)] = dict(symbols=names, code=body.hex(), fields=fields,
                                        unwind=frame(obj.frame(sec, start)))
    check(set(records) == {hex(r[0]) for r in READERS}, "missing reader")
    return records


def compare(image, spec, record):
    va, n, key, value, entry, decode_value, grow, expected = spec
    check(any(all(w in name for w in ("visit_map", "L1Map", key, value))
              for name in record["symbols"]), "wrong reader")
    target = image.body(va, n)
    body = bytes.fromhex(record["code"])
    check(len(body) == len(target) == n, "code extent")
    check(record["unwind"] == frame(image.frame(va)) and record["unwind"]["range"] == n,
          "unwind record")
    left, right = decode(body), decode(target)
    for code in (left, right):
        check(trace(code, entry, False) == [decode_value], "spare-capacity path")
        check(trace(code, entry, True) == [decode_value, grow], "grow path")
    fields = record["fields"]
    check([f["kind"] for f in fields] == [9, 9, 2, 4, 4, 9, 4, 9, 2, 4, 9, 4],
          "relocation sequence")
    ends = [i.address + i.size for i in left.values()
            if i.mnemonic in ("call", "lea") and ("rip" in i.op_str or i.mnemonic == "call")]
    check(ends == [f["offset"] + 4 for f in fields], "relocation coverage")
    destinations, excluded = [], set()
    for f, end in zip(fields, ends, strict=True):
        off = end - 4
        check(body[off:end] == bytes(4), "nonzero object field")
        dest = va + end + int.from_bytes(target[off:end], "little", signed=True)
        excluded.update(range(off, end))
        item = [hex(off), hex(dest)]
        if f["kind"] == 2:
            text = key if end == entry - 5 else "duplicate key"
            p = image._offset(".rodata", dest)
            check(f["text"] == text and image.data[p:p+len(text)] == text.encode(), "literal")
            item.append(text)
        elif f["kind"] == 9:
            item.append(image.slots[dest])
        destinations.append(item)
    check(destinations[3][1] == "0x479cce0", "key decoder")
    diff = [i for i in range(n) if body[i] != target[i] and i not in excluded]
    check(len(diff) == expected, "residual count")
    changed = []
    for a, b in zip(left.values(), right.values(), strict=True):
        if any(i in excluded for i in range(a.address, a.address + a.size)):
            check(a.address == b.address and a.bytes[:-4] == b.bytes[:-4], "call or lea prefix")
        elif a.bytes != b.bytes:
            check(a.mnemonic == b.mnemonic and a.mnemonic in ("mov", "movzx"), "non-copy change")
            changed.append([hex(a.address), a.mnemonic, a.op_str, hex(b.address), b.op_str])
    check(len(changed) == 12, "copy count")
    return dict(destinations=destinations, differing_offsets=diff, copies=changed)


def replay(image, records):
    return {hex(r[0]): compare(image, r, records[hex(r[0])]) for r in READERS}


def main():
    saved = json.loads((HERE / "objects.json").read_text())
    if len(sys.argv) == 2:
        check(extract(Path(sys.argv[1])) == saved, "recompiled evidence differs")
        print("Fresh compiler records match the export.", flush=True)
    print("Node #115", unwind.SHA256, flush=True)
    delta = replay(unwind.load_target(), saved)
    check(delta == json.loads((HERE / "differences.json").read_text()), "difference ledger")
    for va, result in delta.items():
        print(va, "unwind equal, key bytes 0..19 preserved with and without growth,",
              len(result["differing_offsets"]), "non-relocation bytes differ", flush=True)
    print("Neither body is an exact code match.", flush=True)


if __name__ == "__main__":
    main()
