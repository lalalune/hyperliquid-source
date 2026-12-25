"""Support comparisons only. Rebuild two concrete L1Map readers and follow their object edges."""
from collections import defaultdict
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile
from check import I, R, U, frames, OBJ, base, operands, Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise RuntimeError("assertions required")


def load(folder):
    found = defaultdict(list)
    for path in sorted(folder.glob("*.rcgu.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            for n, b, ops in R.read_object(path)[0]:
                found[n].append((b, ops, path))
    return found


# Object field offset, compiled symbol fragment, expected destination. Offsets point
# to the four-byte displacement, one byte beyond the E8.
edges = {
    0x3c8fa20: [(242, "visit_seq", 0x3771e30), (563, "visit_map", 0x374dff0)],
    0x3c939b0: [(242, "visit_seq", 0x376e4b0), (563, "visit_map", 0x375c670)],
    0x3771e30: [(142, "next_element_seed", 0x3f63af0), (347, "from_unique_rows", 0x3cc3040)],
    0x374dff0: [(437, "from_unique_rows", 0x3cc3040), (139, "next_key_seed", 0x3f485a0)],
    0x376e4b0: [(185, "next_element_seed", 0x3f4da10), (471, "from_unique_rows", 0x3cbb6f0)],
    0x375c670: [(329, "from_unique_rows", 0x3cbb6f0), (161, "next_key_seed", 0x3f485a0),
                (206, "next_value_seed", 0x3f4be20)],
}


def trace(symbols):
    names = {0x3c8fa20: "hint", 0x3c939b0: "value"}
    for a, targets in edges.items():
        (b, ops, _), = symbols[names[a]]
        for off, role, dst in targets:
            (v,) = [v for q, (k, v) in ops if q["offset"] == off and q["kind"] == 4 and k == "symbol"]
            assert role in v and b[off-1] == I.body(a)[off-1] == 0xe8
            assert I.operand(a, off) == dst and names.setdefault(dst, v) == v
    assert len(names) == len(set(names.values())) == 12
    return names


def cross_check(symbols, names):
    # Keep resolution by exact name. The 206-byte helper is used by the pair
    # seeds, while both reader entries use the 170-byte definition.
    def callee(a, off):
        (_, ops, _), = symbols[names[a]]
        (name,) = [v for q, (k, v) in ops if q["offset"] == off and q["kind"] == 4 and k == "symbol"]
        return name

    root = callee(0x3c8fa20, 354)
    peer = callee(0x3f63af0, 703)
    assert root == callee(0x3c939b0, 354) and peer == callee(0x3f4da10, 747)
    assert root != peer and R.short(root) == R.short(peer) and "repr_bitpacked" in root
    (other, _, _), = symbols[root]
    (body, ops, path), = symbols[peer]
    assert (len(other), len(body)) == (170, 206)
    assert I.operand(0x3c8fa20, 354) == I.operand(0x3c939b0, 354) == 0x3d09c10
    assert I.operand(0x3f63af0, 703) == I.operand(0x3f4da10, 747) == 0x3f38b20
    (_, raw, _, cie, cfi, lsda), = [r for r in U.object_frames(OBJ.Object(path.read_bytes()), {206}) if r[0] == peer]
    assert body == raw and len(ops) == 5
    assert [f["offset"] for f, _ in ops] == [104, 131, 178, 194, 202]
    for a in (0x3f38b20, 0x3d09c10):
        assert U.compare(frames.get(a), frames.read, cie, cfi, lsda) == 0
        linked = bytearray(body)
        for q, (k, v) in ops:
            o = q["offset"]
            assert q["width"] == 4 and q["addend"] == -4 and k == "symbol" and body[o:o+4] == bytes(4)
            kind, symbol, dst = (4, "_Unwind_Resume", 0x63f0a50) if o == 202 else (9, "_rjem_sdallocx", 0x64df4a0)
            assert (q["kind"], v) == (kind, symbol) and I.operand(0x3f38b20, o) == dst
            linked[o:o+4] = (dst - 4 - a - o).to_bytes(4, "little", signed=True)
        assert linked == I.body(a)
        for q, _ in ops:
            wrong = linked.copy()
            wrong[q["offset"]] ^= 1
            assert wrong != I.body(a)
        print("peer placement", hex(a), R.digest(body), R.digest(linked), "five corruptions rejected")
    assert I.body(0x3f38b20) != I.body(0x3d09c10)
    for a, packet, off in [(0x3ef1a90, "json-reader-error-copies-link", 1126),
                           (0x3ef3450, "json-reader-error-copies-link", 1228),
                           (0x5c56b60, "serde-json-reserve-link", 1470)]:
        src = Path("research/work-items") / ("RE-002-node115-" + packet) / "linked-code.bin"
        t = I.body(a)
        assert src.read_bytes()[off:off+len(t)] == t
        print("separate linked comparison", hex(a), src, off, len(t), R.digest(t))


def main(folder, control, keep, io):
    print("Linux x86-64 #115", R.SHA)
    symbols = load(folder)
    names = trace(symbols)
    dis = Cs(CS_ARCH_X86, CS_MODE_64)
    dis.detail = True
    with R.NODE.open("rb") as stream:
        elf = ELFFile(stream)
        imports = {r["r_offset"]: elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
                   for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 6}
    helpers = defaultdict(set)
    seen = {}
    sizes = raw = fixed = 0
    for a, name in sorted(names.items()):
        (b, ops, path), = symbols[name]
        target = I.body(a)
        fr = frames.get(a)
        assert len(b) == len(target) == fr["size"]
        (_, obj, _, cie, cfi, lsda), = [row for row in U.object_frames(OBJ.Object(path.read_bytes()), {len(b)})
                                       if row[0] == name]
        assert b == obj and U.compare(fr, frames.read, cie, cfi, lsda) == 0
        fields = [q for q, _ in ops]
        m = R.compare(b, target, fields)
        assert m["relocation_qualified"] and b != target
        assert not R.compare(bytes([b[0]^1])+b[1:], target, fields)["relocation_qualified"]
        assert not R.compare(b, target, fields[1:])["relocation_qualified"]
        sizes += len(b)
        raw += m["raw_equal_bytes"]
        fixed += m["equal_non_relocation_bytes"]
        print(hex(a), hex(I.ends[a]), name, "FDE", hex(fr["fde"]), "LSDA bytes", len(lsda or b""),
              "source", R.digest(b), "target", R.digest(target), "raw", m["raw_equal_bytes"],
              "fixed", m["equal_non_relocation_bytes"])
        valid = operands(dis, b) & operands(dis, target)
        data_offsets = [q["offset"] for q, (k, _) in ops if q["kind"] == 2 and k in ("data", "symbol")]
        data = base["data_refs"](folder, name, data_offsets) if data_offsets else {}
        for q, (k, v) in ops:
            off, kind = q["offset"], q["kind"]
            assert off in valid and q["addend"] == -4 and q["width"] == 4 and b[off:off+4] == bytes(4)
            d = I.operand(a, off)
            if str(off) in data:
                record, text, *loc = data[str(off)]
                assert I.at(d, len(record)//2).hex() == record
                if loc:
                    assert I.at(I.pointers[d], len(text)) == text.encode()
                    print(off, kind, hex(d), "location", text.split("/")[-1], *loc)
                else:
                    method = I.pointers[d+24]
                    is_seed = a in (0x3f63af0, 0x3f4da10)
                    assert method == (0x38db600 if is_seed else 0x36cce90) and len(record) == 64
                    expected = b"a tuple of size 2" if is_seed else b"a map or a sequence of tuples"
                    (x, refs, _), = symbols[text]
                    (field, ref), = refs
                    assert R.compare(x, I.body(method), [field])["relocation_qualified"]
                    assert field["offset"] == 14 and ref == ("bytes", expected.hex())
                    assert R.refers(I, method, 14, ref) and not R.refers(I, method, 14, ("bytes", b"a map\0".hex()))
                    print(off, kind, hex(d), "Expected", hex(method), hex(I.operand(method, 14)), bytes.fromhex(ref[1]))
            elif kind == 2:
                assert k in ("table", "bytes") and R.refers(I, a, off, (k, v))
                print(off, kind, hex(d), k, len(v) if k == "table" else bytes.fromhex(v))
            else:
                assert kind in (4, 9) and k == "symbol"
                if kind == 9:
                    if d in imports:
                        assert imports[d] == v
                        print(off, kind, hex(d), "import", v)
                        continue
                    dest = I.pointers[d]
                else:
                    dest = d
                assert dest in I.ends or (dest == 0x63f0a50 and v == "_Unwind_Resume")
                print(off, kind, hex(d), hex(dest), R.short(v))
                assert seen.setdefault((path, kind, v), d) == d
                if dest in I.ends and dest not in names:
                    # Prefer a definition in the calling CGU. Preserve ambiguous
                    # candidates explicitly when more than one remains.
                    choices = symbols.get(v, [])
                    local = [row for row in choices if row[2] == path]
                    candidates = set()
                    for x, refs, _ in local or choices:
                        t = I.body(dest)
                        ok = (len(x) == len(t) and R.compare(x, t, [f for f, _ in refs])["relocation_qualified"]
                              and all(R.refers(I, dest, f["offset"], r) is not False for f, r in refs))
                        candidates.add((len(x), R.digest(x), ok))
                    helpers[dest].add(tuple(sorted(candidates)))
    for addr, groups in sorted(helpers.items()):
        print("callee", hex(addr), len(I.body(addr)), R.digest(I.body(addr)), sorted(groups))
    assert len(helpers[0x448f7d0]) == 1
    ((hit,),) = helpers[0x448f7d0]
    assert hit[0] == 777 and hit[2]
    print("distinct", len(names), "bytes", sizes, "raw", raw, "fixed", fixed, "fields", (sizes-fixed)//4)
    cross_check(symbols, names)
    other = load(control)
    control_names = trace(other)
    for a in (0x3cc3040, 0x3cbb6f0):
        (x, _, _), = other[control_names[a]]
        assert len(x) == len(I.body(a)) + 2
        print("windows(2)", hex(a), len(x), len(I.body(a)), R.digest(x))
    only_keep = load(keep)
    assert trace(only_keep) == names
    for a, length in [(0x3f63af0, 891), (0x3f4da10, 915)]:
        (x, _, _), = only_keep[names[a]]
        assert len(x) == length
        print("keep only", hex(a), length, len(I.body(a)), R.digest(x))
    only_io = load(io)
    for a, length in [(0x3c8fa20, 1668), (0x3c939b0, 1686)]:
        (x, _, _), = only_io[names[a]]
        assert len(x) == length
        print("io_error_users only", hex(a), length, len(I.body(a)), R.digest(x))
    print("PASS fixed-byte and omitted-field controls on all twelve bodies, no new windows")


if __name__ == "__main__":
    main(*map(Path, sys.argv[1:]))
