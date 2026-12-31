"""Static RE-009 #3923 comparison. Read one rustc build and its reversed-trait control."""
import hashlib
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, "tools")
import unwind_compare_115 as u

if not __debug__:
    raise RuntimeError("run without -O")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Descriptor, visit, children, group, ordered distinct PC32 targets.
BRANCH = {
    "Ctr":      (0x64794c0, 0x3d2e000, 0x3d251d0, 0x41ae850, [0x6473ff8, 0x6479650]),
    "Activity": (0x6479650, 0x3b83280, 0x3b83200, 0x41ad3c0, [0x6473ff8, 0x6474178, 0x64741a0]),
    "Five":     (0x6474178, 0x3b83490, 0x3b83430, 0x41ad070, [0x6473ff8]),
    "Timed":    (0x64741a0, 0x4306a30, 0x41f7be0, 0x41ae280, [0x6482968, 0x6482708]),
}
GOT = {0x64df480: 0x6355830, 0x64df498: 0x141e264}
RELA = struct.Struct("<QQq")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(img, sec, va, n):
    s = img.secs[sec]
    assert s["address"] <= va <= s["address"] + s["size"] - n
    pos = s["offset"] + va - s["address"]
    return img.data[pos:pos+n]


def section(img, name):
    s = img.secs[name]
    return read(img, name, s["address"], s["size"])


def rip(img, field):
    return field + 4 + struct.unpack("<i", read(img, ".text", field, 4))[0]


def slots(img, base):
    rows = [r for r in RELA.iter_unpack(section(img, ".rela.dyn"))
            if base - 7 <= r[0] < base + 40]
    assert [(a-base, info) for a, info, _ in rows] == [(24, 8), (32, 8)]
    return rows


def pack(rows):
    return b"".join(RELA.pack(*r) for r in rows)


def flipped(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i+1:]


def coverage():
    registry = json.loads(Path("research/data-windows.json").read_bytes())
    assert registry["targets"]["node115"]["sha256"] == SHA
    count = 0
    for file in ["research/data-windows.json", *registry["shards"]]:
        for w in json.loads(Path(file).read_bytes())["data_windows"]:
            start = w["address"]
            assert all(start + w["size"] <= va or va + 40 <= start for va, *_ in BRANCH.values())
            count += 1
    return count


def probe(folder):
    file, = folder.glob("ctr.ctr.*-cgu.0.rcgu.o")
    o = u.Object(file.read_bytes())
    linked = u.Image((folder / "ctr").read_bytes())
    names = {n: idx for ns, idx, off, size in o.functions() for n in ns
             if off == 0 and size == o.sh[idx][5]}
    return o, linked, names


def table(build, ty):
    o, linked, names = build
    methods = []
    for suffix in ("5visit", "8children"):
        name, = [n for n in names if f"ctr..{ty}$u20$as$u20$ctr..Visit$GT${suffix}17h" in n]
        methods.append(name)
    addresses = [linked.symbols[m] for m in methods]
    pair = [(va, a) for va, k, a in RELA.iter_unpack(section(linked, ".rela.dyn"))
            if k == 8 and a in addresses]
    assert len(pair) == 2
    base = pair[0][0] - 24
    rows = slots(linked, base)
    matches = []
    for i in o.rela:
        if o.section_name(i).startswith(".data.rel.ro.") and o.sh[i][5] == 40:
            rels = [(p, k, o.symbol(s), a) for p, (k, s, a) in o.relocations(i).items()]
            if {r[2] for r in rels} == set(methods):
                matches.append((i, rels))
    (idx, rels), = matches
    assert rels == [(va-base, 1, methods[addresses.index(a)], 0) for va, _, a in rows]
    raw = read(linked, ".data.rel.ro", base, 40)
    assert o.section(idx) == raw and o.sh[idx][8] == 8
    return idx, base, raw, methods, rows


def compare_table(ty, build, negative, node):
    dest, visit, ctor, *_ = BRANCH[ty]
    idx, base, raw, methods, rows = table(build, ty)
    target = read(node, ".data.rel.ro", dest, 40)
    expected = pack(slots(node, dest))
    assert target == raw and len(raw) == 40

    def place(probe_build, start, symbols, entries):
        bindings = dict(zip((probe_build[1].symbols[m] for m in symbols), (visit, ctor)))
        return pack([(dest + p-start, info, bindings[a]) for p, info, a in entries])

    placed = place(build, base, methods, rows)
    assert placed == expected
    _, nb, nr, nm, negative_rows = table(negative, ty)
    wrong = place(negative, nb, nm, negative_rows)
    assert nr == target and wrong != expected
    assert [x[2] for x in RELA.iter_unpack(wrong)] == [ctor, visit]
    # Exercise address translation on corrupt source RELA, not just final bytes.
    def accepts(record):
        if len(record) != 88 or record[:40] != target:
            return False
        entries = list(RELA.iter_unpack(record[40:]))
        if any(p not in (base+24, base+32) or k != 8 for p, k, _ in entries):
            return False
        try:
            return place(build, base, methods, entries) == expected
        except KeyError:
            return False

    original = raw + pack(rows)
    assert accepts(original)
    assert not any(accepts(flipped(original, i)) for i in range(len(original)))
    assert not accepts(raw[:-1]+pack(rows)) and not accepts(original+bytes(1))
    print(f"{ty}: {dest:#x} -> {visit:#x}, {ctor:#x} | reversed raw pass, bindings rejected",
          file=sys.stderr)
    return dict(type=ty, object_section=build[0].section_name(idx), object_symbols=methods,
                pie=hex(base), target=hex(dest), object_hex=raw.hex(), target_hex=target.hex(),
                pie_rela=pack(rows).hex(), target_rela=expected.hex(), placed_rela=placed.hex(),
                reversed_pie=hex(nb), reversed_hex=nr.hex(), reversed_rela=pack(negative_rows).hex(),
                reversed_placed=wrong.hex())


def method(build, node, registry, symbol, va, dests, children):
    o, pie, names = build
    i, addr = names[symbol], pie.symbols[symbol]
    body = o.section(i)
    orig = node.body(va, len(body))
    linked = pie.body(addr, len(body))
    w = registry[va]
    assert w["end"] == va + len(body) and w["target_body_sha256"] == sha(orig)
    frame, other = node.frame(va), pie.frame(addr)
    assert frame["range"] == len(body) and not u.differences(o.frame(i, 0), frame)
    assert not u.differences(other, frame)
    fde = node._record_bytes(frame["fde"])
    placed = bytearray(pie._record_bytes(other["fde"]))
    struct.pack_into("<Ii", placed, 4, frame["fde"]+4-frame["cie_va"], va-frame["fde"]-8)
    lsda = frame["lsda"] or b""
    if lsda:
        assert not frame["types"] and placed[16] == 4
        assert read(node, ".gcc_except_table", frame["lsda_va"], len(lsda)) == lsda
        struct.pack_into("<i", placed, 17, frame["lsda_va"]-frame["fde"]-17)
    assert placed == fde
    fields, patched, rebuilt = [], bytearray(body), bytearray(body)
    rels = o.relocations(i)
    assert len(rels) == len(dests)
    for (p, (kind, sym, add)), dst in zip(rels.items(), dests):
        name = o.symbol(sym)
        source = rip(pie, addr+p)
        assert add == -4 and rip(node, va+p) == dst
        if kind == 2:
            j = o.syms[sym][2]
            assert o.section_name(j).startswith(".data.rel.ro.") and o.sh[j][5] == 40
            assert read(pie, ".data.rel.ro", source, 40) == o.section(j)
            assert o.section(j) == read(node, ".data.rel.ro", dst, 40)
            if dst in children:
                assert (j, source) == children[dst]
        elif kind == 9:
            assert dst in GOT and node.slots[dst] == hex(GOT[dst])
            assert (name == "malloc" if dst == 0x64df480 else name.endswith("handle_error"))
        else:
            assert kind == 4
            if dst == 0x41c70d0:
                assert "drop_in_place" in name and "Option" in name
            elif dst == 0x63f0a50:
                assert name == "_Unwind_Resume"
            else:
                assert "3ctr5group" in name and pie.symbols[name] == source
        struct.pack_into("<i", patched, p, dst+add-va-p)
        struct.pack_into("<i", rebuilt, p, source+add-addr-p)
        fields.append([p, kind, add, name, hex(source), hex(dst)])
    assert patched == orig and rebuilt == linked
    if lsda:
        pads = [(s, n, h, a) for s, n, h, a in frame["sites"] if h]
        drops = [p for p, *_, d in fields if d == "0x41c70d0"]
        assert len(pads) == len(drops) and len({h for _, _, h, _ in pads}) == len(pads)
        for (s, n, h, a), p in zip(pads, drops):
            assert (s+4, n, a) == (p, 8, 0) and orig[s+3] == 0xe8 and h < len(orig)
            # register-indirect constructor call ends at the protected range
            assert orig[s-3] == 0xff and orig[s-2] & 0xf8 == 0x50 and orig[s-1] == 0x20
    diff = [p for p, (x, y) in enumerate(zip(body, orig)) if x != y]
    return dict(symbol=symbol, registry=w["id"], start=hex(va), end=hex(w["end"]), pie=hex(addr),
                object_hex=body.hex(), target_hex=orig.hex(), raw_diff=diff, fields=fields,
                fde=hex(frame["fde"]), cie=hex(frame["cie_va"]), target_fde=fde.hex(),
                pie_fde=pie._record_bytes(other["fde"]).hex(), lsda_va=frame["lsda_va"],
                lsda=lsda.hex(), sites=frame["sites"])


def main():
    root = Path(sys.argv[1])
    data = Path(u.TARGET).read_bytes()
    assert sha(data) == SHA
    node = u.Image(data, u.TARGET_NAMES)
    registry = {x["start"]: x for x in json.loads(Path("research/byte-windows/fp-abci.json")
                .read_bytes())["windows"] if x["component"] == "abci"}
    print(f"No overlaps in {coverage()} data windows", file=sys.stderr)
    build, control = probe(root/"first"), probe(root/"reversed")
    o, pie, names = build
    tables = [compare_table(t, build, control, node) for t in BRANCH]
    children = {BRANCH[t][0]: table(build, t)[:2] for t in BRANCH}
    # Capture #10 and the probe's independent conversion to a trait object.
    root_name, = [n for n in names if "3ctr4root17h" in n]
    (p, (k, s, a)), = o.relocations(names[root_name]).items()
    assert (k, a) == (2, -4) and children[0x64794c0] == (o.syms[s][2], rip(pie, pie.symbols[root_name]+p))
    caller = node.body(0x3d2a0ea, 27)
    assert node.fdes[0x3d2a000]["end"] == 0x3d2a522
    assert caller[:15].hex() == "488b475048898424b0000000488d05" and rip(node, 0x3d2a0f9) == 0x64794c0
    results = []
    for ty, (_, visit, ctor, group, edges) in BRANCH.items():
        _, _, _, (v, c), _ = table(build, ty)
        g = o.symbol(list(o.relocations(names[v]).values())[-1][1])
        arity = {"Ctr": 8, "Activity": 9, "Five": 5, "Timed": 2}[ty]
        for name, va, dst in [(v, visit, edges+[group]), (c, ctor, list(GOT)),
                              (g, group, [0x41c70d0]*arity+[0x63f0a50])]:
            results.append(method(build, node, registry, name, va, dst, children))
    total = sum(len(r["object_hex"])//2 for r in results)
    fields = sum(len(r["fields"]) for r in results)
    summary = dict(tables=len(tables), raw_relro=len(tables)*40, placed_relative=2*len(tables),
                   reversed_rejected=len(tables), boundary_rejections=len(tables)*2,
                   mutations=88*len(tables), methods_and_groups=len(results), text_bytes=total, fields=fields,
                   raw_text=total-sum(len(r["raw_diff"]) for r in results), fixed=total-4*fields,
                   placed_fde_bytes=sum(len(r["target_fde"])//2 for r in results),
                   cleanup_sites=sum(bool(x[2]) for r in results for x in r["sites"] or []),
                   raw_lsda_bytes=sum(len(r["lsda"])//2 for r in results))
    assert (summary["cleanup_sites"], summary["placed_fde_bytes"], summary["raw_lsda_bytes"]) == (24, 564, 306)
    print(summary, file=sys.stderr)
    print(json.dumps(dict(target_sha256=SHA, probe_sha256=sha(pie.data), object_sha256=sha(o.data),
                          reversed_sha256=sha(control[1].data),
                          capture_va="0x3d2a0ea", capture_hex=caller.hex(), summary=summary,
                          tables=tables, functions=results), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
