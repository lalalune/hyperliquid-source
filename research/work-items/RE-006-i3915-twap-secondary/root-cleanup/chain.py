"""MIT. RE-006 #3915. Account root cleanup and nounwind dispatch."""
from pathlib import Path
import json
import struct
import trace as core_trace
from roots import a, c, r, PATHS
from balance import plain

HERE = Path(__file__).resolve().parent
DROP = 0x51ba0c0
PANIC = 0x64df4c0
FMT = 0x64e1f20
SLOTS = {PANIC: 0x1680cab, 0x64e1f28: 0x1680e40, FMT: 0x1680d00,
         0x64e1f30: 0x5c826c0, 0x64e0588: 0x1680e23, 0x64e1f18: 0x1680c90,
         0x6407a20: 0x445a31, 0x6407a38: 0x445a31, 0x64df4a0: 0x635de30}


def dispatch(t, name):
    obj, origin = core_trace.core()
    rows, data, names = [], {}, {PANIC: name}
    for slot, dests in [(PANIC, [0x46e9bd, 0x64e1f28]),
                        (0x64e1f28, [0x6407a38, FMT]),
                        (FMT, [0x64e1f30, 0x64e0588]),
                        (0x64e0588, [0x46e9ec, 0x64e1f18]),
                        (0x64e1f18, [0x6407a20, FMT])]:
        va = SLOTS[slot]
        f = t.frames[va]
        target = t.read(va, f["end"]-va)
        sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(names[slot])
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        assert not sym["st_value"] and len(raw) == sym["st_size"] == len(target)
        out = bytearray(raw)
        fields = []
        for (x, s), dest in zip(core_trace.refs(obj, sec), dests, strict=True):
            i, kind = x["r_offset"], x["r_info_type"]
            assert x["r_addend"] == -4 and not s["st_value"] and raw[i:i+4] == bytes(4)
            if kind == 9:
                assert raw[i-2:i] == b"\xff\x15" and dest in SLOTS
                assert names.setdefault(dest, s.name) == s.name
            else:
                assert kind == 2
                record = obj.get_section(s["st_shndx"])
                b = record.data()
                area = ".data.rel.ro" if dest in SLOTS else ".rodata"
                assert b == t.read(dest, len(b), area)
                data[hex(dest)] = b.hex()
                if area == ".data.rel.ro":
                    (y, path), = core_trace.refs(obj, record)
                    assert y["r_offset"] == 0 and y["r_info_type"] == 1
                    start = path["st_value"] + y["r_addend"]
                    zero, size, line, column = struct.unpack("<QQII", b)
                    assert not zero and size == 77
                    filename = obj.get_section(path["st_shndx"]).data()[start:start+size]
                    assert filename == t.read(SLOTS[dest], size, ".rodata")
                    assert filename.endswith(b"/core/src/panicking.rs")
                    data[hex(SLOTS[dest])] = filename.hex()
                    print(hex(dest), line, column, "file offset in object section", start)
                else:
                    assert raw[11:14] == bytes([106, len(b), 94])
                    print(hex(dest), b)
            fields.append([i, kind, s.name or record.name, dest])
            struct.pack_into("<i", out, i, dest-va-i-4)
        assert out == target and all(b != target for b in core_trace.flipped(out))
        for i, _, _, dest in fields:
            bad = out.copy()
            struct.pack_into("<i", bad, i, dest+8-va-i-4)
            assert bad != target
        diff = [i for i,(x,y) in enumerate(zip(raw,target)) if x != y]
        print(hex(va), names[slot], len(raw)-len(diff), "raw", len(raw), "placed")
        rows.append(dict(frame=f, raw=raw.hex(), target=target.hex(), fields=fields, delta=diff))
    assert names[0x64e1f30].endswith("rust_begin_unwind")
    assert data["0x6407a20"] != data["0x6407a38"]
    for h in data.values():
        b = bytes.fromhex(h)
        assert all(x != b for x in core_trace.flipped(b))
    return dict(origin=origin, names=names, bodies=rows, data=data)


def compare(t):
    c.FLAGS[4] = "-Ccodegen-units=4"
    _, objs = c.build()
    prior = json.loads((HERE.parent/"account-root/comparison.json").read_text())
    assert prior["target"] == r.SHA and prior["flags"] == c.FLAGS
    entries = []
    for (_, root, _, leaf), row in zip(PATHS, prior["rows"][::2], strict=True):
        assert row["frame"] == t.frames[root]
        code = t.read(root, t.frames[root]["end"]-root)
        assert code.hex() == row["target"]
        elf, raw, refs = c.cursor_object(objs, row["symbol"])
        assert raw.hex() == row["raw"]
        (x, drop), (_, resume), (z, panic) = refs[-3:]
        assert x["r_offset"] == 0xf9 and x["r_info_type"] == 4
        name = elf.get_section(drop["st_shndx"]).name.removeprefix(".text.")
        assert name == row["fields"][-3][3] and "L1Map" in name
        assert resume.name == "_Unwind_Resume" and panic.name.endswith("panic_in_cleanup")
        assert z["r_info_type"] == 9 and z["r_offset"] == 0x107
        table = t.read(t.frames[root]["lsda"], 28, ".gcc_except_table")
        assert table.hex() == row["lsda"][:56]
        assert table[10:22].hex() == "c60128f00100f80105850201"
        assert code[0xf0:0xf8].hex() == "4889c3488d7c2428"
        edge = t.edge(root, 0xf8, DROP)
        for site in (root+0x105, leaf+0xbe0):
            assert site+6 == t.frames[root if site == root+0x105 else leaf]["end"]
            assert t.read(site, 6) == b"\xff\x15"+struct.pack("<i", PANIC-site-6)
        entries.append(dict(edge=edge, stack=code[0xf0:].hex(), table=table.hex(),
                            panic_sites=[root+0x105, leaf+0xbe0], symbol=name, panic=panic.name))
    assert len({(e["symbol"], e["panic"]) for e in entries}) == 1
    # Preserve the actual local clone separately from the external definition.
    _, clone, rels = c.cursor_object(objs, name)
    linked = bytearray(clone)
    fields = []
    for (x, sym), dest in zip(rels, [0x64df4a0, 0x51e11e0], strict=True):
        i = x["r_offset"]
        assert x["r_addend"] == -4 and x["r_info_type"] in (4, 9)
        fields.append([i, x["r_info_type"], sym.name, dest])
        struct.pack_into("<i", linked, i, dest-DROP-i-4)
    body = plain(t, objs, name.split(".llvm.")[0], DROP, [0x64df4a0, 0x51e11e0])
    target = bytes.fromhex(body["target"])
    delta = [i for i,(x,y) in enumerate(zip(linked, target, strict=True)) if x != y]
    assert delta and delta[0] == 9
    print("local clone placed differences", len(delta))
    body["local_clone"] = dict(raw=clone.hex(), fields=fields, placed=linked.hex(), delta=delta)
    assert body["fields"][0][3] == "_rjem_sdallocx"
    assert "3AltE10dying_next" in body["fields"][1][3]
    assert {x["r_offset"]:x["r_addend"] for x in t.elf.get_section_by_name(".rela.dyn").iter_relocations()
            if x["r_offset"] in SLOTS and x["r_info_type"] == 8 and not x["r_info_sym"]} == SLOTS
    return dict(target=r.SHA, flags=c.FLAGS, slots=SLOTS, entries=entries, drop=body,
                dispatch=dispatch(t, panic.name))


if __name__ == "__main__":
    a.run(compare, HERE)
