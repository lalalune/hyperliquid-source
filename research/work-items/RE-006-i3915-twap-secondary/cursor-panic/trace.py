"""RE-006 #3915. Trace the TWAP cursor's two Rust unwrap paths."""
import io
import json
from pathlib import Path
import struct
import subprocess
import sys

import cursor as c
from cursor import r

HERE = Path(__file__).resolve().parent
SLOTS = {0x64df4a0: 0x635de30, 0x64df830: 0x1680c10, 0x64df730: 0x1680e60,
         0x64df6b8: 0x1680e80, 0x64e1f30: 0x5c826c0}
LOCATIONS = {0x64a36e8: (600, 48), 0x64a37a8: (198, 39)}
PATH = 0x43a956
MESSAGE = 0x46e992


def core():
    lib = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"],
                                       text=True).strip())
    archive, = sorted(lib.glob("libcore-*.rlib"))
    digest = r.digest(archive.read_bytes())
    assert digest == "ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2"
    member, = [s for s in subprocess.check_output(["ar", "t", archive], text=True).splitlines()
               if s.endswith(".o")]
    blob = subprocess.check_output(["ar", "p", archive, member])
    return r.ELFFile(io.BytesIO(blob)), dict(archive=archive.name, sha256=digest, member=member,
                                          object_sha256=r.digest(blob))


def refs(elf, section):
    rel = elf.get_section_by_name(".rela" + section.name)
    assert elf.get_section(rel["sh_info"]).name == section.name
    tab = elf.get_section(rel["sh_link"])
    for x in rel.iter_relocations():
        yield x, tab.get_symbol(x["r_info_sym"])


def flipped(code):
    for i in range(len(code)):
        changed = bytearray(code)
        changed[i] ^= 1
        yield changed


def trace(build, read, frames, slots):
    obj, origin = core()
    records = json.loads((c.HERE / "cursor.json").read_text())
    assert records["target"] == r.SHA
    locations = {}
    paths = {}
    unwrap = set()
    for va in c.VAs:
        row = records["records"][hex(va)]
        elf, code, fields = c.cursor_object(build[1], row["symbol"])
        target = read(".text", va, frames[va]["end"]-va)
        assert code.hex() == row["raw"] and target.hex() == row["target"]
        edges = []
        for (x, symbol), field in zip(fields, row["fields"], strict=True):
            off, kind, add, _, dest = field
            assert (off, kind, add) == (x["r_offset"], x["r_info_type"], x["r_addend"])
            assert va+off+4+struct.unpack_from("<i", target, off)[0] == dest
            if kind == 9:
                assert dest in slots
                if symbol.name == "_rjem_sdallocx":
                    assert dest == 0x64df4a0
                    continue
                assert dest == 0x64df830 and target[off-2:off] == b"\xff\x15"
                unwrap.add(symbol.name)
                assert edges[-1][0]+6 == off
                edges[-1].extend([va+off-2, dest, slots[dest]])
                continue
            assert kind == 2 and target[off-3:off] == b"\x48\x8d\x3d"
            loc = elf.get_section(symbol["st_shndx"])
            assert not symbol["st_value"]
            raw = loc.data()
            assert raw == read(".data.rel.ro", dest, 24)
            ptr, size, line, column = struct.unpack("<QQII", raw)
            assert (line, column) == LOCATIONS[dest] and ptr == 0 and size == 95
            (y, path), = refs(elf, loc)
            assert y["r_offset"] == 0 and y["r_info_type"] == 1
            start = path["st_value"] + y["r_addend"]
            filename = elf.get_section(path["st_shndx"]).data()[start:start+size]
            assert filename == read(".rodata", slots[dest], size)
            assert filename.endswith(b"/collections/btree/navigate.rs")
            assert all(bad != raw for bad in flipped(read(".data.rel.ro", dest, 24)))
            assert all(bad != filename for bad in flipped(read(".rodata", PATH, size)))
            assert filename != read(".rodata", slots[dest]+1, size)
            other, = set(LOCATIONS) - {dest}
            assert raw != read(".data.rel.ro", other, 24)
            locations[hex(dest)] = dict(raw=raw.hex(), path=filename.decode(), offset=start,
                line=line, column=column, source_section=loc.name, target_path=slots[dest])
            edges.append([off, va+off-3, dest])
        assert len(edges) == 2 and all(len(edge) == 6 for edge in edges)
        paths[hex(va)] = edges
    name, = unwrap
    bodies = {}
    for slot, suffix, dests in [(0x64df830, "13unwrap_failed", [MESSAGE, 0x64df730]),
                                 (0x64df730, "5panic", [0x64df6b8]),
                                 (0x64df6b8, "9panic_fmt", [0x64e1f30])]:
        a = slots[slot]
        assert name.endswith(suffix)
        sym, = obj.get_section_by_name(".symtab").get_symbol_by_name(name)
        sec = obj.get_section(sym["st_shndx"])
        raw = sec.data()
        target = read(".text", a, frames[a]["end"]-a)
        assert not sym["st_value"] and len(raw) == sym["st_size"] == len(target)
        placed = bytearray(raw)
        fields = []
        for (x, s), dest in zip(refs(obj, sec), dests, strict=True):
            i, kind = x["r_offset"], x["r_info_type"]
            assert x["r_addend"] == -4 and raw[i:i+4] == bytes(4)
            if dest == MESSAGE:
                assert kind == 2 and not s["st_value"]
                msg = obj.get_section(s["st_shndx"]).data()
                assert len(msg) == 43 and msg == read(".rodata", dest, len(msg))
                assert all(bad != msg for bad in flipped(read(".rodata", dest, len(msg))))
            else:
                assert kind == 9 and raw[i-2:i] == b"\xff\x15"
                next_name = s.name
            fields.append([i, kind, dest, s.name])
            struct.pack_into("<i", placed, i, dest-a-i-4)
        assert placed == target and all(bad != target for bad in flipped(placed))
        delta = [i for i,(x,y) in enumerate(zip(raw, target)) if x != y]
        print(hex(a), suffix, len(raw)-len(delta), "raw", len(target), "placed", hex(slots[dests[-1]]))
        bodies[hex(a)] = dict(frame=frames[a], symbol=name, fields=fields, raw=raw.hex(),
                              target=target.hex(), differences=delta)
        name = next_name
    assert name.endswith("17rust_begin_unwind")
    return dict(target=r.SHA, core=origin, slots=slots, locations=locations, paths=paths,
                bodies=bodies, message=msg.decode())


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert r.digest(data) == r.SHA
    print(r.SHA, sys.version.split()[0], r.elftools.__version__)
    elf = r.ELFFile(io.BytesIO(data))
    frames = {f["start"]: f for f in r.fde_extents.eh_frame_records(data)[1]}
    expected = {**SLOTS, **dict.fromkeys(LOCATIONS, PATH)}
    slots = {x["r_offset"]: x["r_addend"] for x in elf.get_section_by_name(".rela.dyn").iter_relocations()
             if x["r_offset"] in expected and x["r_info_type"] == 8 and not x["r_info_sym"]}
    assert slots == expected and all(a in frames for a in SLOTS.values())

    def read(section, va, size):
        s = elf.get_section_by_name(section)
        i = va - s["sh_addr"]
        assert 0 <= i < i+size <= s["sh_size"]
        i += s["sh_offset"]
        return data[i:i+size]

    first = trace(c.build(), read, frames, slots)
    assert first == trace(c.build(), read, frames, slots)
    output = json.dumps(first, indent=2) + "\n"
    path = HERE / "trace.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(output)
    assert path.read_text() == output
    print("two cursor builds agree, byte, swapped Location and shifted path controls passed")
