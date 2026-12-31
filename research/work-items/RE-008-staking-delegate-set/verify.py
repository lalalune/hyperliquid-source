"""Static #115 comparison of the TokenDelegate exemption path through LazyLock."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
REG = Path("research/work-items/RE-008-staking-delegate-registration")
r = runpy.run_path(str(REG/"verify.py"))
state, u, image, objlib, function, sha = (r[k] for k in ("state", "u", "image", "objlib", "function", "sha"))
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
previous = json.loads((REG/"records.json").read_bytes())
assert state.SHA == previous["target"] == r["prior"]["target"] == SHA
CALL, GET, SELECT, INIT = 0x2c68bb0, 0x243c970, 0x46f40b0, 0x46e7ec0
CELL, BASE, VTABLE, LOCATION = 0x64fdb90, 0x64fdb30, 0x6493680, 0x64936a8
SHIM, FORCE = 0x46e7e30, 0x46dc4d0
SET, CLONE, COLLECT = 0x46e83c0, 0x391c6a0, 0x451de70
ONCE, UNWRAP = 0x64df9f0, 0x64df830
SLOTS = {ONCE: 0x5c87d50, UNWRAP: 0x1680c10, 0x64dffd0: 0x5c9d1a0, 0x64e5be8: 0x46f3fc0,
         0x64e7e70: 0x3c34fd0, 0x64e7e78: 0x3c3a0b0, 0x64e7e80: SELECT, 0x64e7e88: 0x3d66200}
PLAN = {int(row["start"], 16): [(x, k, add, int(dest, 16)) for x, k, _, add, dest in row["fields"]]
        for row in previous["selector"]["rows"]}
PLAN[CALL] = [(f["offset"], f["kind"], f["addend"], int(f["va"], 16))
              for f in r["prior"]["full"]["rows"][0]["fields"]]
PLAN[GET] = [(41, 9, -4, 0x64dfb50)]
PLAN[INIT] = [(10, 2, 20, BASE), (21, 2, 11, BASE), (31, 2, -4, BASE), (47, 2, 4, BASE),
              (57, 4, -4, CLONE), (76, 2, -4, BASE), (98, 2, 20, BASE), (105, 2, -4, VTABLE),
              (112, 2, -4, LOCATION), (128, 9, -4, ONCE), (135, 2, 11, BASE),
              (225, 2, -4, 0x7db8d2), (251, 4, -4, COLLECT), (267, 2, -4, 0x646f278),
              (273, 9, -4, UNWRAP)]
MARKERS = {GET: "3get17h", 0x2c94f00: "drop_in_place$LT$p..Error", CLONE: "clone_subtree",
           COLLECT: "9from_iter", INIT: "initial_exempt", SET: "4set2", SHIM: "vtable.shim",
           FORCE: "call_once_force"}


CHILDREN = {0x37090e0: "insert_entry", 0x3935f50: "4drop", 0x38ea7c0: "drop_in_place",
            0x3dd0d70: "9from_iter", 0x3547170: "bulk_push", 0x436ebb0: "insertion_sort_shift_left"}
MARKERS.update(CHILDREN)
SLOTS.update({0x64df480: 0x6355830, 0x64df490: 0x141e251, 0x64df4a0: 0x635de30,
              0x64df4c0: 0x1680cab, 0x64df730: 0x1680e60, 0x64e4e08: 0x36e2eb0})
EXTERNAL = {0x64df480: "_rjem_malloc", 0x64df490: "handle_alloc_error", 0x64df4a0: "_rjem_sdallocx",
            0x64df4c0: "panic_in_cleanup", 0x64df730: "5panic", 0x64e4e08: "driftsort_main",
            0x64dfb50: "memcmp", UNWRAP: "unwrap_failed", ONCE: "Once4call"}
LOCATIONS = (0x6465080, 0x6465098, 0x64650b0, 0x64650c8, 0x646f260)
LITERALS = {0x7db81e: 20, 0x7db832: 20, 0x7db846: 20, 0x797d67: 48, 0x4585c0: 32}


def plan_helpers():
    # The three bodies use -4 throughout. Their recursive and repeated
    # references must bind to the same sections on each occurrence.
    destinations = {
        SET: [0x37090e0, 0x64dfb50, 0x7db81e, 0x37090e0, 0x64dfb50, 0x7db832,
              0x37090e0, 0x7db846, 0x64dfb50, 0x37090e0, 0x3935f50, 0x63f0a50, 0x64df4c0],
        CLONE: [CLONE, 0x64df480, CLONE, 0x64df480, 0x64df480, 0x6465098, 0x797d67,
                0x4585c0, 0x64650b0, 0x64df730, 0x4585c0, 0x6465080, 0x64df730,
                0x64df490, 0x646f260, UNWRAP, 0x64df490, 0x64650c8, UNWRAP, 0x64df490,
                0x64df4a0, 0x38ea7c0, 0x38ea7c0, 0x63f0a50, 0x64df4c0],
        COLLECT: [0x3dd0d70, 0x64df480, 0x3547170, 0x64df4a0, 0x436ebb0, 0x64df490,
                  0x64e4e08, 0x64df4a0, 0x63f0a50]}
    offsets = {
        SET: [0x6b, 0x89, 0xd6, 0x171, 0x18f, 0x1d6, 0x271, 0x28f, 0x296, 0x381, 0x3b6, 0x3be, 0x3c4],
        CLONE: [0x38, 0x56, 0x108, 0x147, 0x20a, 0x2e4, 0x2eb, 0x2f9, 0x300, 0x306,
                0x30f, 0x316, 0x321, 0x333, 0x33c, 0x342, 0x354, 0x35d, 0x363, 0x375,
                0x387, 0x3a2, 0x3b6, 0x3be, 0x3c4],
        COLLECT: [0x57, 0x84, 0xe9, 0x12a, 0x157, 0x16c, 0x17f, 0x1a9, 0x1b1]}
    for a, dests in destinations.items():
        PLAN[a] = [(x, 9 if d in EXTERNAL else 2 if d in LOCATIONS or d in LITERALS else 4, -4, d)
                   for x, d in zip(offsets[a], dests, strict=True)]


plan_helpers()


ENDPOINTS = {0x34bd400: "insert_recursing", 0x39094e0: "dying_next",
             0x3d3b560: "4fold", 0x43bd910: "do_reserve_and_handle"}
MARKERS.update(ENDPOINTS)
SLOTS.update({0x64df498: 0x141e264, 0x64df6b8: 0x1680e80})
EXTERNAL.update({0x64df498: "handle_error", 0x64df6b8: "panic_fmt",
                 0x64df568: "memmove", 0x64df508: "memcpy"})
LOCATIONS += (0x647a698, 0x647a758, 0x6465038, 0x64651a0)
LITERALS.update({0x7be2f0: 17, 0x797cfc: 25, 0x797ed4: 39})
PLAN.update({
    0x37090e0: [(84, 4, -4, 0x34bd400), (118, 9, -4, 0x64df480), (248, 9, -4, 0x64df490),
                (255, 2, -4, 0x4585c0), (262, 2, -4, 0x6465080), (273, 9, -4, 0x64df730)],
    0x3935f50: [(119, 4, -4, 0x39094e0)], 0x38ea7c0: [(119, 4, -4, 0x39094e0)],
    0x436ebb0: [(62, 9, -4, 0x64dfb50)]})
PLAN[0x3dd0d70] = [
    (0x62, 9, -4, 0x64df498), (0x78, 9, -4, 0x64df480), (0x12e, 4, -4, 0x3d3b560),
    (0x15a, 2, -4, 0x7be2f0), (0x161, 2, -4, 0x647a698), (0x16c, 9, -4, 0x64df6b8),
    (0x175, 2, -4, 0x7be2f0), (0x17c, 2, -4, 0x647a758), (0x187, 9, -4, 0x64df6b8),
    (0x19e, 4, -4, 0x43bd910), (0x1d7, 4, -4, 0x39094e0), (0x1fd, 9, -4, 0x64df4a0),
    (0x205, 4, -4, 0x63f0a50), (0x20b, 9, -4, 0x64df4c0), (0x237, 4, -4, 0x39094e0),
    (0x247, 4, -4, 0x63f0a50), (0x24d, 9, -4, 0x64df4c0)]
PLAN[0x3547170] = [
    (0x310, 9, -4, 0x64df480), (0x360, 9, -4, 0x64df480), (0x397, 9, -4, 0x64df480),
    (0x538, 9, -4, 0x64df4a0), (0x58d, 9, -4, 0x64df568), (0x5ac, 9, -4, 0x64df508),
    (0x6c1, 9, -4, 0x64df568), (0x6f6, 9, -4, 0x64df508), (0x781, 9, -4, 0x64df490),
    (0x793, 9, -4, 0x64df490), (0x79c, 2, -4, 0x4585c0), (0x7a3, 2, -4, 0x64650b0),
    (0x7ae, 9, -4, 0x64df730), (0x7b7, 2, -4, 0x797cfc), (0x7be, 2, -4, 0x6465038),
    (0x7c9, 9, -4, 0x64df730), (0x7d9, 9, -4, 0x64df490), (0x7e2, 2, -4, 0x64650c8),
    (0x7e8, 9, -4, 0x64df830), (0x7f1, 2, -4, 0x797ed4), (0x7f8, 2, -4, 0x64651a0),
    (0x803, 9, -4, 0x64df730), (0x813, 9, -4, 0x64df4a0), (0x83b, 9, -4, 0x64df4a0),
    (0x843, 4, -4, 0x63f0a50)]


def check_imports():
    with image.NODE.open("rb") as stream:
        elf = ELFFile(stream)
        rel = elf.get_section_by_name(".rela.dyn")
        symbols = elf.get_section(rel["sh_link"])
        names = {0x64df568: "memmove", 0x64df508: "memcpy"}
        for entry in rel.iter_relocations():
            if entry["r_offset"] in names:
                assert entry["r_info_type"] == 6 and not entry["r_addend"]
                assert symbols.get_symbol(entry["r_info_sym"]).name == names.pop(entry["r_offset"])
        assert not names


def measure(t, frames, path, integrated=False):
    obj = state.Obj(path)
    funcs = {CALL: function(obj, "token_delegate"), SELECT: function(obj, "exempt")}
    sizes = {t.fde[a]-a for a in [*PLAN, *CHILDREN]}
    un = {f[0]: f[1:] for f in u.object_frames(objlib.Object(path.read_bytes()), sizes)}
    data, rows, blob = {}, [], bytearray()

    def bind(addr, ref):
        child, = [f for f in obj.funcs if f[3] == ref["st_shndx"] and not f[4]]
        assert ref.name in ("", child[0]) and MARKERS[addr] in child[0]
        assert funcs.setdefault(addr, child)[3] == child[3]

    def pointer(addr, off, dest):
        k, s, add = obj.relocs[data[addr]][off]
        assert (k, s["st_value"], add, t.rel[addr+off]) == (1, 0, 0, dest)
        bind(dest, s)

    for a in (CALL, GET, SELECT, INIT, SHIM, FORCE, SET, CLONE, COLLECT, *CHILDREN):
        name, body, fields, sec, off = funcs[a]
        text, mask, cie, cfi, lsda = un[name]
        n = t.fde[a]-a
        frame = frames.get(a)
        assert off == 0 and len(body) == n == frame["size"] and body == text
        pad = u.compare(frame, frames.read, cie, cfi, lsda)
        assert pad == (4 if not integrated and a in (SET, 0x3547170) else 0)
        target = t.read(a, n)
        assert u.same_text(body, mask, target) and sum(mask) == 4*len(fields)
        placed, refs = bytearray(body), []
        if a in PLAN:
            assert len(fields) == len(PLAN[a])
        for i, (x, k, s, add) in enumerate(fields):
            idx, label = s["st_shndx"], s.name
            dest = None
            if a in PLAN:
                assert (x, k, add) == PLAN[a][i][:3] and not s["st_value"]
                dest = PLAN[a][i][3]
                if k == 2:
                    assert isinstance(idx, int) and data.setdefault(dest, idx) == idx
                elif k == 4:
                    if dest == 0x63f0a50:
                        assert label == "_Unwind_Resume" and idx == "SHN_UNDEF"
                    else:
                        bind(dest, s)
                else:
                    assert k == 9
                    if dest not in (0x64dfb50, 0x64df568, 0x64df508):
                        assert t.rel[dest] == SLOTS[dest]
                    if dest in (0x64e7e70, 0x64e7e80) or (integrated and dest in (0x64e7e78, 0x64e7e88)):
                        assert idx == function(obj, label)[3]
                    else:
                        assert idx == "SHN_UNDEF"
                    if a == CALL:
                        assert label == r["prior"]["full"]["rows"][0]["fields"][i]["symbol"]
                    if dest in EXTERNAL:
                        assert EXTERNAL[dest] in label, (label, EXTERNAL[dest])
                assert placed[x:x+4] == bytes(4)
                struct.pack_into("<i", placed, x, dest+add-a-x)
            refs.append([x, k, add, label, idx, hex(dest) if dest else None])
        if a in PLAN:
            assert placed == target
        rows.append(dict(start=hex(a), end=hex(a+n), name=name, section=sec, offset=len(blob),
                         raw=sum(x == y for x, y in zip(body, target)), outside=n-sum(mask),
                         compiler=sha(body), target=sha(target), placed=a in PLAN, fields=refs,
                         cie=cie.hex(), cfi=cfi.hex(), extra_nops=pad, lsda=(lsda or b"").hex()))
        blob.extend(body)
        if a == SELECT:
            pointer(CELL, 0, INIT)
            pointer(VTABLE, 24, SHIM)
            pointer(VTABLE, 32, FORCE)
        if a == INIT:
            pointer(BASE, 0, SET)

    links = {}
    for addr, length, offsets in ((CELL, 32, [0]), (BASE, 32, [0]), (VTABLE, 40, [24, 32]),
                                  (LOCATION, 24, [0]), (0x646f278, 24, [0]), (0x64936e8, 24, [0]),
                                  *((addr, 24, [0]) for addr in LOCATIONS)):
        idx = data[addr]
        raw = obj.bytes(idx)
        assert raw == t.read(addr, length) and sorted(obj.relocs[idx]) == offsets
        if length == 24:
            k, ref, add = obj.relocs[idx][0]
            pos = ref["st_value"] + add
            n = int.from_bytes(raw[8:16], "little")
            assert k == 1 and n in (76, 90, 91, 94)
            assert obj.bytes(ref["st_shndx"])[pos:pos+n] == t.read(t.rel[addr], n)
        links[hex(addr)] = [idx, raw.hex(), [hex(t.rel[addr+x]) for x in offsets]]
    for addr, size in LITERALS.items():
        assert obj.bytes(data[addr]) == t.read(addr, size)
    extra = obj.bytes(data[0x7db8d2])
    assert extra == t.read(0x7db8d2, 16)+t.read(INIT+238, 4)
    assert extra.hex() == "66be52ec79f829cc88e5778a255e2cb9492798fd"
    assert obj.bytes(data[0x459058])[:8] == t.read(0x459058, 8) == struct.pack("<d", 31557600.)
    endpoints = {hex(a): r["shared"]["helper"](t, a, funcs[a]) for a in ENDPOINTS}
    assert not endpoints["0x39094e0"]["qualified"]
    return dict(rows=rows, links=links, extra=extra.hex(), endpoints=endpoints), bytes(blob)


def controls(folder):
    alt, = [f[1] for path in (folder/"sel").glob("policy.policy.*.o")
            for f in state.Obj(path).funcs if "initial_exempt" in f[0]]
    assert len(alt) == 276
    caller, = [f[1] for path in (folder/"normal").glob("node115_error_drop.node*.o")
               for f in state.Obj(path).funcs if f[0] == "token_delegate"]
    assert len(caller) == 718
    return dict(map_initializer=alt.hex(), default_caller=caller.hex())


def reject(t, frames, folder, result):
    obj = folder/"set.o"
    raw = obj.read_bytes()
    with obj.open("rb") as stream:
        elf = ELFFile(stream)
        def rela(idx):
            rel, = [s for s in elf.iter_sections() if s["sh_type"] == "SHT_RELA" and s["sh_info"] == idx]
            assert rel["sh_entsize"] == 24
            return rel["sh_offset"]
        links = result["links"]
        x, y = [rela(links[hex(a)][0])+12 for a in (CELL, BASE)]
        changes = [(x, raw[y:y+4]), (y, raw[x:x+4])]
        for row in result["rows"]:
            sec = elf.get_section(row["section"])
            for pos in (sec["sh_offset"], sec["sh_offset"]+sec["sh_size"]-1, rela(row["section"])+16):
                changes.append((pos, bytes([raw[pos] ^ 1])))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        bad = Path(tmp)/"bad.o"
        for offset, value in changes:
            assert raw[offset:offset+len(value)] != value
            bad.write_bytes(raw[:offset]+value+raw[offset+len(value):])
            try:
                measure(t, frames, bad)
            except AssertionError:
                continue
            raise AssertionError(offset)
    assert len(changes) == 47
    return len(changes)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("builds", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    a, b = [d/"policy" for d in args.builds]
    assert a.resolve() != b.resolve()
    t = state.Target()
    r["old"]["link"]["imports"](t)
    check_imports()
    frames = u.Frames(image.read_target(image.NODE.read_bytes()))
    assert (a/"set.o").read_bytes() == (b/"set.o").read_bytes()
    result, blob = measure(t, frames, a/"set.o")
    assert len(result["rows"]) == len(PLAN) == 15 and all(row["placed"] for row in result["rows"])
    assert (result, blob) == measure(t, frames, b/"set.o")
    result["target"] = SHA
    result["object"] = sha((a/"set.o").read_bytes())
    result["controls"] = controls(a)
    assert result["controls"] == controls(b)
    result["rejected"] = reject(t, frames, a, result)
    print(SHA, "two builds", result["object"])
    for row in result["rows"]:
        print(row["start"], row["end"], row["raw"], row["outside"], len(row["fields"]),
              "placed" if row["placed"] else "outside only", row["compiler"])
    print("map initializer 276, default caller 718, corruptions rejected", result["rejected"])
    for name, data in (("bodies.bin", blob), ("records.json", (json.dumps(result, indent=2, sort_keys=True)+"\n").encode())):
        if args.write:
            (HERE/name).write_bytes(data)
        assert data == (HERE/name).read_bytes()
        print(name, len(data), sha(data))
