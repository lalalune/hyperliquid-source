"""RE-008 #3928. Follow the two errors from a single TokenDelegate ELF object."""
import argparse
import json
from pathlib import Path
import re
import runpy
import struct
import tempfile

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
REGISTRATION = Path("research/work-items/RE-008-staking-delegate-registration")
r = runpy.run_path(str(REGISTRATION/"verify.py"))
state, u, image, objlib, function, shared, sha = (
    r[k] for k in ("state", "u", "image", "objlib", "function", "shared", "sha"))
link = r["old"]["link"]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALL, LEDGER, REG, SEARCH = r["CALL"], r["LEDGER"], r["REG"], r["SEARCH"]
PRIMARY, SECOND = 0x2c94f00, 0x3d08df0
TABLE = {PRIMARY: 0x60b06c, SECOND: 0x7b89d8}
TWINS = {PRIMARY: SECOND, 0x2c96c90: 0x3d09c10, 0x2ca2460: 0x3d11500,
         TABLE[PRIMARY]: TABLE[SECOND]}
full = r["prior"]["full"]
baseline = (REGISTRATION/"bodies.bin").read_bytes()
assert SHA == state.SHA == r["SHA"] == r["prior"]["target"]


def plans():
    # Use the earlier call and drop bindings as independent expectations.
    result = {}
    for row in full["rows"] + full["drops_and_lookup"]:
        a = int(row["start"], 16)
        result[a] = [(f["offset"], f["kind"], f["addend"], int(f.get("base") or f["va"], 16))
                     for f in row["fields"]]
        if a in TWINS:
            result[TWINS[a]] = [(x-3 if a == 0x2c96c90 else x, k, add, TWINS.get(dest, dest))
                                for x, k, add, dest in result[a]]
    result[REG] = [(77, 9, -4, 0x64dfb50), (246, 4, -4, SEARCH), (341, 4, -4, SECOND)]
    return result


def jump_tables(t, obj, a, sec, text):
    base = TABLE[a]
    fields = obj.relocs[sec]
    assert obj.bytes(sec) == bytes(900) and sorted(fields) == list(range(0, 900, 4))
    targets = shared["instructions"](t, a)
    placed = bytearray()
    for x, (k, sym, add) in sorted(fields.items()):
        assert (k, sym["st_shndx"], sym["st_value"]) == (2, text, 0)
        delta = a + add - base - x
        subtable = max(offset for offset in (0, 624, 728, 872) if offset <= x)
        assert base + subtable + delta in targets
        placed.extend(struct.pack("<i", delta))
    assert placed == t.read(base, 900) and placed != t.read(base+4, 900)
    return dict(address=hex(base), section=sec, placed=placed.hex())


def measure(t, frames, folder, path, set_probe=None):
    obj = state.Obj(path)
    suffix = r["SUFFIX"] if set_probe is None else set_probe["ledger_suffix"]
    specs = plans()
    funcs = {addr: function(obj, name) for addr, name in
             ((CALL, "token_delegate"), (LEDGER, "change_delegation"), (REG, "registration"))}
    sizes = {t.fde[a]-a for a in specs}
    unw = {f[0]: f[1:] for f in u.object_frames(objlib.Object(path.read_bytes()), sizes)}
    slots = {**r["SLOTS"], 0x64e7e80: 0x46f40b0, 0x64e7e88: 0x3d66200}
    rows, gaps, tables, blob = [], {}, {}, bytearray()

    def compare(a, fn, pad):
        name, body, rels, sec, off = fn
        target = t.read(a, t.fde[a]-a)
        text, _, cie, cfi, lsda = unw[name]
        frame = frames.get(a)
        assert off == 0 and text == body and len(body) == len(target) == frame["size"]
        assert u.compare(frame, frames.read, cie, cfi, lsda) == pad
        placed, fields = bytearray(body), []
        for (x, k, s, add), expected in zip(rels, specs[a], strict=True):
            assert (x, k, add) == expected[:3] and s["st_value"] == 0
            assert placed[x:x+4] == bytes(4)
            dest, index, label = expected[3], s["st_shndx"], s.name
            if index == "SHN_UNDEF":
                assert dest == link["EXTERNAL"][label] and dest not in slots
            elif k == 4:
                child, = [f for f in obj.funcs if f[3] == index and not f[4]]
                assert label in ("", child[0])
                label = child[0]
                if a == LEDGER:
                    marker = next(f["symbol"] for f in full["rows"][1]["fields"] if f["offset"] == x)
                    if x in suffix:
                        marker = re.sub(r"17h[0-9a-f]{16}E$", "17h"+suffix[x]+"E", marker)
                    assert marker == label, (marker, label)
                if dest in specs:
                    if a == REG and dest == SEARCH:
                        funcs["copy"] = child
                    else:
                        assert funcs.setdefault(dest, child)[3] == index
                else:
                    assert a == LEDGER and hex(dest) in full["gaps"]
                    gap = shared["helper"](t, dest, child)
                    assert not gap["qualified"]
                    gaps[hex(dest)] = dict(symbol=label, **gap)
            elif k == 9:
                assert dest in slots and t.rel[dest] == slots[dest]
                assert function(obj, label)[3] == index
            elif a == CALL:
                assert k == 2 and dest == 0x459058 and label == ".LCPI1_0"
                assert obj.bytes(index)[:8] == t.read(dest, 8) == struct.pack("<d", 31557600.)
            else:
                assert k == 2 and dest == TABLE[a]
                if a not in tables:
                    tables[a] = jump_tables(t, obj, a, index, sec)
                assert tables[a]["section"] == index
            struct.pack_into("<i", placed, x, dest+add-a-x)
            fields.append([x, k, add, label, hex(dest), index])
        assert placed == target and body != target, hex(a)
        return dict(start=hex(a), end=hex(t.fde[a]), name=name, section=sec, compiler=sha(body),
                    placed=sha(target), raw=sum(x == y for x, y in zip(body, target)), fields=fields,
                    fde=hex(frame["fde"]), extra_nops=pad, cie=cie.hex(), cfi=cfi.hex(),
                    lsda=(lsda or b"").hex())

    for a in [CALL, LEDGER, REG, *(k for k in specs if k not in (CALL, LEDGER, REG))]:
        row = compare(a, funcs[a], 4 if a == CALL and set_probe is None else 0)
        rows.append(row)
        blob.extend(funcs[a][1])
    assert len({f[3] for f in funcs.values()}) == len(specs)+1
    assert set(gaps) == set(full["gaps"])
    assert tables[PRIMARY]["section"] != tables[SECOND]["section"]
    assert funcs["copy"][1] == funcs[SEARCH][1]
    duplicate = compare(SEARCH, funcs["copy"], 4)
    for a in (PRIMARY, SECOND):
        assert "drop_in_place$LT$p..Error" in funcs[a][0]
    # Address vs payload for the three calls into std::io::Error cleanup.
    for off, left, right in ((0x12b, "4883c718", "488b7f18"), (0x17c, "4883c710", "488b7f10"),
                             (0x1c0, "498d7e08", "498b7e08")):
        assert t.read(PRIMARY+off, 4).hex() == left and t.read(SECOND+off, 4).hex() == right
    assert [i for i, (x, y) in enumerate(zip(funcs[PRIMARY][1], funcs[SECOND][1])) if x != y] == [
        0x12c, 0x12d, 0x17d, 0x17e, 0x1c1]
    if set_probe is None:
        policy, extra = r["policy"](t, frames, folder, baseline, path, selector_padding=4)
    else:
        # Use the definitions reached by the checked LazyLock and vtable references.
        policy, code = set_probe["measure"](t, frames, path, integrated=True)
        selected = {0x46f40b0, 0x46e7e30, 0x46dc4d0}
        extra = b"".join(code[row["offset"]:row["offset"]+int(row["end"], 16)-int(row["start"], 16)]
                         for row in policy["rows"] if int(row["start"], 16) in selected)
    clock, clocks = r["clock"](t, frames, folder, baseline, path)
    assert extra + clocks == baseline[4320:]
    blob.extend(extra + clocks)
    return dict(rows=rows, selector=policy, deadline=clock, gaps=gaps, duplicate=duplicate,
                tables={hex(a): b for a, b in tables.items()}), bytes(blob)


def controls(folder):
    out = {}
    for mode, sizes in (("flat", [469, 842, 206]), ("addressed", [469, 842, 209]),
                        ("nested", [387, 842, 209])):
        funcs = [fn for path in sorted((folder/mode).glob("reader.reader.*.o"))
                 for fn in state.Obj(path).funcs]
        code = []
        for marker in ("registration", "drop_in_place$LT$p..Error", "drop_in_place$LT$std..io..error..Error"):
            candidate, = [f[1] for f in funcs if f[0] == marker or (marker != "registration" and marker in f[0])]
            code.append(candidate)
        assert list(map(len, code)) == sizes
        out[mode] = [[len(b), sha(b)] for b in code]
    assert out["flat"][0] == out["addressed"][0] and out["flat"][1] != out["addressed"][1]
    return out


def corrupt(t, frames, folder, path, result):
    raw = path.read_bytes()
    edits = {}
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        first = elf.get_section_by_name(".rela.text.token_delegate")["sh_offset"]
        second = elf.get_section_by_name(".rela.text.registration")["sh_offset"] + 48
        assert struct.unpack_from("<Q", raw, first)[0] == 59
        assert struct.unpack_from("<Q", raw, second)[0] == 341
        for a, b in ((first, second), (second, first)):
            edits[f"redirect at {a}"] = (a+12, raw[b+12:b+16])
        for a, data in result["tables"].items():
            section = elf.get_section(data["section"])
            rel = elf.get_section_by_name(".rela"+section.name)
            assert rel["sh_size"] == 225*24
            for i in (0, 156, 182, 218, 224):
                x = rel["sh_offset"] + 24*i + 16
                edits[f"{a} cell {i}"] = (x, bytes([raw[x] ^ 1]))
        for row in result["rows"]:
            if int(row["start"], 16) in (PRIMARY, SECOND, 0x3d09c10, 0x2c96c90):
                sec = elf.get_section(row["section"])
                for offset in (0, sec["sh_size"]-1):
                    x = sec["sh_offset"] + offset
                    edits[f'{row["start"]} byte {offset}'] = (x, bytes([raw[x] ^ 1]))
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        damaged = Path(tmp)/"bad.o"
        for label, (pos, value) in edits.items():
            assert raw[pos:pos+len(value)] != value
            damaged.write_bytes(raw[:pos]+value+raw[pos+len(value):])
            try:
                measure(t, frames, folder, damaged)
            except AssertionError:
                continue
            raise AssertionError(label)
    assert len(edits) == 20
    return list(edits)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dirs", type=Path, nargs=2)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    a, b = args.dirs
    assert a.resolve() != b.resolve()
    t = state.Target()
    link["imports"](t)
    frames = u.Frames(image.read_target(image.NODE.read_bytes()))
    directory = Path("clock/full")
    obj = directory/"all.o"
    assert (a/obj).read_bytes() == (b/obj).read_bytes()
    data, blob = measure(t, frames, a, a/obj)
    assert (data, blob) == measure(t, frames, b, b/obj)
    data["controls"] = controls(a/directory)
    assert data["controls"] == controls(b/directory)
    compiled = {row["start"]: row["compiler"] for row in data["rows"]}
    for mode, addrs in (("flat", (REG, SECOND, 0x3d09c10)), ("addressed", (REG, PRIMARY, 0x2c96c90))):
        assert [item[1] for item in data["controls"][mode]] == [compiled[hex(x)] for x in addrs]
    data["target"] = SHA
    data["object"] = sha((a/obj).read_bytes())
    data["rejected"] = corrupt(t, frames, a, a/obj, data)
    rows = data["rows"] + data["selector"]["rows"] + data["deadline"]["rows"]
    assert len({row["start"] for row in rows}) == len(rows) == 23
    pos = fields = equal = 0
    print(SHA, "two builds", data["object"])
    for row in rows:
        n = int(row["end"], 16)-int(row["start"], 16)
        assert sha(blob[pos:pos+n]) == row["compiler"]
        pos += n
        fields += len(row["fields"])
        equal += row["raw"]
        print(row["start"], row["end"], n, row["raw"], len(row["fields"]), row["placed"])
    assert pos == len(blob) == 10976
    print(len(rows), "distinct FDEs", pos, "bytes", equal, "raw", fields, "fields", pos-4*fields, "outside")
    print("tables", list(data["tables"]), "450 cells, rejected", len(data["rejected"]))
    print("controls", data["controls"])
    for name, raw in (("bodies.bin", blob), ("records.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode())):
        if args.write:
            (HERE/name).write_bytes(raw)
        assert raw == (HERE/name).read_bytes()
        print(name, len(raw), sha(raw))
