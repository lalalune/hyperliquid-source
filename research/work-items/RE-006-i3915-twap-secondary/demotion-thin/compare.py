"""RE-006 #3915. Joint TWAP tree demotion and collector comparison."""
import io
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import check
import replay as r

HERE = Path(__file__).resolve().parent
FLAGS = ["rustc", "+1.95.0", "--edition", "2024", "-Ccodegen-units=16", "-O",
         "-Coverflow-checks=yes", "-Clto=thin", "-Csave-temps",
         "-Csymbol-mangling-version=v0", "--emit=obj", "secondary.rs"]
SLOTS = {0x64df498: 0x141e264, 0x64df480: 0x6355830,
         0x64df4c0: 0x1680cab, 0x64df4a0: 0x635de30}


def build(test):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        d = Path(tmp)
        shutil.copyfile(r.MAP, d / "mymap.rs")
        if test:
            (d / "tests.rs").write_bytes(r.SOURCE.read_bytes() + b"\n" + (HERE / "boundary.rs").read_bytes())
            subprocess.run(FLAGS[:4] + ["--test", "tests.rs", "-o", "tests"], cwd=d, check=True)
            subprocess.run(["./tests", "--test-threads=1"], cwd=d, check=True)
        (d / "secondary.rs").write_bytes(r.SOURCE.read_bytes() +
            b"\nfn main(){std::hint::black_box(take);}\n")
        subprocess.run(FLAGS, cwd=d, check=True)
        metadata = check.objects(d)
        out = {}
        for path in d.glob("secondary.secondary.*.rcgu.o"):
            elf = r.ELFFile(io.BytesIO(path.read_bytes()))
            syms = elf.get_section_by_name(".symtab")
            for s in syms.iter_symbols():
                if s.name not in metadata or s["st_info"]["type"] != "STT_FUNC":
                    continue
                sec = elf.get_section(s["st_shndx"])
                assert not s["st_value"] and s["st_size"] == sec.data_size
                assert sec.data() == metadata[s.name][0] and s.name not in out
                rel = elf.get_section_by_name(".rela" + sec.name)
                assert rel["sh_info"] == s["st_shndx"]
                fields = [(x["r_offset"], x["r_info_type"], x["r_addend"],
                           syms.get_symbol(x["r_info_sym"]).name) for x in rel.iter_relocations()]
                out[s.name] = (sec.data(), fields, metadata[s.name][-1])
        return out


def compare(objs):
    data = Path("artifacts/node/115/hl-node").read_bytes()
    assert r.digest(data) == r.SHA
    elf = r.ELFFile(io.BytesIO(data))
    frames = {f["start"]: f for f in r.fde_extents.eh_frame_records(data)[1]}
    got = {x["r_offset"]: x["r_addend"] for x in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if x["r_offset"] in SLOTS and x["r_info_type"] == 8 and not x["r_info_sym"]}
    assert got == SLOTS and all(a in frames for a in got.values())

    def read(section, a, n):
        s = elf.get_section_by_name(section)
        i = a - s["sh_addr"]
        assert 0 <= i < i+n <= s["sh_size"]
        i += s["sh_offset"]
        return data[i:i+n]

    old = json.loads((check.HERE / "records.json").read_text(encoding="utf-8"))
    assert old["target"] == r.SHA
    rows = {}
    excluded = {}
    for _, root, tree, search, wrap, collect, cursor in r.ROWS:
        tag = "3Alt" if cursor == 0x51e11e0 else "4Live"
        name, = [k for k in objs if "5L1Mapy" in k and tag+"E6removeB" in k]
        links = objs[name][1]
        collector, dying = links[3][3], links[4][3]
        assert tag in collector and tag in dying and dying in objs
        cursor_raw, cursor_fields, _ = objs[dying]
        cursor_target = read(".text", cursor, frames[cursor]["end"] - cursor)
        assert len(cursor_raw) == len(cursor_target) == 938
        assert all(kind in (2, 9) for _, kind, _, _ in cursor_fields)
        delta = [i for i, (x, y) in enumerate(zip(cursor_raw, cursor_target))
                 if x != y and not any(k <= i < k+4 for k, *_ in cursor_fields)]
        print(hex(cursor), "excluded cursor non-field differences", len(delta))
        assert len(delta) == (770 if tag == "3Alt" else 771)
        excluded[hex(cursor)] = dict(raw=cursor_raw.hex(), target=cursor_target.hex(),
                                     fields=cursor_fields, symbol=dying, non_field_count=len(delta))
        resume = 0x63f0a50
        roots = [tree, search, wrap, collect, cursor, resume]
        targets = [0x64df498, 0x64df480, cursor, cursor, 0x5963a10, cursor, 0x64df4c0,
                   cursor, 0x64df4c0, 0x64df4a0, resume, cursor, resume, 0x64df4c0]
        for a, sym, dests in [(root, name, roots), (collect, collector, targets)]:
            raw, fields, lsda = objs[sym]
            f = frames[a]
            code = read(".text", a, f["end"]-a)
            assert len(raw) == len(code)
            assert read(".gcc_except_table", f["lsda"], len(lsda)) == lsda
            prior = old["records"][hex(a)]
            assert prior["frame"] == f and prior["target_table"] == lsda.hex()
            assert check.sites(lsda, code) == check.sites(lsda, raw)
            previous = bytes.fromhex(prior["source_table"])
            assert [i for i in range(len(lsda)) if previous[i] != lsda[i]] == ([6] if a == collect else [])
            placed = bytearray(raw)
            labels = (["BTreeMap", "binary_search_by", "wrap_copy", "from_iter", "dying_next", "_Unwind_Resume"]
                      if a == root else ["handle_error", "_rjem_malloc", "dying_next", "dying_next",
                      "do_reserve_and_handle", "dying_next", "panic_in_cleanup", "dying_next",
                      "panic_in_cleanup", "_rjem_sdallocx", "_Unwind_Resume", "dying_next",
                      "_Unwind_Resume", "panic_in_cleanup"])
            for (i, kind, add, label), dest, expected in zip(fields, dests, labels, strict=True):
                assert expected in label and add == -4 and placed[i:i+4] == bytes(4)
                if dest == cursor:
                    assert label == dying
                if dest in got:
                    assert kind == 9 and raw[i-2:i] == b"\xff\x15"
                else:
                    assert kind == 4 and raw[i-1] == 232 and (dest in frames or dest == resume)
                struct.pack_into("<i", placed, i, dest+add-a-i)
            assert placed == code
            for i in range(len(raw)):
                bad = placed.copy()
                bad[i] ^= 1
                assert bad != code
            for (i, *_), dest in zip(fields, dests):
                bad = placed.copy()
                struct.pack_into("<i", bad, i, dest+8-4-a-i)
                assert bad != code
            diffs = [i for i, (x, y) in enumerate(zip(raw, code)) if x != y]
            print(hex(a), len(raw)-len(diffs), "raw,", len(raw), "placed,", len(fields), "fields, LSDA", len(lsda))
            rows[hex(a)] = dict(frame=f, symbol=sym, fields=fields, destinations=dests,
                                raw=raw.hex(), target=code.hex(), differences=diffs, lsda=lsda.hex())
    return dict(target=r.SHA, flags=FLAGS, slots=SLOTS, bodies=rows, excluded=excluded)


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("assertions required")
    assert r.digest(r.SOURCE.read_bytes()) == "b0ce42b379d3356566fc15cd98abcc8045ee927fcfa463355914c87cd31269f3"
    assert r.digest(r.MAP.read_bytes()) == "86c2eda5574898a23ebc4047c45fa02caeac51707c837ffedbcc4205dc2869a0"
    print(r.SHA, sys.version.split()[0], r.capstone.__version__, r.elftools.__version__)
    print(subprocess.check_output(FLAGS[:2]+["--version"], text=True).strip())
    objs = build(True)
    assert objs == build(False)
    result = json.dumps(compare(objs), indent=2) + "\n"
    path = HERE / "comparison.json"
    if sys.argv[1:] == ["--write"]:
        path.write_text(result, encoding="utf-8")
    assert result == path.read_text(encoding="utf-8")
    print("two builds, byte and destination controls passed")
