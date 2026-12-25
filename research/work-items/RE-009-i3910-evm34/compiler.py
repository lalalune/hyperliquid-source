"""Read the Rust ET_REL that owns both private references. Optional clean Linux rebuilds."""
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WI = Path("research/work-items").resolve()
PRIOR = WI / "RE-009-i3910-commit-placement"
SRC = WI / "RE-009-i3910-storage-dec24-evm-state-commit"
sys.path[:0] = [str(PRIOR), str(Path("tools").resolve())]
import place
import witness
from witness import require, sha, only, unwind


def layout(blob):
    """Count trailing CFA nops of each compiler FDE directly in input order."""
    elf = ELFFile(BytesIO(blob))
    sections = [s for s in elf.iter_sections() if s.name == ".eh_frame"]
    if not sections:
        return []
    section = only(sections)
    buf = section.data()
    require(section["sh_addralign"] == 8 and len(buf) % 8 == 0, "input alignment")
    rows, pos = [], 0
    while pos < len(buf):
        size, back = struct.unpack_from("<II", buf, pos)
        end = pos + size + 4
        require(end <= len(buf) and end % 4 == 0 and size > 0, "frame extent")
        if back:
            tail = buf[pos + 16:end]
            n = len(tail) - unwind.program_end(tail)
            require(n < 4 or (4 <= n <= 7 and end == len(buf)), "interior padding")
            rows.append(dict(offset=pos, size=end-pos, padding=n))
        pos = end
    return rows


def pair(blob):
    elf = ELFFile(BytesIO(blob))
    obj = unwind.Object(blob)
    require(elf.header["e_type"] == "ET_REL", "post ThinLTO object")
    syms = elf.get_section_by_name(".symtab")
    owner = only(sym for sym in syms.iter_symbols() if sym["st_size"] == 2129
                 and "2Db6commit" in sym.name and sym["st_info"]["type"] == "STT_FUNC")
    main = owner["st_shndx"]
    require(owner["st_value"] == 0 and obj.section(main) == (SRC / "bodies.bin").read_bytes(),
            "complete compiler section")
    rels = obj.relocations(main)
    require(len(rels) == 35 and rels[0x7b7] == rels[0x835], "same cleanup symbol")
    kind, idx, add = rels[0x7b7]
    symbol = syms.get_symbol(idx)
    require((kind, add) == (4, -4) and symbol["st_info"]["type"] == "STT_SECTION"
            and symbol["st_info"]["bind"] == "STB_LOCAL" and symbol["st_value"] == 0,
            "private section relocation")
    sec = symbol["st_shndx"]
    child = only(sym for sym in syms.iter_symbols() if sym["st_shndx"] == sec
                 and sym["st_info"]["type"] == "STT_FUNC" and sym["st_info"]["bind"] == "STB_LOCAL")
    require(child["st_value"] == 0 and child["st_size"] == len(obj.section(sec)) == 95
            and all(word in child.name for word in ("drop_in_place", "Option", "Box", "AccountInfo")),
            "private drop identity")
    require(not (elf.get_section(sec)["sh_flags"] & 0x200), "no COMDAT group")
    fields = place.fields(obj, sec)
    require([(r["offset"], r["kind"], r["addend"]) for r in fields] ==
            [(33, 9, -4), (56, 9, -4), (83, 9, -4), (91, 4, -4)], "drop function edges")
    report = dict(sha256=sha(blob), main_section=main, main=owner.name, drop_section=sec, drop=child.name,
                  drop_sha256=sha(obj.section(sec)), fields=fields, symbol_index=idx,
                  references=[0x7b7, 0x835], frame_records=layout(blob))
    return obj, report


def mapping(path, findings):
    """Check the linker output against LLD's input ownership map, per CIE."""
    elf = ELFFile(BytesIO((path / "app").read_bytes()))
    symtab = elf.get_section_by_name(".symtab")
    owner, child = [only(sym["st_value"] for sym in symtab.iter_symbols() if sym.name == findings[key])
                    for key in ("main", "drop")]
    text = elf.get_section_by_name(".text")
    for field in findings["references"]:
        disp = struct.unpack_from("<i", text.data(), owner - text["sh_addr"] + field)[0]
        require(owner + field + 4 + disp == child, "linked private PLT32 address")
    eh = elf.get_section_by_name(".eh_frame")
    base, buf = eh["sh_addr"], eh.data()
    table, sites = {}, {}
    pos = 0
    while pos + 4 < len(buf):
        n, back = struct.unpack_from("<II", buf, pos)
        end = pos + 4 + n
        require(n and end <= len(buf), "linked CFI range")
        if back:
            va = base + pos + 8 + struct.unpack_from("<i", buf, pos+8)[0]
            sites[va] = pos
            table[pos] = (pos + 4 - back, end)
        pos = end
    cie = table[sites[owner]][0]
    require(table[sites[child]][0] == cie, "linked parent and child CIE")
    names = {}
    for line in (path / "map").read_text().splitlines():
        parts = line.split()
        if len(parts) != 5 or not parts[4].startswith("app.") or ":(.eh_frame+0x" not in parts[4]:
            continue
        name = parts[4].split(":")[0]
        pos = int(parts[0], 16) - base
        stop = pos + int(parts[2], 16)
        while pos < stop:
            if pos in table and table[pos][0] == cie:
                require(pos not in names, "link map overlap")
                names[pos] = name
            pos += 4 + struct.unpack_from("<I", buf, pos)[0]
        require(pos == stop, "link map boundary")
    all_fde = {k for k, v in table.items() if v[0] == cie}
    require(set(names) == all_fde and names[sites[owner]] == names[sites[child]], "mapped CIE")
    files, current, marked = set(), None, 0
    for pos in sorted(names):
        name = names[pos]
        if current != name:
            require(name not in files, "interleaved input in one CIE")
            files.add(name)
            current = name
        end = table[pos][1]
        tail = buf[pos+16:end]
        pad = len(tail) - unwind.program_end(tail)
        if pad >= 4:
            require(max(k for k, v in names.items() if v == name) == pos, "false input boundary")
            inp = ELFFile(BytesIO((path / name).read_bytes())).get_section_by_name(".eh_frame").data()
            require(inp.endswith(tail[1+tail[0]:]), "terminal program altered by linker")
            marked += 1
    require(marked and (owner < child) == (findings['main_section'] < findings['drop_section']) == (sites[owner] < sites[child]), "linked helper")
    return dict(objects=len(files), frames=len(names), retained_terminal_markers=marked,
                main_first=owner < child, private_pair_same_input=True)


def build(name, count, explicit=False):
    """Same four Rust modules as place.build with the producer crate aliased at the final link."""
    flags = place.FLAGS if explicit else [x for x in place.FLAGS if "mangling-version" not in x]
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        (path / "empty").mkdir()
        env = dict(os.environ, CARGO_HOME=str(path / "empty"), CARGO_NET_OFFLINE="true")
        ext = ["-L", tmp]
        for module in ("jem_shim", "state", "commit"):
            crate = name if module == "commit" else module
            subprocess.run(flags + ["--crate-type=rlib", "--crate-name=" + crate,
                                    f"-Ccodegen-units={count}", *ext, SRC / "harness" / (module + ".rs")],
                           env=env, cwd=tmp, check=True)
            ext += ["--extern", f"{module}={path}/lib{crate}.rlib"]
        subprocess.run(flags + ["--crate-type=bin", "--crate-name=app", "-Clto=thin",
                                "-Csave-temps", "-Clink-arg=-Wl,-Map,map", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all",
                                *ext, SRC / "harness/main.rs"], env=env, cwd=tmp, check=True)
        blobs = [p.read_bytes() for p in sorted(path.glob("app." + name + ".*.o"))]
        unit = only(b for b in blobs if any(n == 2129 and "2Db6commit" in k
                    for names, _, _, n in unwind.Object(b).functions() for k in names))
        _, info = pair(unit)
        return unit, mapping(path, info)


def rebuild():
    first = place.build()
    require(first == place.build(), "paired identical clean builds")
    expected = json.loads((PRIOR / "records.json").read_text())["objects"]
    require({k: sha(v) for k, v in first.items()} == expected, "prior post ThinLTO objects")
    retained = (HERE / "private-unit.bin").read_bytes()
    require(retained in first.values(), "retained compiler object")
    # A crate name or a section's position is never a placement selector.
    sets = {}
    for name, count in (("commit", 8), ("commit", 16), ("commit", 24),
                        ("hl", 16), ("evm", 16), ("node", 16)):
        unit, linked = build(name, count)
        _, info = pair(unit)
        label = f"{name}-{count}"
        sets[label] = dict(**info, linker=linked)
        print(label, info["sha256"], "owner section", info["main_section"],
              "private drop", info["drop_section"])
    require({d["main_section"] < d["drop_section"] for d in sets.values()} == {False, True},
            "section order control")
    base, checked = build("commit", 16, explicit=True)
    require(base == retained, "mapped ThinLTO unit")
    print("linker check", checked)
    frames = {k: layout(v) for k, v in first.items()}
    terminal = sum(x["padding"] >= 4 for rows in frames.values() for x in rows)
    total = sum(map(len, frames.values()))
    print("compiler FDEs", total, "extra padding", terminal, "nonterminal extra padding", 0)
    row = dict(objects=expected, linker=checked, frame_counts={name: len(x) for name, x in frames.items()},
               total=total, terminal_padding=terminal, variants=sets)
    return (json.dumps(row, indent=2, sort_keys=True) + "\n").encode()


if __name__ == "__main__":
    out = rebuild()
    if sys.argv[1:] == ["--capture"]:
        (HERE / "builds.json").write_bytes(out)
    else:
        require(not sys.argv[1:] and (HERE / "builds.json").read_bytes() == out, "build replay")
    print("builds.json", sha(out))
