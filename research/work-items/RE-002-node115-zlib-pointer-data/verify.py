"""Bind the libz-sys 1.1.22 .data.rel.ro run of node #115 (configuration_table, static tree descriptors, z_errmsg).

Usage: python3 verify.py LIBZ_A            relink the archive with RE-002-node115-zlib-source-link and check the committed files
       python3 verify.py LIBZ_A --write    relink and write them
       python3 verify.py                   check the committed files against #115 and the registry only (no rebuild)
LIBZ_A is libz.a from the locked RocksDB probe build (SHA-256 f0e5c975..., see README).
"""
import argparse
import json
import runpy
import struct
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ZLIB = HERE.with_name("RE-002-node115-zlib-source-link")
R = runpy.run_path(str(ZLIB / "rebuild.py"))
require, digest = R["require"], R["digest"]
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = ROOT / "research/data-windows/dep-native-libraries-zlib-pointer-data.json"
REL = lambda p: p.relative_to(ROOT).as_posix()


def _strict_object_pairs_226_0334(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def node_elf():
    raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(raw) == TARGET, "target digest")
    elf = ELFFile(BytesIO(raw))
    drr = elf.get_section_by_name(".data.rel.ro")
    dyn = dict()
    for name in (".rela.dyn", ".rela.plt"):
        for rel in elf.get_section_by_name(name).iter_relocations():
            dyn.setdefault(rel["r_offset"], []).append((rel["r_info_type"], rel["r_addend"]))
    return elf, drr.data(), drr["sh_addr"], dyn


def byte_windows():
    out = dict()
    for path in sorted((ROOT / "research/byte-windows").glob("*.json")):
        d = json.loads(path.read_text())
        for w in (d.get("windows", []) if isinstance(d, dict) else d):
            if w.get("target") == "node115" and isinstance(w.get("start"), int):
                out[w["start"]] = w
    return out


def probe_str(probe, addr):
    for s in probe.iter_sections():
        if s.name.startswith(".rodata") and s["sh_addr"] <= addr < s["sh_addr"] + s["sh_size"]:
            d = s.data()[addr - s["sh_addr"]:]
            return d[:d.index(0)] if 0 in d else None
    return None


def analyze(lib, tmp):
    elf, data, base, dyn = node_elf()
    probe, lines = R["link"](tmp, lib)
    text = probe.get_section_by_name(".text")
    t0, t1 = text["sh_addr"], text["sh_addr"] + text["sh_size"]
    require(t0 == R["BASE"], "probe text at the node base")
    ro = elf.get_section_by_name(".rodata")
    placed = R["ro_layout"](probe, lines, ro.data(), ro["sh_addr"])[0]
    ordinary = []
    inputs = []
    for line in lines:
        parts = line.split()
        if len(parts) == 5 and ":(.rodata." in parts[4] and not parts[4].startswith("<internal>"):
            ordinary.append((int(parts[0], 16), int(parts[2], 16)))
        if len(parts) == 5 and ":(.data.rel.ro" in parts[4]:
            inputs.append(dict(probe=int(parts[0], 16), size=int(parts[2], 16), align=int(parts[3]),
                               member=parts[4].split("(")[1].split(")")[0], section=parts[4].split(":(")[1][:-1]))
    relro = probe.get_section_by_name(".data.rel.ro")
    p0, size = relro["sh_addr"], relro["sh_size"]
    symtab = probe.get_section_by_name(".symtab")
    fields = []
    for r in probe.get_section_by_name(".rela.data.rel.ro").iter_relocations():
        require(r["r_info_type"] == 1, "R_X86_64_64 only")
        sym = symtab.get_symbol(r["r_info_sym"])
        dest = sym["st_value"] + r["r_addend"]
        if t0 <= dest < t1:
            node, how = dest, "text (probe linked at the node text base)"
        elif dest in placed:
            node, how = placed[dest], "merged or ordinary .rodata piece placed by ro_layout"
        elif probe_str(probe, dest) == b"":
            node, how = None, "empty string: ro_layout does not place it; addend observed in #115 and checked to be a NUL in .rodata"
        else:
            hit = [(a, n) for a, n in ordinary if a <= dest < a + n]
            require(len(hit) == 1, "destination %#x" % dest)
            node, how = placed[hit[0][0]] + dest - hit[0][0], "inside an ordinary .rodata section placed by ro_layout"
        fields.append(dict(offset=r["r_offset"] - p0, probe_destination=hex(dest), addend=node, how=how,
                           source_symbol=sym.name or probe.get_section(sym["st_shndx"]).name))
    src = bytearray(relro.data())
    for f in fields:
        struct.pack_into("<Q", src, f["offset"], 0)
    src = bytes(src)
    members = dict()
    for i in inputs:
        if i["member"] not in members:
            members[i["member"]] = ELFFile(BytesIO(subprocess.check_output(["ar", "p", str(lib), i["member"]])))
        obj_bytes = members[i["member"]].get_section_by_name(i["section"]).data()
        off = i["probe"] - p0
        require(src[off:off + i["size"]] == obj_bytes, "object section bytes " + i["section"])
        i["offset"] = off
        del i["probe"]
    known = [f for f in fields if f["addend"] is not None]
    hits = [a for a in range(base, base + len(data) - size + 1, 32)
            if all(dyn.get(a + f["offset"]) == [(8, f["addend"])] for f in known)]
    require(len(hits) == 1, "one placement of the relocation vector")
    va = hits[0]
    rodata, rb = ro.data(), ro["sh_addr"]
    for f in fields:
        if f["addend"] is None:
            (kind, add), = dyn[va + f["offset"]]
            require(kind == 8 and rodata[add - rb] == 0, "empty string slot points at a NUL")
            f["addend"] = add
    require(data[va - base:va - base + size] == src, "bytes")
    require(sorted(o - va for o in dyn if va <= o < va + size) == sorted(f["offset"] for f in fields), "no other relocations")
    wins = byte_windows()
    for f in fields:
        if f["how"].startswith("text"):
            require(f["addend"] in wins and wins[f["addend"]].get("dependency") == "native-libraries", "window %#x" % f["addend"])
            f["window"] = wins[f["addend"]]["id"]
    log = ["probe .data.rel.ro %#x, %d B, %d input sections, %d R_X86_64_64 fields" % (p0, size, len(inputs), len(fields)),
           "placement in #115: %#x..%#x (only candidate on a 32-byte grid of .data.rel.ro)" % (va, va + size)]
    for i in inputs:
        n = [f for f in fields if i["offset"] <= f["offset"] < i["offset"] + i["size"]]
        log.append("  %#x %3d B %-24s %-42s %d fields" % (va + i["offset"], i["size"], i["member"], i["section"], len(n)))
    log.append("fields to text windows %d, to .rodata %d (of which empty-string slots observed in #115: %d)" % (
        sum(1 for f in fields if "window" in f), sum(1 for f in fields if "window" not in f), sum(1 for f in fields if f["how"].startswith("empty"))))
    return dict(target_sha256=TARGET, libz_sha256=R["LIB"], address=va, address_hex=hex(va), size=size,
                compiled_bin_sha256=digest(src), inputs=inputs, relocations=[dict(offset=f["offset"], width=8, kind=8, addend=f["addend"]) for f in fields],
                fields=fields), src, log


def offline_check():
    _, data, base, dyn = node_elf()
    rep = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_226_0334)
    blob = (HERE / "compiled.bin").read_bytes()
    va, size = rep["address"], rep["size"]
    require(digest(blob) == rep["compiled_bin_sha256"] and len(blob) == size, "compiled.bin")
    require(data[va - base:va - base + size] == blob, "bytes")
    require(sorted(o - va for o in dyn if va <= o < va + size) == [r["offset"] for r in rep["relocations"]], "relocation offsets")
    require(all(dyn[va + r["offset"]] == [(8, r["addend"])] for r in rep["relocations"]), "addends")
    wins = byte_windows()
    require(all(wins[f["addend"]]["id"] == f["window"] for f in rep["fields"] if "window" in f), "windows")
    return dict(address=hex(va), bytes=size, inputs=len(rep["inputs"]), relocations=len(rep["relocations"]))


def outputs(rep, src):
    row = dict(id="node115-zlib-relro-%x" % rep["address"], target="node115", component="foundation", dependency="native-libraries",
               label="libz-sys 1.1.22 (zlib 1.3.1) .data.rel.ro: configuration_table, static_bl/d/l_desc, z_errmsg (%s, %d B)" % (rep["address_hex"], rep["size"]),
               section=".data.rel.ro", address=rep["address"], size=rep["size"], target_body_sha256=digest(src),
               source=dict(path=REL(HERE / "compiled.bin"), encoding="binary", offset=0, length=rep["size"], body_sha256=digest(src)),
               source_kind="GCC 13.3 libz-sys 1.1.22 libz.a .data.rel.ro input sections, linked by rust-lld with RE-002-node115-zlib-source-link",
               boundary_basis="Complete .data.rel.ro output of the zlib probe link (%d input sections); its %d R_X86_64_64 fields are R_X86_64_RELATIVE in #115 at exactly one placement, addends = probe text (linked at the node text base) or .rodata pieces placed by the zlib source link (the empty-string slot observed in #115)" % (len(rep["inputs"]), len(rep["relocations"])),
               evidence=REL(HERE / "records.json"),
               relocations=dict(path=REL(HERE / "records.json"), pointer=["relocations"]))
    return dict([(HERE / "compiled.bin", src), (HERE / "records.json", (json.dumps(rep, indent=1) + "\n").encode()),
                 (SHARD, (json.dumps(dict(schema_version=1, windows=[], data_windows=[row]), indent=1) + "\n").encode())])


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("libz", type=Path, nargs="?")
    p.add_argument("--write", action="store_true")
    a = p.parse_args()
    if a.libz is None:
        print("offline", offline_check())
        return
    with tempfile.TemporaryDirectory() as tmp:
        rep, src, log = analyze(a.libz.resolve(), Path(tmp))
    print("\n".join(log))
    for path, raw in outputs(rep, src).items():
        if a.write:
            path.write_bytes(raw)
        else:
            require(path.read_bytes() == raw, "drift " + REL(path))
        print(digest(raw), REL(path))
    print("OK")


if __name__ == "__main__":
    main()
