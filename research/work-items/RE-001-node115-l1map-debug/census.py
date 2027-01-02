"""Offline node 115 L1Map Debug comparison. Run from the checkout root."""
import csv
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-l1map-debug-"
FLAGS = ["--edition=2024", "-O", "-C", "overflow-checks=on", "-C", "lto=thin",
         "-C", "codegen-units=16", "-C", "save-temps"]
CONDITION = "llvm-args=-inline-threshold=140"
# Formatter, key and value trait objects, Iter::next, one incoming xref.
# Sites in .data.rel.ro point at the formatter via RELATIVE.
CASES = [
    (0x4d99d80, 0x64a1570, 0x64a15f0, 0x5138500, 0x64a1a38),
    (0x4d9a080, 0x64a1570, 0x64a1590, 0x5138500, 0x64a1a58),
    (0x4d9a2a0, 0x64a17b0, 0x64a1830, 0x513dd30, 0x64b6c38),
    (0x4d9adc0, 0x64a17b0, 0x64a17d0, 0x513dd30, 0x64b6c18),
    (0x4d9b330, 0x64a1670, 0x64a16d0, 0x5135280, 0x5940605),
    (0x4e03720, 0x64a16f0, 0x64a1810, 0x51393e0, 0x5a70acc),
    (0x4e03940, 0x64a1750, 0x64a1690, 0x513e5d0, 0x64a38b0),
    (0x4e03b50, 0x64a1850, 0x64a17f0, 0x51364e0, 0x5a38aec),
    (0x4e03ec0, 0x64a15b0, 0x64a1630, 0x51347f0, 0x4ecf2ec),
    (0x4e040d0, 0x64a1690, 0x64a1790, 0x51347f0, 0x59405d0),
    (0x4e042e0, 0x64a1690, 0x64a16b0, 0x51347f0, 0x5941340),
    (0x4e044f0, 0x64a1630, 0x64a15b0, 0x51347f0, 0x4e3954f),
    (0x4e04700, 0x64a15b0, 0x64a15d0, 0x51347f0, 0x4e39330),
    (0x4e04910, 0x64a1710, 0x64a1730, 0x51347f0, 0x4e39293),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(condition=True, test=False):
    sections = {}
    functions = {}
    with TemporaryDirectory(dir="work") as out:
        flags = FLAGS + (["-C", CONDITION] if condition else [])
        base = Path("src/node115-base/src/l1_map.rs")
        patched_sha = {
            "f6a1e0247a6cf68398d65987470d1199cce8be77116e4df62c8a7b35f5039a1e":
                "b7c12bfe074f9367d04286e57c5e74d0668f03ce585d1204dba34a3e9a79f066",
            "078e5d6b1a638c2642d48f4c360d5cdb114a634bb6e99f8783a0caa649743fdf":
                "c3885311b1f5aebbf9d0567e0dfc76b868f0cf5bcd96f2733033b37d2b9dd210",
        }[sha(base.read_bytes())]
        module = Path(out) / "l1_map.rs"
        subprocess.run(["patch", "-s", "-o", module, base, HERE / "debug.patch"], check=True)
        assert sha(module.read_bytes()) == patched_sha
        probe = Path(out) / "probe.rs"
        probe.write_bytes((HERE / "probe.rs").read_bytes())
        if test:
            exe = Path(out) / "map_tests"
            subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--test", probe, "-o", exe], check=True)
            subprocess.run([exe], check=True)
        subprocess.run(["rustc", "+1.95.0", *flags, "--out-dir", out, probe], check=True)
        for path in sorted(Path(out).glob("probe.probe*.rcgu.o")):
            with path.open("rb") as f:
                elf = ELFFile(f)
                for sec in elf.iter_sections():
                    if not sec.name.startswith((".text.", ".data.rel.ro.")):
                        continue
                    rs = elf.get_section_by_name(".rela" + sec.name)
                    fields = []
                    if rs:
                        syms = elf.get_section(rs["sh_link"])
                        for q in rs.iter_relocations():
                            sym = syms.get_symbol(q["r_info_sym"])
                            name = sym.name or elf.get_section(sym["st_shndx"]).name
                            fields.append((q["r_offset"], q["r_info_type"], q["r_addend"], name))
                    sections[sec.name] = sec.data(), fields
                for sym in elf.get_section_by_name(".symtab").iter_symbols():
                    if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
                        sec = elf.get_section(sym["st_shndx"])
                        assert sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]
                        functions[sym.name] = sections[sec.name]
    # Pair symbols by their address-taking relocations in probe source order.
    main, = [k for k in functions if k.startswith("_ZN5probe4main")]
    names = [q[-1] for q in functions[main][1]]
    assert len(names) == 2 * len(CASES) and len(set(names[::2])) == len(CASES)
    return [(s, functions[s], t, functions[t], sections) for s, t in zip(names[::2], names[1::2])]


def destinations(start, body, fields):
    return [start + p + 4 + struct.unpack_from("<i", body, p)[0] for p, *_ in fields]


def measure():
    node = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(node) == SHA
    fdes = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    with Path("artifacts/node/115/hl-node").open("rb") as f:
        elf = ELFFile(f)
        dyn = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
        for name, delta in [(".text", 4096), (".data.rel.ro", 8192), (".rodata", 0)]:
            sec = elf.get_section_by_name(name)
            assert sec["sh_addr"] - sec["sh_offset"] == delta
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(a, 16): int(b, 16) for a, b, *_, owner in csv.reader(f, delimiter="\t") if not owner}
    assert node[0x46eadb] == ord("{") and node[0x46e84c] == ord("}")
    assert node[0x46e84f:0x46e84f+46] == b"attempted to finish a map with a partial entry"
    assert dyn[0x64e1ec0] == 0x167e3c0 and dyn[0x64df6b8] == 0x1680e80
    path = dyn[0x6407830]
    assert node[path:path+80] == b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/fmt/builders.rs"
    assert struct.unpack_from("<QII", node, 0x6407838-8192) == (80, 1201, 13)
    layouts = re.findall(r"probe!\(\w+, \w+, (.+)\);", (HERE / "probe.rs").read_text())
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    witnesses = build(test=True)
    assert witnesses == build()
    control = build(False)
    records, tables, blob = [], {}, bytearray()
    for case, sample, alt, layout in zip(CASES, witnesses, control, layouts, strict=True):
        a, k, v, tree, site = case
        s, (obj, fields), t, (helper, _), sections = sample
        dep = layout.startswith("&")
        assert ("$RF$T" in s) == dep and "3fmt" in s
        assert "btree..map..Iter" in t and "4next" in t and fields[4][3] == t
        assert "DebugMap5entry" in fields[3][3] and "panic_fmt" in fields[-1][3]
        end = fdes[a]["end"]
        assert end == ledger[a] == a + len(obj) and fdes[a]["lsda"] is None
        assert len(alt[1][0]) != len(obj)
        target = node[a-4096:end-4096]
        if site in dyn:
            assert dyn[site] == a
            xref = "R_X86_64_RELATIVE"
        else:
            ins = next(cs.disasm(node[site-4096:site-4096+8], site))
            assert ins.mnemonic in ("call", "lea")
            assert site + ins.size + struct.unpack("<i", ins.bytes[-4:])[0] == a
            xref = ins.mnemonic + " " + ins.op_str
        assert [q[1] for q in fields] == [2, 2, 2, 9, 4, 2, 2, 2, 9]
        assert _strict_all(q[2] == -4 for q in fields)
        rels = [dict(offset=p, kind=kind, width=4, addend=d) for p, kind, d, _ in fields]
        cmp = byte_progress.compare(obj, target, rels)
        assert cmp["relocation_qualified"]
        expected = [0x46eadb, k, v, 0x64e1ec0, tree, 0x46e84c, 0x46e84f, 0x6407830, 0x64df6b8]
        assert destinations(a, target, fields) == expected
        methods = []
        for q, table in zip(fields[1:3], [k, v]):
            data, pointers = sections[q[3]]
            assert len(data) == 32 and data[:24] == node[table-8192:table-8192+24] == struct.pack("<QQQ", 0, 8, 8)
            assert len(pointers) == 1 and pointers[0][:3] == (24, 1, 0)
            assert "3fmt" in pointers[0][-1] and dyn[table+24] in fdes
            assert tables.setdefault(q[3], table) == table
            methods.append(hex(dyn[table+24]))
        # Operand-only damage must fail the separate binding check.
        corrupt = bytearray(target)
        corrupt[fields[1][0]] ^= 1
        assert byte_progress.compare(obj, corrupt, rels)["relocation_qualified"]
        assert destinations(a, corrupt, fields) != expected
        corrupt = bytearray(target)
        corrupt[0] ^= 1
        assert not byte_progress.compare(obj, corrupt, rels)["relocation_qualified"]
        assert fdes[tree]["end"] - tree == len(helper) + 32
        records.append(dict(start=a, end=end, fde=hex(fdes[a]["fde"]), layout=layout,
                            incoming=[hex(site), xref], symbol=s, source_offset=len(blob),
                            source_body_sha256=sha(obj), target_body_sha256=sha(target),
                            comparison=cmp, relocations=rels, symbols=[q[3] for q in fields],
                            destinations=list(map(hex, expected)), debug_methods=methods,
                            helper_bytes=len(helper), target_helper_bytes=fdes[tree]["end"]-tree,
                            default_threshold_bytes=len(alt[1][0])))
        blob.extend(obj)
    assert len(tables) == len(set(tables.values())) == 21
    return bytes(blob), dict(target_sha256=SHA, bodies_sha256=sha(blob),
                             summary=byte_progress.summarize([r["comparison"] for r in records]),
                             records=records)


def build_delta(records, bodies_sha, census_sha):
    bodies, ev = str(HERE / "bodies.bin"), str(HERE / "census.json")
    windows = []
    for i, r in enumerate(records):
        a, end = r["start"], r["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", label="Debug::fmt for " + r["layout"] + " (layout representatives)",
            component="foundation", dependency="rust-core" if r["layout"].startswith("&") else None,
            target="node115", start=a, end=end, target_body_sha256=r["target_body_sha256"],
            source=dict(path=bodies, encoding="binary", offset=r["source_offset"],
                        length=end-a, body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO object", toolchain_condition=CONDITION,
            boundary_basis="Full ELF FDE and complete compiler FUNC with matching entry xref and DebugMap bindings",
            evidence=ev, relocations=dict(path=ev, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, ev: census_sha})


if __name__ == "__main__":
    assert __debug__
    blob, doc = measure()
    print(doc["summary"])
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=1)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        else:
            assert data == (HERE / name).read_bytes(), name
