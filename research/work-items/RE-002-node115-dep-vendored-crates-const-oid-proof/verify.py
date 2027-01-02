"""Offline const-oid caller proof. Run from the repository root."""
import hashlib
import io
import json
from pathlib import Path
import platform
import struct
import subprocess
import tarfile
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PRIOR = ROOT / "RE-002-node115-const-codecs-link"
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "c2459377285ad874054d797f3ccebf984978aa39129f6eafde5cdc8315b612f8"
RUST = ["rustc", "+1.95.0"]
SHIM, DISPLAY, ARCS = 0x167b550, 0x167b740, 0x167b8f0
WRITE = 0x1680500
CALLERS = [(0x16a1b60, 0xcc5be0, 0x6409020), (0x5c15220, 0xfdbdc0, 0x64c0c20)]


def digest(b):
    return hashlib.sha256(b).hexdigest()


def load(path):
    return json.loads(path.read_text())


def section_at(name, va, size):
    s = elf.get_section_by_name(name)
    i = va - s["sh_addr"]
    assert 0 <= i <= s["sh_size"] - size
    p = s["sh_offset"] + i
    return node[p:p+size]


def fields(obj, sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rel["sh_link"])
    return [(r["r_offset"], r["r_info_type"], symbols.get_symbol(r["r_info_sym"]), r["r_addend"])
            for r in rel.iter_relocations()]


def got(dest):
    slot, = [p for p, d in relative.items() if d == dest]
    section_at(".got", slot, 8)
    return slot


def relocate(raw, start, relocations, targets):
    assert len(relocations) == len(targets)
    result = bytearray(raw)
    for (pos, _, _, add), dest in zip(relocations, targets):
        assert add == -4 and raw[pos:pos+4] == bytes(4)
        struct.pack_into("<i", result, pos, dest + add - start - pos)
    return bytes(result)


def compare_dependencies(obj, mode):
    for va in (DISPLAY, ARCS):
        row = records[va]
        build = row["builds"][0]
        sec, = [s for s in obj.iter_sections() if s.name.startswith(".text." + build["symbol"])]
        data = sec.data()
        ref = linked[row["offset"]:row["offset"]+row["length"]]
        assert ref == section_at(".text", va, row["length"]) and digest(ref) == row["sha256"]
        own = fields(obj, sec)
        old = build["fields"]
        skip = {p+i for p, *_ in own + old for i in range(4)}
        diffs = [i for i, (x, y) in enumerate(zip(data, ref)) if i not in skip and x != y]
        print(mode, hex(va), "object/target", len(data), len(ref),
              "overlap mismatches outside union of rel32 fields", len(diffs),
              "first", diffs[:4], "object", digest(data))
        if mode == "checked" and va == ARCS:
            assert digest(data) == row["unlinked_sha256"]
            assert [(p, t, a) for p, t, _, a in own] == [(p, t, a) for p, t, _, _, a in old]
            assert relocate(data, va, own, [r[3] for r in old]) == ref


def callers(obj):
    sec = obj.get_section_by_name(".text.oid_debug")
    rel = fields(obj, sec)
    assert [(p, t) for p, t, _, _ in rel] == [(22, 2), (41, 2), (52, 9)]
    shim = obj.get_section(rel[0][2]["st_shndx"])
    assert shim.name.startswith(".text." + records[SHIM]["builds"][0]["symbol"])
    shim_rel = fields(obj, shim)
    (p, t, sym, add), = shim_rel
    assert (p, t, add) == (5, 9, -4)
    assert sym.name.startswith(records[DISPLAY]["builds"][0]["symbol"])
    assert relocate(shim.data(), SHIM, shim_rel, [got(DISPLAY)]) == section_at(".text", SHIM, 9)
    literal = obj.get_section(rel[1][2]["st_shndx"]).data()
    offset = rel[1][2]["st_value"]
    literal = literal[offset:literal.index(b"\0", offset)+1]
    assert literal == b"\x11ObjectIdentifier(\xc0\x01)\0"
    assert ro.count(literal) == 1
    literal_va = robase + ro.index(literal)
    assert rel[2][2].name == "_RNvNtCsgEmfK2I1SDS_4core3fmt5write"
    destinations = [SHIM, literal_va, got(WRITE)]
    print("Display GOT", hex(got(DISPLAY)), "->", hex(DISPLAY), "write", hex(WRITE))
    print("caller field targets", *map(hex, destinations), "literal", literal.hex())
    for i in range(3):
        wrong = destinations.copy()
        wrong[i] += 1
        assert all(relocate(sec.data(), start, rel, wrong) != section_at(".text", start, 61)
                   for start, _, _ in CALLERS)
    print("rejected +1 destination for all six caller relocations")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, fde, vt in CALLERS:
        size, back, disp, length = struct.unpack("<IIiI", section_at(".eh_frame", fde, 16))
        assert (size, fde+4-back, fde+8+disp, length) == (20, 0xca6ed8, start, 61)
        assert section_at(".data.rel.ro", vt, 24) == struct.pack("<QQQ", 0, 8, 8)
        assert vt not in relative and relative[vt+24] == start
        raw = sec.data()
        actual = section_at(".text", start, length)
        candidate = relocate(raw, start, rel, destinations)
        assert candidate == actual
        ins = list(md.disasm(actual, start))
        assert sum(i.size for i in ins) == length
        assert [i.mnemonic for i in ins] == "sub mov mov mov mov lea mov mov mov lea lea call add ret".split()
        print(hex(start), "FDE", hex(fde), "method slot", hex(vt+24),
              "raw equal", sum(a == b for a, b in zip(raw, actual)), "linked 61/61", digest(actual))
        for pos in (0, 22, 41, 52):
            corrupt = bytearray(actual)
            corrupt[pos] ^= 1
            assert candidate != corrupt
            print("rejected bit flip", hex(start+pos), digest(corrupt)[:16])


node = Path("artifacts/node/115/hl-node").read_bytes()
assert digest(node) == NODE
print("RE-002 #3929 node #115", NODE)
print(platform.python_version(), "pyelftools", elftools.__version__, "capstone", capstone.__version__,
      subprocess.check_output(RUST + ["-V"], text=True).strip())
elf = ELFFile(io.BytesIO(node))
ro = elf.get_section_by_name(".rodata").data()
robase = elf.get_section_by_name(".rodata")["sh_addr"]
relative = {p: d for p, typ, d in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if typ == 8}
inv = load(ROOT / "RE-002-node115-vendor-inventory/inventory.json")
prov = load(ROOT / "RE-002-build-provenance/provenance-115.json")
assert inv["target"]["sha256"] == prov["sha256"] == NODE
vendor, = [v for v in inv["vendored"] if v["directory"] == "const-oid"]
fact, = [f for f in prov["facts"] if f["key"] == "crate.z_vendor_dir" and f["value"]["dir"] == "const-oid"]
assert vendor["version_in_path"] is fact["value"]["version_in_path"] is None
assert not any("const-oid" in v["directory"] for v in inv["forks"])
assert ro.count(b"z_vendor/const-oid/") == fact["evidence"]["occurrences"] == 2
for name in vendor["source_files"]:
    path = ("z_vendor/const-oid/" + name).encode()
    print(hex(robase + ro.index(path)), path.decode())
prior = load(PRIOR / "linked-comparison.json")
linked = (PRIOR / "linked-code.bin").read_bytes()
assert prior["target_sha256"] == NODE and digest(linked) == prior["code_sha256"]
records = {r["start"]: r for r in prior["records"]}
archive = next(sorted(Path.home().glob(".cargo/registry/cache/*/const-oid-0.9.6.crate")))
assert digest(archive.read_bytes()) == CRATE
print(archive.name, CRATE)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    with tarfile.open(archive) as tar:
        tar.extractall(tmp, filter="data")
    src = Path(tmp) / "const-oid-0.9.6"
    print(load(src / ".cargo_vcs_info.json"))
    with (src / "src/lib.rs").open("ab") as out:
        out.write(b"\n" + (HERE / "probe.rs").read_bytes())
    for mode, flag in [("unchecked", "no"), ("checked", "yes")]:
        cmd = RUST + ["--edition=2021", "--crate-name", "const_oid", "--crate-type=lib",
                      "-O", "-C", "overflow-checks=" + flag, "--emit=obj", "--cap-lints", "allow",
                      "src/lib.rs", "-o", "probe.o"]
        print(" ".join(cmd))
        subprocess.run(cmd, cwd=src, check=True)
        obj = ELFFile(io.BytesIO((src / "probe.o").read_bytes()))
        compare_dependencies(obj, mode)
        if mode == "checked":
            callers(obj)
