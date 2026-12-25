"""RE-002 #3929. Run from repository root, offline, Python 3.11+."""
import bisect
import collections
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = Path("artifacts/node/115/hl-node")
PRIOR = Path("research/work-items/RE-002-node115-rmp-serde-json-monomorph-census")
ARCH = "x86_64-unknown-linux-gnu"
RUST = ["rustc", "+1.95.0"]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(tmp):
    import tomllib
    lock = tomllib.loads((PRIOR / "harness/Cargo.lock").read_text())
    cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo")) / "registry/cache"
    for name in ("serde_core", "serde"):
        package, = [p for p in lock["package"] if p["name"] == name]
        assert package["version"] == "1.0.229"
        base = name + "-1.0.229"
        archive = next(cache.glob("*/" + base + ".crate"))
        assert sha(archive.read_bytes()) == package["checksum"]
        print(base, package["checksum"])
        with tarfile.open(archive) as t:
            t.extractall(tmp, filter="data")
    rustc = subprocess.check_output(["rustup", "which", "--toolchain", "1.95.0", "rustc"], text=True).strip()
    print(subprocess.check_output(RUST + ["-V"], text=True).strip(),
          ARCH, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    linker = Path(rustc).parents[1] / "lib/rustlib" / ARCH / "bin/rust-lld"
    print(subprocess.check_output([linker, "-flavor", "gnu", "--version"], text=True).split(" (")[0].strip())
    args = [rustc, "--edition=2021", "--target", ARCH]
    core = "serde_core-1.0.229/"
    subprocess.run(args + [core + "build.rs", "-o", "build"], cwd=tmp, check=True)
    cfg = subprocess.check_output(["./build"], cwd=tmp, text=True, env=dict(
        os.environ, TARGET=ARCH, RUSTC=rustc, OUT_DIR=str(tmp), CARGO_PKG_VERSION_PATCH="229"))
    assert "cargo:rustc-cfg=" not in cfg
    args += ["-O", "-C", "overflow-checks=yes"]
    subprocess.run(args + ["--crate-name", "serde_core", "--crate-type", "rlib",
                           "--cfg", 'feature="std"', "--cfg", 'feature="result"',
                           core + "src/lib.rs"], cwd=tmp, env=dict(os.environ, OUT_DIR=str(tmp)), check=True)
    src = (tmp / "serde-1.0.229/src/private/de.rs").read_text()
    function, = re.findall(r"^    fn content_unexpected<.*?^    }$", src, re.M | re.S)
    print("serde private function sha256", sha(function.encode()))
    (tmp / "probe.rs").write_text("""use serde_core::{__private229::Content, de::Unexpected};
#[inline(never)]
""" + function + """
#[no_mangle]
pub fn probe(c: &Content) { std::hint::black_box(content_unexpected(c)); }
""")
    subprocess.run(args + ["--crate-type", "lib", "--extern", "serde_core=libserde_core.rlib",
                           "--emit=obj", "probe.rs"], cwd=tmp, check=True)
    return linker


def object_parts(tmp):
    with (tmp / "probe.o").open("rb") as f:
        obj = ELFFile(f)
        code, = [s for s in obj.iter_sections() if s.name.startswith(".text.") and
                 "content_unexpected" in s.name]
        table = obj.get_section_by_name(".rodata" + code.name[5:])
        def relocs(src, dest):
            rel = obj.get_section_by_name(".rela" + src.name)
            syms = obj.get_section(rel["sh_link"])
            fields = []
            for r in rel.iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                assert obj.get_section(sym["st_shndx"]).name == dest.name
                assert sym["st_value"] == 0 and r["r_info_type"] == 2
                fields.append((r["r_offset"], r["r_addend"]))
            print(src.name, src.data().hex(), "PC32 ->", dest.name, fields)
            return fields
        assert relocs(code, table) == [(6, -4)]
        cells = relocs(table, code)
        assert [i for i, _ in cells] == list(range(0, 88, 4))
        assert table.data() == bytes(88)
        offsets = [a - i for i, a in cells]
        body = code.data()
        ins = list(MD.disasm(body, 0))
        assert sum(i.size for i in ins) == len(body) == 258
        assert [i.mnemonic for i in ins[:5]] == ["movzx", "lea", "movsxd", "add", "jmp"]
        assert {i.address for i in ins[5:] if i.address == ins[5].address or
                i.address in {j.address + j.size for j in ins if j.mnemonic == "ret"}} == set(offsets)
        assert ins[-1].mnemonic == "ret" and all(i.mnemonic != "call" and
            not i.group(capstone.CS_GRP_JUMP) for i in ins[5:])
        print("22 source tag destinations", offsets, "distinct return blocks", len(set(offsets)))
        return body, offsets


def locate(data, base, entry, offsets):
    # Invert each signed PC32 table cell. No input from the target text.
    hits = [base + i for i, (v,) in zip(range(0, len(data), 4), struct.iter_unpack("<i", data))
            if base + i + v == entry + offsets[0] and
            all(base + i + d == entry + off for d, off in
                zip(struct.unpack_from("<22i", data, i), offsets))]
    if len(hits) != 1:
        raise ValueError("non-unique full table")
    return hits[0]


def link(tmp, linker, start, address):
    (tmp / "place.ld").write_text(f"""SECTIONS {{
 .rodata {address:#x} : {{ *(.rodata.*content_unexpected*) }}
 .text {start:#x} : {{ *(.text.*content_unexpected*) }}
 /DISCARD/ : {{ *(.text) *(.text.probe) *(.eh_frame) }}
}}""")
    subprocess.run([linker, "-flavor", "gnu", "-e", "0", "-T", "place.ld", "probe.o",
                    "-o", "linked"], cwd=tmp, check=True)
    with (tmp / "linked").open("rb") as f:
        elf = ELFFile(f)
        text, ro = [elf.get_section_by_name(n) for n in (".text", ".rodata")]
        assert (text["sh_addr"], ro["sh_addr"]) == (start, address)
        return text.data(), ro.data()


def compare(expected, actual):
    if expected != actual:
        raise ValueError("unmasked mismatch")


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise AssertionError("corruption accepted")


def main(tmp):
    assert sha(NODE.read_bytes()) == SHA
    print("node115", SHA)
    linker = build(tmp)
    raw, offsets = object_parts(tmp)
    with NODE.open("rb") as f:
        elf = ELFFile(f)
        def section(name):
            s = elf.get_section_by_name(name)
            return s["sh_addr"], s.data()
        t, code = section(".text")
        r, data = section(".rodata")
        h, eh = section(".eh_frame")
        got = {x["r_offset"]: x["r_addend"] for x in elf.get_section_by_name(
            ".rela.dyn").iter_relocations() if x["r_info_type"] == 8}
    for suffix in ("de/mod.rs", "de/value.rs", "format.rs", "ser/impls.rs"):
        needle = ("z_vendor/serde_core/src/" + suffix).encode()
        assert needle in data
        print(suffix, hex(r + data.index(needle)))
    fdes = {}
    for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
        a, b, _, sec, fv, cv, *_ = line.split("\t")
        if sec == ".text":
            fdes[int(a, 16)] = (int(b, 16), int(fv, 16), int(cv, 16))
    starts = sorted(fdes)
    def check_fde(a):
        b, fv, cv = fdes[a]
        size, back, delta, length = struct.unpack_from("<IIiI", eh, fv-h)
        assert size >= 12 and fv+4-back == cv and fv+8+delta == a and a+length == b
        return b
    census = json.loads((PRIOR / "census.json").read_text())
    prior = (PRIOR / "bodies.bin").read_bytes()
    rows = {w["start"]: w for w in census["windows"] if "content_unexpected" in w["source_symbol"]}
    assert len(rows) == 5
    catalog = json.loads(Path("research/catalogue/byte-coverage.json").read_text())
    windows = {w["start"]: w for w in catalog["windows"]}
    tables = {w["start"]: w for w in catalog["data_windows"]}
    for a, w in sorted(rows.items()):
        end = check_fde(a)
        assert windows[a]["end"] == end == w["end"]
        p = w["source_body_offset"]
        assert raw == prior[p:p+258] and sha(raw) == w["source_body_sha256"]
        addr = locate(data, r, a, offsets)
        assert tables[addr]["end"] == addr+88
        linked, table = link(tmp, linker, a, addr)
        actual = code[a-t:end-t]
        observed = data[addr-r:addr-r+88]
        compare(table, observed)
        compare(linked, actual)
        diff = [i for i, (x, y) in enumerate(zip(raw, actual)) if x != y]
        assert diff == [6, 7, 8, 9] == windows[a]["raw_difference_offsets"]
        print(windows[a]["id"], hex(a), hex(end), "fde", hex(fdes[a][1]), tables[addr]["id"],
              "raw diff", diff, "linked 258/258 + 88/88", linked.hex(), table.hex())
        reject(locate, observed[:4] + observed[8:12] + observed[4:8] + observed[12:], addr, a, offsets)
        reject(compare, linked, actual[:6] + bytes([actual[6]^1]) + actual[7:])
    print("controls: rejected 5 U8/U16 swaps and 5 LEA bit flips")
    calls = collections.defaultdict(list)
    for m in re.finditer(b"\xe8", code[:-4]):
        pos = m.start()
        site = t + pos
        dest = site + 5 + struct.unpack_from("<i", code, pos+1)[0]
        if dest not in rows:
            continue
        a = starts[bisect.bisect_right(starts, site)-1]
        end = check_fde(a)
        assert site+5 <= end
        ins = list(MD.disasm(code[a-t:end-t], a))
        i, = [j for j, op in enumerate(ins) if op.address == site]
        assert ins[i].mnemonic == "call" and ins[i].operands[0].imm == dest
        calls[dest].append((a, site))
        if dest == 0x1704cd0:
            op = ins[i+4]
            assert [x.mnemonic for x in ins[i+1:i+5]] == ["mov"]*3 + ["call"]
            assert op.operands[0].mem.base == capstone.x86.X86_REG_RIP
            slot = op.address + op.size + op.disp
            assert "invalid_type" in windows[got[slot]]["label"]
            print("bridge", windows[a]["id"], hex(site), hex(op.address), hex(slot),
                  "RELATIVE", hex(got[slot]), windows[got[slot]]["label"])
    assert [len(calls[a]) for a in sorted(rows)] == [2, 1, 298, 298, 149]
    for a in sorted(rows):
        print(hex(a), "direct sites", len(calls[a]), "caller FDEs", len(set(x for x, _ in calls[a])),
              "first/last", hex(calls[a][0][1]), hex(calls[a][-1][1]))
    print("PASS")


with tempfile.TemporaryDirectory(dir=Path("work").resolve()) as tmp:
    main(Path(tmp))
