"""Static RE-002 #3929 comparison. Run from the repository root."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import tarfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")

crate = Path("src/node115-risk-spot-keyed-refresh")
items = Path("research/work-items")
node = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
caller = 0x3bfa110
md = Cs(CS_ARCH_X86, CS_MODE_64)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(seq):
    x, = seq
    return x


def provenance():
    for prefix, pin, missing in [
        ("tikv-jemallocator-", "4cec5ff18518d81584f477e9bfdf957f5bb0979b0bac3af4ca30b5b3ae2d2865", set()),
        ("tikv-jemalloc-sys-", "cd8aa5b2ab86a2cefa406d889139c162cbb230092f7d1d7cbc1716405d852a3b",
         {"jemalloc/.gitignore", "jemalloc/.gitattributes"}),
    ]:
        d = one(sorted((crate / "vendor").glob(prefix + "*")))
        cache = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
        archive = next(sorted((cache / "registry/cache").glob("*/" + d.name + ".crate")))
        assert sha(archive.read_bytes()) == pin
        with tarfile.open(archive) as t:
            public = {m.name.split("/", 1)[1]: t.extractfile(m).read()
                      for m in t if m.isfile()}
        local = {str(p.relative_to(d)): p.read_bytes() for p in sorted(d.rglob("*")) if p.is_file()}
        assert json.loads(local.pop(".cargo-checksum.json"))["package"] == pin
        assert public.keys() - local.keys() == missing
        assert local == {k: v for k, v in public.items() if k not in missing}
        print(d.name, pin, "equal files", len(local), "omitted", sorted(missing))
    for name in ("Cargo.toml", "Cargo.lock", "main.rs"):
        print(name, sha((crate / name).read_bytes()))


def sections(paths, prefix):
    for p in paths:
        with p.open("rb") as f:
            e = ELFFile(f)
            for s in e.iter_sections():
                if not s.name.startswith(prefix):
                    continue
                rela = e.get_section_by_name(".rela" + s.name)
                syms = e.get_section(rela["sh_link"])
                fields = []
                for r in rela.iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    name = sym.name or e.get_section(sym["st_shndx"]).name
                    fields.append((r["r_offset"], r["r_info_type"], name, r["r_addend"]))
                yield s.data(), fields


def build(label, features):
    out = Path("work") / label
    cmd = ["cargo", "+1.95.0", "build", "--release", "--locked", "--offline", "-j2",
           "--manifest-path", str(crate / "Cargo.toml"), "--target-dir", str(out)]
    if features:
        cmd += ["--features", ",".join("tikv-jemallocator/" + x for x in features)]
    subprocess.run(cmd, env=dict(os.environ, RUSTFLAGS="-C save-temps"), check=True)
    rel = out / "release"
    src = one(sorted(rel.glob("build/tikv-jemalloc-sys-*/out/build")))
    defs = (src / "include/jemalloc/internal/jemalloc_internal_defs.h").read_text()
    macros = [m for m in ("STATS", "PROF") if "#define JEMALLOC_" + m + " " in defs]
    assert macros == [{"stats": "STATS", "profiling": "PROF"}[x] for x in features]
    rust, rr = one(sections(sorted((rel / "deps").glob("recon-*.recon.*.o")),
                            ".text._ZN5recon18spot_keyed_refresh"))
    names = ["rebuild_keyed", "_rjem_sdallocx", "dying_next", "ProducerCallback", "_Unwind_Resume"]
    assert len(rr) == len(names)
    assert all(n in r[2] for n, r in zip(names, rr))
    rr = [(r[0], r[1], n, r[3]) for r, n in zip(rr, names)]
    native, nr = one(sections([src / "src/jemalloc.pic.o"], ".text._rjem_sdallocx"))
    print(label, macros, "caller", sha(rust), "sdallocx", len(native), sha(native))
    controls = [one(sections([src / "src/ctl.pic.o"], ".text.config_" + name + "_ctl"))
                for name in ("prof", "stats")]
    return (rust, rr), (native, nr), controls


def body(va):
    row = fdes[va]
    a = int(row["fde_va"], 16)
    size, back, disp, length = struct.unpack_from("<IIiI", image, a)
    assert size >= 12 and a + 4 - back == int(row["cie_va"], 16)
    assert a + 8 + disp == va and length == int(row["size"])
    assert va + length == int(row["end_va"], 16)
    b = text[va - base:va - base + length]
    assert sha(b) == windows[va]["target_body_sha256"]
    return b


def compare(src, target, specs):
    # Check every literal interval and every independently predicted field.
    assert len(src) == len(target)
    pos = 0
    for off, old, expected in specs:
        assert pos <= off and src[pos:off] == target[pos:off]
        assert src[off:off + len(old)] == old
        assert target[off:off + len(old)] == expected
        pos = off + len(old)
    assert src[pos:] == target[pos:]
    return [i for i, (a, b) in enumerate(zip(src, target)) if a != b]


def reject(src, target, specs, off):
    corrupt = bytearray(target)
    corrupt[off] ^= 1
    try:
        compare(src, corrupt, specs)
    except AssertionError:
        print("rejected target bit flip at", off)
        return
    raise AssertionError("accepted corruption")


def i32(n):
    return struct.pack("<i", n)


def native_check(pair):
    src, fields = pair
    link = items / "RE-002-node115-jemalloc-source-link"
    rows = json.loads((link / "linked-comparison.json").read_text())["records"]
    row = one(r for r in rows if r["unlinked_sha256"] == sha(src))
    va = row["start"]
    target = body(va)
    assert sha(target) == row["sha256"]
    plan = one(row["builds"])["fields"]
    assert fields == [(o, k, n, a) for o, k, n, dest, a in plan]
    print("sdallocx", hex(va), src.hex())
    specs = []
    for off, kind, name, dest, add in plan:
        print(off, kind, name, add, hex(dest))
        assert add == -4
        if kind == 42:
            specs.append((off - 2, b"\x8b", b"\x8d"))
        elif kind == 22:
            specs.append((off - 3, bytes.fromhex("4c8b05"), bytes.fromhex("49c7c0")))
        else:
            assert kind == 4 and name == "_rjem_je_sdallocx_default"
            assert sha(body(dest)) == one(r for r in rows if r["start"] == dest)["sha256"]
        specs.append((off, bytes(4), i32(dest if kind == 22 else dest + add - va - off)))
    diff = compare(src, target, specs)
    print("native raw offsets", diff)
    assert len(diff) == 19
    ins = list(md.disasm(target, va))
    assert [(i.mnemonic, i.op_str) for i in ins[1:7]] == [
        ("cmp", "rsi, 0x1000"), ("ja", hex(va + 160)), ("test", "edx, edx"),
        ("jne", hex(va + 160)), ("test", "edi, 0xfff"), ("je", hex(va + 160))]
    assert ins[-1].address == va + 160 and ins[-1].mnemonic == "jmp"
    assert ins[-1].op_str == hex(dest)
    reject(src, target, specs, 31)
    return va


def plt_entry(name):
    plt = elf.get_section_by_name(".plt")
    rela = elf.get_section_by_name(".rela.plt")
    sym = elf.get_section(rela["sh_link"])
    jump = one(r["r_offset"] for r in rela.iter_relocations()
               if r["r_info_type"] == 7 and sym.get_symbol(r["r_info_sym"]).name == name)
    pc = plt["sh_addr"]
    buf = plt.data()
    return one(pc + j for j in range(0, len(buf), 16)
                 if buf[j:j+2] == b"\xff\x25" and pc+j+6+struct.unpack_from("<i", buf, j+2)[0] == jump)


def control_check(matrix):
    fail = plt_entry("__stack_chk_fail")
    print("ctl offset 122 type 4 __stack_chk_fail -4 PLT", hex(fail))
    seen = set()
    for label, controls, truth in matrix:
        for (src, fields), va, enabled in zip(controls, (0x63783f0, 0x6377dc0), truth):
            assert fields == [(122, 4, "__stack_chk_fail", -4)]
            target = body(va)
            if src not in seen:
                print("ctl", sha(src), src.hex())
                seen.add(src)
            diff = [i for i, (x, y) in enumerate(zip(src, target)) if x != y]
            assert len(src) == len(target) == 126
            assert src[122:] == bytes(4) and target[122:] == i32(fail - va - 126)
            assert [i for i in diff if i < 122] == ([] if enabled else [38, 60])
            assert all(src[i] == enabled and target[i] == 1 for i in (38, 60))
            print(label, hex(va), sha(src), "raw offsets", diff)
    assert len(seen) == 2


def caller_check(pair, sd):
    src, fields = pair
    prev = items / "RE-007-node115-risk-spot-keyed-refresh"
    record = json.loads((prev / "records.json").read_text())["records"][0]
    target = body(caller)
    assert sha(src) == record["source_body_sha256"] and sha(target) == record["target_body_sha256"]
    print("caller", hex(caller), sha(target), src.hex())
    got = elf.get_section_by_name(".got")
    slot = one(r["r_offset"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8 and r["r_addend"] == sd
               and got["sh_addr"] <= r["r_offset"] < got["sh_addr"] + got["sh_size"])
    unwind = plt_entry("_Unwind_Resume")
    peers = ["node115-risk-spot-split-3ceb880", "node115-w20-sysroot-mono-390e190",
             "node115-rayon-user-partition-3ddbb40"]
    split, dying, bridge = [one(v for v, w in windows.items() if w["id"] == key) for key in peers]
    for va in (split, dying, bridge):
        print("peer", hex(va), sha(body(va)), windows[va]["id"])
    specs = []
    calls = [i for i in md.disasm(target, caller) if i.mnemonic == "call"]
    assert len(calls) == len(fields) == 5
    for (off, kind, name, add), dest, ins in zip(fields, [split, slot, dying, bridge, unwind], calls):
        assert kind == (9 if dest == slot else 4) and add == -4
        assert ins.address + ins.size == caller + off + 4
        pred = i32(dest + add - caller - off)
        print(off, kind, name, add, hex(dest), pred.hex())
        specs.append((off, bytes(4), pred))
    diff = compare(src, target, specs)
    assert len(diff) == 18 and len(src) - len(diff) == windows[caller]["raw_equal_bytes"]
    print("caller raw offsets", diff)
    reject(src, target, specs, fields[1][0])
    print("verified 350 caller bytes conditional on three peer assignments and 165 native bytes")


image = node.read_bytes()
assert sha(image) == digest
print("RE-002 #3929 node115", digest)
provenance()
with open("work/index/node-115-fde.tsv") as f:
    fdes = {int(r["start_va"], 16): r for r in csv.DictReader(f, delimiter="\t")}
windows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_text())["windows"]
           if r["target"] == "node115"}
rust, default, c0 = build("base", [])
rust2, stats, c1 = build("stats", ["stats"])
rust3, both, c2 = build("both", ["stats", "profiling"])
assert rust == rust2 == rust3 and default == stats
assert len(default[0]) == 152 and bytes.fromhex("f7c7ff0f0000") not in default[0]
print("default and stats", default[0].hex(), default[1])
with node.open("rb") as stream:
    elf = ELFFile(stream)
    section = elf.get_section_by_name(".text")
    base, text = section["sh_addr"], section.data()
    control_check([("base", c0, (False, False)), ("stats", c1, (False, True)),
                   ("both", c2, (True, True))])
    caller_check(rust, native_check(both))
