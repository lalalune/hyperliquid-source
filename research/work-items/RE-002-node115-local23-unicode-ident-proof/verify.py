"""Offline host XID and disjoint placement of the two JSON Chain seed readers."""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

assert __debug__, "run without -O"
NODE = Path("src/node-runtime")
OLD = Path("research/work-items/RE-012-node115-third-json-readers")
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CARGO = ["cargo", "+1.95.0"]
GOSSIP, CHAIN, VISIT = 0x5261d90, 0x57c23c0, 0x57c3470
OBJECT, STRING, PEER = 0x525d780, 0x525dbb0, 0x525da90


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(args, **kwargs):
    p = subprocess.run(args, capture_output=True, text=True, **kwargs)
    if p.returncode:
        raise RuntimeError(p.stderr[-1600:])
    return p.stdout


def graph(tmp):
    # Cargo must be able to resolve the actual relative paths, including patches.
    copy = tmp / NODE
    copy.mkdir(parents=True)
    for p in sorted(Path("src").iterdir()):
        if p.is_dir() and p != NODE:
            (copy.parent / p.name).symlink_to(p.resolve())
    for name in ("src", "vendor", "tests"):
        (copy / name).symlink_to((NODE / name).resolve())
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copy(NODE / name, copy)
    tree = CARGO + ["tree", "--offline", "--edges", "normal,build", "--prefix",
                    "none", "--format", "{p} {f}", "-i", "unicode-ident"]
    out = run(tree, cwd=copy)
    assert run(tree + ["--locked"], cwd=copy) == out
    for line in dict.fromkeys(out.splitlines()):
        if not line.endswith(" (*)") and line.startswith(("unicode-ident ", "proc-macro2 ", "syn ", "serde_derive ", "serde ")):
            print("host graph", re.sub(r" \(/[^)]*\)", "", line).strip())
    def packages(path):
        return {p["name"]: p for p in tomllib.loads((path / "Cargo.lock").read_text())["package"]}
    before, after = packages(NODE), packages(copy)
    changed = sorted(k for k in before.keys() | after.keys() if before.get(k) != after.get(k))
    assert changed in ([], ["node115-db", "shlex"])
    if changed:
        assert after["shlex"]["version"] == "1.3.0"
        assert set(after["node115-db"]["dependencies"]) - set(before["node115-db"]["dependencies"]) == {"shlex"}
    print("scratch lock delta", changed)
    for name in ("unicode-ident", "proc-macro2", "syn", "serde_derive", "serde"):
        assert before[name] == after[name] == packages(OLD)[name]
    for name in ("proc-macro2", "syn"):
        assert "unicode-ident" in after[name]["dependencies"]
        assert name in after["serde_derive"]["dependencies"]
    assert "serde_derive" in after["serde"]["dependencies"]
    assert "derive" in tomllib.loads((NODE / "Cargo.toml").read_text())["dependencies"]["serde"]["features"]
    other = run(CARGO + ["tree", "--offline", "--locked", "-e", "normal,no-proc-macro"],
                cwd=copy)
    assert "unicode-ident " not in other
    print("normal excluding proc macros: no unicode-ident")
    for src in (NODE / "src/cli.rs", OLD / "src/main.rs"):
        names = re.search(r"pub enum Chain\s*\{([^}]+)", src.read_text())[1]
        assert names.replace(",", " ").split() == ["Local", "Sandbox", "Testnet", "Mainnet"]
    assert "pub chain: Chain," in (NODE / "src/gossip_config/file.rs").read_text()


def build(tmp, image):
    crate = NODE / "vendor/unicode-ident-1.0.27"
    for root in (NODE, OLD):
        manifest = tomllib.loads((root / "Cargo.toml").read_text())
        patch = manifest["patch"]["crates-io"]["unicode-ident"]["path"]
        assert (root / patch).resolve() == crate.resolve()
    sums = json.loads((crate / ".cargo-checksum.json").read_text())
    for f, h in sums["files"].items():
        assert sha((crate / f).read_bytes()) == h
    print("vendor files", len(sums["files"]), "package metadata", sums["package"])
    assert "features" not in tomllib.loads((crate / "Cargo.toml").read_text())
    for name in ("proc-macro2-1.0.107/src/fallback.rs", "syn-3.0.10/src/ident.rs"):
        src = (NODE / "vendor" / name).read_text()
        assert all("unicode_ident::is_xid_" + fn in src for fn in ("start", "continue"))
    for p in (Path("research/work-items/RE-002-node115-vendor-inventory/inventory.json"),
              Path("research/work-items/RE-002-build-provenance/provenance-115.json"), TARGET):
        data = image if p == TARGET else p.read_bytes()
        assert not re.search(rb"unicode[-_]ident", data)
    print("unicode[-_]ident absent: inventory, provenance-115, ELF")
    run(CARGO + ["rustc", "--locked", "--offline", "--release", "-j2", "--quiet",
                 "--manifest-path", OLD / "Cargo.toml", "--target-dir", tmp / "build",
                 "--", "-Csave-temps", "-Clinker=true"],
        env=dict(os.environ, CARGO_INCREMENTAL="0", CARGO_PROFILE_RELEASE_CODEGEN_UNITS="8",
                 RUSTFLAGS="-Csymbol-mangling-version=v0"))
    deps = tmp / "build/release/deps"
    so, = deps.glob("libserde_derive-*.so")
    host = so.read_bytes()
    tables = re.findall(r"static (\w+): Align\d+<\[u8; (\d+)\]> = Align\d+\(\[(.*?)\]\);",
                        (crate / "src/tables.rs").read_text(), re.S)
    assert len(tables) == 3
    for name, n, s in tables:
        raw = bytes(int(x, 0) for x in s.split(",") if x.strip())
        assert len(raw) == int(n) and host.count(raw) == 1 and raw not in image
        print(name, n, sha(raw), "serde_derive.so=1 node=0")
    return deps


def objects(deps):
    result = {}
    for p in deps.glob("third*third_json_readers.*cgu.*.rcgu.o"):
        with p.open("rb") as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name(".symtab")
            for sym in syms.iter_symbols():
                if sym["st_info"]["type"] != "STT_FUNC":
                    continue
                name = sym.name
                if "5Chain" in name and "12variant_seed" in name:
                    va = STRING if "17UnitVariantAccess" in name else OBJECT
                elif "5Chain" in name and "9visit_str" in name:
                    va = VISIT
                elif "5Chain" in name and "11deserialize" in name and "7StrRead" in name:
                    va = CHAIN
                elif "GossipConfigInner" in name and "deserialize_struct" in name:
                    va = GOSSIP
                else:
                    continue
                section = elf.get_section(sym["st_shndx"])
                assert sym["st_size"] == len(section.data()) and va not in result
                fields = {}
                for r in elf.get_section_by_name(".rela" + section.name).iter_relocations():
                    z = syms.get_symbol(r["r_info_sym"])
                    fields[r["r_offset"]] = (r["r_info_type"], r["r_addend"], z.name)
                result[va] = section.data(), fields, name
    assert set(result) == {GOSSIP, CHAIN, OBJECT, STRING, VISIT}, result.keys()
    return result


def data_symbol(deps, name):
    for p in deps.glob("third*third_json_readers.*cgu.*.rcgu.o"):
        with p.open("rb") as f:
            elf = ELFFile(f)
            syms = elf.get_section_by_name(".symtab")
            for s in syms.get_symbol_by_name(name) or []:
                if s["st_shndx"] == "SHN_UNDEF":
                    continue
                sec = elf.get_section(s["st_shndx"])
                assert s["st_size"] == len(sec.data())
                r, = elf.get_section_by_name(".rela" + sec.name).iter_relocations()
                assert r["r_info_type"] == 1 and r["r_addend"] == 0
                return sec.data(), r["r_offset"], syms.get_symbol(r["r_info_sym"]).name
    raise ValueError("missing data definition")


def check(image, deps):
    obj = objects(deps)
    for va, digest in ((OBJECT, "7430e52fa4b4d086fc97fa1afdd9df30f3509a72dc80b413fcd15f1de623aeb5"),
                       (STRING, "0ccc2c9161f34b9e8f8aa2726267a864e7e984ea332301ac5b0e89fe284d145e")):
        assert sha(obj[va][0]) == digest
    with TARGET.open("rb") as f:
        elf = ELFFile(f)
        assert elf["e_machine"] == "EM_X86_64"
        sections = [elf.get_section_by_name(n) for n in
                    (".text", ".rodata", ".data.rel.ro", ".eh_frame", ".got")]
        rel = {r["r_offset"]: r["r_addend"] for r in
               elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 8}

    def read(a, n, section=".text"):
        s, = [s for s in sections if s.name == section and
              s["sh_addr"] <= a <= s["sh_addr"] + s["sh_size"] - n]
        i = a - s["sh_addr"] + s["sh_offset"]
        return image[i:i+n]

    fdes = {}
    with open("work/index/node-115-fde.tsv") as rows:
        next(rows)
        for line in rows:
            a, end, n, sec, record, *_ = line.split()
            if sec == ".text":
                fdes[int(a, 16)] = int(n), int(record, 16)
    catalogue = {r["start"]: r for r in
                 json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]}

    def body(a):
        n, frame = fdes[a]
        delta, size = struct.unpack("<iI", read(frame+8, 8, ".eh_frame"))
        assert frame + 8 + delta == a and size == n
        b = read(a, n)
        assert catalogue[a]["bytes"] == n and sha(b) == catalogue[a]["target_body_sha256"]
        return b

    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def references(a):
        b = body(a)
        ins = list(md.disasm(b, a))
        assert sum(i.size for i in ins) == len(b)
        starts = {i.address for i in ins}
        refs = {}
        for i in ins:
            for op in i.operands:
                if op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                    refs[i.address] = i.address + i.size + op.mem.disp
                if op.type == cs.x86.X86_OP_IMM and (i.group(cs.CS_GRP_JUMP) or i.mnemonic == "call"):
                    if a <= op.imm < a+len(b):
                        assert op.imm in starts
                    else:
                        refs[i.address] = op.imm
        return refs

    for va, (raw, fields, _) in sorted(obj.items()):
        dest = body(va)
        mask = {x+j for x in fields for j in range(4)}
        diff = [i for i, (u, v) in enumerate(zip(raw, dest)) if u != v]
        assert len(raw) == len(dest) and set(diff) <= mask
        print(hex(va), catalogue[va]["id"], len(raw), "outside", len(raw)-len(mask),
              "raw differences", len(diff), "target", sha(dest))
        if va in (OBJECT, STRING):
            print("catalogue raw equal", catalogue[va]["raw_equal_bytes"],
                  "fresh unplaced equal", len(raw)-len(diff))
            print("object", sha(raw), raw.hex())
            print("offsets", *diff)
            print("target", dest.hex())
        if va in (GOSSIP, CHAIN):
            edges = references(va)
            for child in ((CHAIN,) if va == GOSSIP else (OBJECT, STRING)):
                sites = [va+x-1 for x, (t, k, name) in fields.items()
                         if (t, k, name) == (4, -4, obj[child][2])]
                assert len(sites) == (2 if va == GOSSIP else 1)
                assert all(edges[s] == child and read(s, 1) == b"\xe8" for s in sites)
                print("caller", *map(hex, sites), "->", hex(child))

    # Resolve the visitor independently of both measured bodies.
    raw, fields, _ = obj[VISIT]
    assert set(fields) == {112, 134}
    assert "unknown_variant" in fields[134][2]
    def matches(a):
        b = read(a, len(raw))
        return all(b[i] == x for i, x in enumerate(raw) if not (112 <= i < 116 or 134 <= i < 138))
    hits = [a for a, (n, _) in fdes.items() if n == len(raw) and matches(a)]
    print("visit_str candidates", *map(hex, hits))
    assert len(hits) == 4 and min(hits, key=lambda a: abs(a-CHAIN)) == VISIT
    visit_refs = references(VISIT)
    assert set(visit_refs.values()) == {0x64b0908, 0x4effa40}
    assert "unknown_variant" in catalogue[0x4effa40]["label"]
    for j, name in enumerate((b"Local", b"Sandbox", b"Testnet", b"Mainnet")):
        addr = 0x64b0908 + 16*j
        assert read(addr+8, 8, ".data.rel.ro") == struct.pack("<Q", len(name))
        assert read(rel[addr], len(name), ".rodata") == name
    print("visitor names Local Sandbox Testnet Mainnet via 0x64b0908; unknown_variant 0x4effa40")

    peer = references(PEER)
    sites = {"peek_error": 0x525daf8, "parse_str": 0x525db22,
             "peek_invalid_type": 0x525db74, "fix_position": 0x525db95,
             "location": 0x525db9c, "panic_const_add_overflow": 0x525dba3}
    placement = {name: peer[site] for name, site in sites.items()}
    for name, site in sites.items():
        dest = peer[site]
        print("peer", hex(site), name, hex(dest))
        if name in ("parse_str", "panic_const_add_overflow"):
            assert read(dest, 8, ".got") == bytes(8)
            dest = rel[dest]
            print(" RELATIVE", hex(dest))
        if name != "location":
            body(dest)
            assert ("overflow_panic" if name.startswith("panic") else name) in catalogue[dest]["label"]
    placement["visit_str"] = VISIT
    _, fields, _ = obj[STRING]
    loc, off, _ = data_symbol(deps, fields[281][2])
    assert fields[281] == obj[OBJECT][1][357]
    assert off == 0 and struct.unpack_from("<II", loc, 16) == (597, 9)
    address = placement["location"]
    n, line, col = struct.unpack("<QII", read(address+8, 16, ".data.rel.ro"))
    assert read(rel[address], n, ".rodata").endswith(b"/serde_json/src/read.rs")
    assert (line, col) == (570, 9)
    print("read.rs object 597:9 target 570:9 (different)")

    vt, off, method = data_symbol(deps, fields[238][2])
    assert off == 24 and len(vt) == 32 and "5Chain" in method and "8Expected3fmt" in method
    # Adjacent ZST Expected tables in reader order. Check the actual method and literal.
    slot = peer[0x525db65] + len(vt)
    assert read(slot, len(vt), ".data.rel.ro") == vt
    assert read(peer[0x525db65], len(vt), ".data.rel.ro") == vt
    assert all(slot+i not in rel for i in (0, 8, 16))
    fmt = rel[slot+off]
    literal, = references(fmt).values()
    assert read(literal, 18, ".rodata") == b"variant identifier"
    assert read(literal-10, 10, ".rodata") == b"enum Chain"
    assert body(fmt)[18:] == bytes.fromhex("ba12000000ffe0")
    print("Expected", hex(slot), "RELATIVE+24", hex(fmt), "literal", hex(literal))
    placement["Expected"] = slot

    for va in (OBJECT, STRING):
        raw, fields, _ = obj[va]
        refs = references(va)
        expected = {}
        for x, (kind, add, name) in fields.items():
            if kind == 2:
                role = "Expected" if x == 238 else "location"
            else:
                role, = [k for k in placement if k in name]
            assert kind == (9 if role in ("parse_str", "panic_const_add_overflow")
                            else 2 if role in ("Expected", "location") else 4)
            assert add == -4 and raw[x:x+4] == bytes(4)
            dest = placement[role]
            expected[x] = struct.pack("<i", dest + add - (va+x))
            print(hex(va), x, {2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[kind],
                  add, role, hex(dest), expected[x].hex())
        assert len(refs) == len(expected)
        assert set(refs.values()) == {va+x+4+int.from_bytes(v, "little", signed=True)
                                      for x, v in expected.items()}

        def compare(candidate):
            # Compare fields individually. No target operands enter the predictions.
            return len(candidate) == len(raw) and all(
                candidate[i] == value for i, value in enumerate(raw)
                if not any(x <= i < x+4 for x in expected)
            ) and all(candidate[x:x+4] == value for x, value in expected.items())

        target = body(va)
        assert compare(target)
        x, = [i for i, (_, _, name) in fields.items() if "visit_str" in name]
        wrong = bytearray(target)
        struct.pack_into("<i", wrong, x, 0x46826b0 - (va+x+4))
        assert 0x46826b0 in hits and not compare(wrong)
        assert not compare(bytes([target[0]^1]) + target[1:])
        print(hex(va), "all", len(raw), "predicted; wrong visitor and opcode rejected")


if __name__ == "__main__":
    image = TARGET.read_bytes()
    assert sha(image) == SHA
    print("node115", SHA)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        graph(Path(tmp))
        check(image, build(Path(tmp), image))
