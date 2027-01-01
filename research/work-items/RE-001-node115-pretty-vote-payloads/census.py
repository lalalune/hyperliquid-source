"""Offline node 115 Pretty JSON variant writers comparison. Run from the checkout root."""
import csv
import shutil
import hashlib
import json
from pathlib import Path
import os
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-pretty-vote-payloads-"

# ELF start, dispatcher transfer, payload method, tag data, literal.
CASES = [
    (0x4596820, 0x46b937c, 0x466fe10, 0x7da362, "qqq"),
    (0x4596ba0, 0x46baa91, 0x46aee10, 0x7da350, "kkk"),
    (0x4599e20, 0x46b93f6, 0x46aee10, 0x7da356, "mmm"),
    (0x459a5b0, 0x46ba3c0, 0x45f8db0, 0x7d9f89, "l"),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def payload_name(index):
    return ("6window17h", "4mode17h", "4mode17h", "9write_set17h")[index]


def build(test=False):
    functions, tags = {}, {}
    with TemporaryDirectory(dir="work") as out:
        vendor = ROOT / "src/node-runtime/vendor"
        tmp = Path(out)
        shutil.copyfile(HERE / "Cargo.toml.in", tmp / "Cargo.toml")
        shutil.copyfile(HERE / "Cargo.lock", tmp / "Cargo.lock")
        shutil.copytree(HERE / "src", tmp / "src")
        shutil.copytree(vendor / "serde_json-1.0.154", tmp / "json")
        src = tmp / "json/src/ser.rs"
        assert sha(src.read_bytes()) == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f"
        lines = src.read_text().splitlines(keepends=True)
        for line in [189, 232]:
            assert lines[line-1].strip() == "#[inline]"
            lines[line-1] = "    #[inline(always)]\n"
        assert lines[2068].startswith("fn format_escaped_str<")
        assert lines[2078].startswith("fn format_escaped_str_contents<")
        lines.insert(2078, "#[inline(never)]\n")
        lines.insert(2068, "#[inline(always)]\n")
        src.write_text("".join(lines) + "\n" + (HERE / "add.rs").read_text())
        cmd = ["cargo", "+1.95.0", "--config", 'source.crates-io.replace-with="vendored"',
               "--config", f'source.vendored.directory="{vendor}"']
        args = ["--offline", "--locked", "-j", "3", "--target", "x86_64-unknown-linux-gnu",
                "--manifest-path", tmp / "Cargo.toml"]
        env = dict(os.environ, CARGO_TARGET_DIR=str(Path(out).resolve()),
                   RUSTFLAGS=f"-C save-temps --remap-path-prefix={ROOT}=/src --remap-path-prefix={tmp.resolve()}=/probe")
        if test:
            subprocess.run(cmd + ["test"] + args, env=env, check=True)
        subprocess.run(cmd + ["build", "--release"] + args, env=env, check=True)
        deps = Path(out) / "x86_64-unknown-linux-gnu/release/deps"
        for path in sorted(deps.glob("pretty_tag_probe-*.pretty_tag_probe.*rcgu.o")):
            sections = {}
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
                        body, refs = sections[sec.name]
                        if "8emit_tag" in sym.name or "8emit_ref" in sym.name:
                            offset = 278 if len(body) == 887 else 256
                            literal, = [nm for p, k, add, nm in refs if p == offset and k == 2 and add == -4]
                            tags[sym.name] = elf.get_section_by_name(literal).data()
                            for back, line in [(23, 2022), (10, 2032)]:
                                location, = [nm for p, k, _, nm in refs if p == len(body)-back and k == 2]
                                loc = elf.get_section_by_name(location).data()
                                assert struct.unpack_from("<II", loc, 16) == (line, 9)
                        functions[sym.name] = body, refs

    main, = [k for k in functions if k.startswith("_ZN16pretty_tag_probe4main")]
    names = [q[-1] for q in functions[main][1]]
    assert len(names) == len(set(names)) == len(CASES)
    assert [tags[k] for k in names] == [case[-1].encode() for case in CASES]
    return [(k, *functions[k]) for k in names]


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
    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(a, 16): int(b, 16) for a, b, *_, owner in csv.reader(f, delimiter="\t") if not owner}


    with Path("artifacts/node/115/hl-node").open("rb") as f:
        elf = ELFFile(f)
        glob, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_offset"] == 0x64df508]
        assert glob["r_info_type"] == 6
        assert elf.get_section_by_name(".dynsym").get_symbol(glob["r_info_sym"]).name == "memcpy"
    assert dyn[0x64df848] == 0x1681e40 and dyn[0x64df520] == 0x1681da0
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    witnesses = build(True)
    assert witnesses == build()
    records, blob = [], bytearray()
    caller = 0x46b9320
    assert fdes[caller]["end"] == 0x46bae39
    branches = {p: o for p, _, m, o in cs.disasm_lite(
        node[caller-4096:fdes[caller]["end"]-4096], caller) if m in ("jmp", "call")}
    for loc, line in [(0x6493878, 2022), (0x6493848, 2032)]:
        assert node[dyn[loc]:dyn[loc]+59].endswith(b"z_vendor/serde_json/src/ser.rs")
        assert struct.unpack_from("<QII", node, loc+8-8192) == (59, line, 9)
    for index, (case, witness) in enumerate(zip(CASES, witnesses, strict=True)):
        a, site, payload, literal, tag = case
        symbol, obj, fields = witness
        end = fdes[a]["end"]
        borrowed = tag == "l"
        size = 850 if borrowed else 887
        offset = 256 if borrowed else 278
        assert end == ledger[a] == a + len(obj) == a + size and fdes[a]["lsda"] is None
        assert symbol.startswith("_ZN10serde_json3ser8emit_" + ("ref" if borrowed else "tag"))
        target = node[a-4096:end-4096]
        assert branches[site] == hex(a)
        pos = site - 4096
        if borrowed:
            assert node[pos] == 0xe9
            assert node[pos-22:pos-12] == bytes.fromhex("4883c3084889f74889de")
            assert node[payload-4096+17:payload-4096+23] == bytes.fromhex("4989fd488b06")
        else:
            assert node[pos] == 0xe8
            assert node[pos-14:pos] == bytes.fromhex("488b4308488b53104889f74889c6")
            jump, = list(cs.disasm_lite(node[pos+5:pos+10], site+5, count=1))
            assert jump[2:] == ("jmp", "0x46baa39")
            assert node[0x46baa39-4096:0x46baa3b-4096] == bytes.fromhex("31c0")
            assert target[364:375] == bytes.fromhex("488b7c24104c89f64889da")
        assert node[literal:literal+len(tag)] == tag.encode()
        assert target[offset+4:offset+9] == b"\xba" + struct.pack("<I", len(tag))
        assert all(q in fdes for q in (0x43bd910, 0x46708b0, payload))
        bindings = {"memcpy": 0x64df508, "do_reserve_and_handle": 0x43bd910,
                    "format_escaped_str_contents": 0x46708b0, payload_name(index): payload,
                    "panic_const_sub": 0x64df848, "panic_const_add": 0x64df520}
        data = {offset: literal, size-23: 0x6493878, size-10: 0x6493848}
        expected = []
        for p, kind, d, name in fields:
            assert d == -4 and obj[p:p+4] == bytes(4)
            if kind == 2:
                expected.append(data[p])
            else:
                role, = [k for k in bindings if k in name]
                assert kind == (9 if role.startswith(("memcpy", "panic")) else 4)
                expected.append(bindings[role])
        assert len(fields) == 18 and set(expected) == {*bindings.values(), *data.values()}
        assert destinations(a, target, fields) == expected
        rels = [dict(offset=p, kind=k, width=4, addend=d) for p, k, d, _ in fields]
        cmp = byte_progress.compare(obj, target, rels)
        assert cmp["relocation_qualified"], (hex(a), cmp)
        bad = bytearray(target)
        bad[0] ^= 1
        assert not byte_progress.compare(obj, bad, rels)["relocation_qualified"]
        bad = bytearray(target)
        bad[offset] ^= 1
        assert byte_progress.compare(obj, bad, rels)["relocation_qualified"]
        assert destinations(a, bad, fields) != expected
        records.append(dict(start=a, end=end, fde=hex(fdes[a]["fde"]), caller=hex(caller),
                            site=hex(site), tag=tag, payload=hex(payload), literal=hex(literal), symbol=symbol,
                            source_offset=len(blob), source_body_sha256=sha(obj),
                            target_body_sha256=sha(target), comparison=cmp, relocations=rels,
                            symbols=[q[3] for q in fields], destinations=list(map(hex, expected))))
        blob.extend(obj)
    return bytes(blob), dict(target_sha256=SHA, bodies_sha256=sha(blob),
                             summary=byte_progress.summarize([r["comparison"] for r in records]),
                             records=records)


def build_delta(records, bodies_sha, census_sha):
    if len({r["start"] for r in records}) != len(records): raise ValueError("duplicate start")
    bodies, ev = str(HERE / "bodies.bin"), str(HERE / "census.json")
    windows = []
    for i, r in enumerate(records):
        a, end = r["start"], r["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", label=f"serde_json 1.0.154 pretty vote variant {r['tag']} at {a:#x}",
            component="action-wire", dependency="vendored-crates",
            target="node115", start=a, end=end, target_body_sha256=r["target_body_sha256"],
            source=dict(path=bodies, encoding="binary", offset=r["source_offset"],
                        length=end-a, body_sha256=r["source_body_sha256"]),
            source_kind="rustc 1.95.0 ThinLTO object, explicit serde_json inlining and per-tag wrapper",
            boundary_basis="Full ELF FDE and complete compiler FUNC with matching entry xref and serde_json Locations",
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
