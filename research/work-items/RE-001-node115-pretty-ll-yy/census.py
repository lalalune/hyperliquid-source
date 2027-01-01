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
import unwind_compare_115 as unwind
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(ROOT)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WINDOW_PREFIX = "node115-pretty-ll-yy-"

# ELF start, dispatcher tail jump, payload method, tag data, literal.
CASES = [(0x4595500, 0x46b93ab, 0x44bb100, 0x7da320, "LL"),
         (0x4596460, 0x46ba1c5, 0x46cf1e0, 0x7da334, "YY")]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(test=False):
    functions, tags, frames = {}, {}, {}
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
            obj = unwind.Object(path.read_bytes())
            for syms, sh, off, length in obj.functions():
                for name in syms:
                    if any(key in name for key in ("8emit_tag", "12emit_dynamic")):
                        frames[name] = obj.frame(sh, off)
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
                        if any(key in sym.name for key in ("8emit_tag", "12emit_dynamic")):
                            for offset, line in [(len(body)-23, 2022), (len(body)-10, 2032)]:
                                location, = [nm for p, k, _, nm in refs if p == offset and k == 2]
                                loc = elf.get_section_by_name(location).data()
                                assert struct.unpack_from("<II", loc, 16) == (line, 9)
                            if "8emit_tag" in sym.name:
                                literal, = [nm for p, k, add, nm in refs if p == 239 and k == 2 and add == -4]
                                tags[sym.name] = elf.get_section_by_name(literal).data()
                        functions[sym.name] = body, refs

    main, = [k for k in functions if k.startswith("_ZN16pretty_tag_probe4main")]
    names = [q[-1] for q in functions[main][1]]
    assert len(names) == len(set(names)) == len(CASES)

    assert tags == {names[1]: b"YY"}
    return [(k, *functions[k], frames[k]) for k in names]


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
    image = unwind.Image(node, unwind.TARGET_NAMES)
    registry = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
                if w["target"] == "node115"}
    caller = 0x46b9320
    assert fdes[caller]["end"] == 0x46bae39
    branches = {p: o for p, _, m, o in cs.disasm_lite(
        node[caller-4096:fdes[caller]["end"]-4096], caller) if m == "jmp"}
    for loc, line in [(0x6493878, 2022), (0x6493848, 2032)]:
        assert node[dyn[loc]:dyn[loc]+59].endswith(b"z_vendor/serde_json/src/ser.rs")
        assert struct.unpack_from("<QII", node, loc+8-8192) == (59, line, 9)
    for index, (case, witness) in enumerate(zip(CASES, witnesses, strict=True)):
        a, site, payload, literal, tag = case
        symbol, obj, fields, frame = witness
        target_frame = image.frame(a)
        result = unwind.cause(frame, target_frame)
        assert result == ("equal" if tag == "LL" else "padding")
        assert unwind.cause(dict(frame, range=len(obj)-1), target_frame) == "range"
        dynamic = tag == "LL"
        inner = None
        if dynamic:
            assert node[site-37-4096:site-33-4096] == bytes.fromhex("4883c308")
            assert node[site-21-4096:site-12-4096] == bytes.fromhex("4889f74889c64889d9")
            callee = registry[payload]
            assert "OutcomeDeployOperation" in callee["label"] and callee["end"] == fdes[payload]["end"]
            assert callee["target_body_sha256"] == sha(node[payload-4096:callee["end"]-4096])
            inner = callee["id"]
        else:
            assert fdes[payload]["end"] == 0x46d0468
            table = 0x7d7b04
            targets = [table + x for x in struct.unpack_from("<7i", node, table)]
            assert targets == [0x46cf225, 0x46cf40a, 0x46cf30a, 0x46cf38a,
                               0x46cf28a, 0x46cf485, 0x46cf4aa]
            for pc, text in [(0x46cf215, None), (0x46cf86f, b"D"), (0x46cf40a, b"Q"),
                             (0x46cf30a, b"C"), (0x46cf38a, b"P"), (0x46cf28a, b"G"),
                             (0x46cf485, b"O"), (0x46cf4aa, b"E"), (0x46cf502, b"token"),
                             (0x46cf59b, b"technicalStaker"), (0x46cf629, b"treasuryStaker"),
                             (0x46cf64c, b"treasuryEvmAddress"), (0x46cf66f, b"evmRebalanceContract")]:
                instr = node[pc-4096:pc-4096+7]
                assert instr[1] == 0x8d and instr[2] & 0xc7 == 5
                ref = pc + 7 + struct.unpack_from("<i", instr, 3)[0]
                if text is None:
                    assert ref == table
                else:
                    assert node[ref:ref+len(text)] == text
            assert node[site-22-4096:site-4096][:10] == bytes.fromhex("4883c3084889f74889de")
        end = fdes[a]["end"]
        assert end == ledger[a] == a + len(obj) and fdes[a]["lsda"] is None
        assert ("12emit_dynamic" if dynamic else "8emit_tag") in symbol
        target = node[a-4096:end-4096]
        assert branches[site] == hex(a) and node[site-4096] == 0xe9
        assert node[literal:literal+len(tag)] == tag.encode()
        lea = site - 33 if dynamic else a + 236
        assert node[lea-4096:lea-4096+3] == bytes.fromhex("488d05" if dynamic else "488d35")
        assert lea + 7 + struct.unpack_from("<i", node, lea-4096+3)[0] == literal
        assert node[lea-4096+7:lea-4096+12] == bytes.fromhex("ba02000000")
        assert all(q in fdes for q in (0x43bd910, 0x46708b0, payload))
        bindings = {"memcpy": 0x64df508, "do_reserve_and_handle": 0x43bd910,
                    "format_escaped_str_contents": 0x46708b0, f"Row{index}$": payload,
                    "panic_const_sub": 0x64df848, "panic_const_add": 0x64df520}
        data = {len(obj)-23: 0x6493878, len(obj)-10: 0x6493848}

        if not dynamic:
            data[239] = literal
            assert struct.unpack_from("<Q", target, 322)[0] == (1 << 63) + 20
            assert target[368:372] == b"null"
        expected = []
        for p, kind, d, name in fields:
            assert d == -4 and obj[p:p+4] == bytes(4)
            if kind == 2:
                expected.append(data[p])
            else:
                role, = [k for k in bindings if k in name]
                assert kind == (9 if role.startswith(("memcpy", "panic")) else 4), (p, kind, name)
                expected.append(bindings[role])
        assert len(fields) == (17 if dynamic else 19) and set(expected) == {*bindings.values(), *data.values()}
        assert destinations(a, target, fields) == expected, (hex(a),fields,destinations(a,target,fields),expected)
        rels = [dict(offset=p, kind=k, width=4, addend=d) for p, k, d, _ in fields]
        cmp = byte_progress.compare(obj, target, rels)
        assert cmp["relocation_qualified"], (hex(a), len(obj), cmp["non_relocation_difference_offsets"][:10])
        bad = bytearray(target)
        bad[0] ^= 1
        assert not byte_progress.compare(obj, bad, rels)["relocation_qualified"]
        bad = bytearray(target)
        bad[fields[0][0]] ^= 1
        assert byte_progress.compare(obj, bad, rels)["relocation_qualified"]
        assert destinations(a, bad, fields) != expected
        records.append(dict(start=a, end=end, fde=hex(fdes[a]["fde"]), caller=hex(caller),
                            unwind=result, source_cfa=frame["cfa"].hex(), target_cfa=target_frame["cfa"].hex(),
                            inner_window=inner,
                            site=hex(site), tag=tag, payload=hex(payload), literal=hex(literal), symbol=symbol,
                            source_offset=len(blob), source_body_sha256=sha(obj),
                            target_body_sha256=sha(target), comparison=cmp, relocations=rels,
                            symbols=[q[3] for q in fields], destinations=list(map(hex, expected))))
        blob.extend(obj)
    return bytes(blob), dict(target_sha256=SHA, bodies_sha256=sha(blob),
                             summary=byte_progress.summarize([r["comparison"] for r in records]),
                             records=records)


def build_delta(records, bodies_sha, census_sha):
    bodies, ev = str(HERE / "bodies.bin"), str(HERE / "census.json")
    windows = []
    for i, r in enumerate(records):
        a, end = r["start"], r["end"]
        if r["source_offset"] < 0: raise ValueError("negative source offset")
        windows.append(dict(
            id=WINDOW_PREFIX + f"{a:x}", label=f"serde_json 1.0.154 pretty newtype variant {r['tag']} at {a:#x}",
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
