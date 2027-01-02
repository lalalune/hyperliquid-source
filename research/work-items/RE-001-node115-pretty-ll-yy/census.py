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
        if not (sha(src.read_bytes()) == "f2b8cc0b97e30c49dbc58698fa22c14a7d56ea616cdb57b067835a59af49a75f"):
            raise AssertionError()
        lines = src.read_text().splitlines(keepends=True)
        for line in [189, 232]:
            if not (lines[line-1].strip() == "#[inline]"):
                raise AssertionError()
            lines[line-1] = "    #[inline(always)]\n"
        if not (lines[2068].startswith("fn format_escaped_str<")):
            raise AssertionError()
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
                        if not (sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]):
                            raise AssertionError()
                        body, refs = sections[sec.name]
                        if any(key in sym.name for key in ("8emit_tag", "12emit_dynamic")):
                            for offset, line in [(len(body)-23, 2022), (len(body)-10, 2032)]:
                                location, = [nm for p, k, _, nm in refs if p == offset and k == 2]
                                loc = elf.get_section_by_name(location).data()
                                if not (struct.unpack_from("<II", loc, 16) == (line, 9)):
                                    raise AssertionError()
                            if "8emit_tag" in sym.name:
                                literal, = [nm for p, k, add, nm in refs if p == 239 and k == 2 and add == -4]
                                tags[sym.name] = elf.get_section_by_name(literal).data()
                        functions[sym.name] = body, refs

    main, = [k for k in functions if k.startswith("_ZN16pretty_tag_probe4main")]
    names = [q[-1] for q in functions[main][1]]
    if not (len(names) == len(set(names)) == len(CASES)):
        raise AssertionError()

    if not (tags == {names[1]: b"YY"}):
        raise AssertionError()
    return [(k, *functions[k], frames[k]) for k in names]


def destinations(start, body, fields):
    return [start + p + 4 + struct.unpack_from("<i", body, p)[0] for p, *_ in fields]


def measure():
    node = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(node) == SHA):
        raise AssertionError()
    fdes = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    with Path("artifacts/node/115/hl-node").open("rb") as f:
        elf = ELFFile(f)
        dyn = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
        for name, delta in [(".text", 4096), (".data.rel.ro", 8192), (".rodata", 0)]:
            sec = elf.get_section_by_name(name)
            if not (sec["sh_addr"] - sec["sh_offset"] == delta):
                raise AssertionError()
    with (Path("research/work-items") / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(a, 16): int(b, 16) for a, b, *_, owner in csv.reader(f, delimiter="\t") if not owner}


    with Path("artifacts/node/115/hl-node").open("rb") as f:
        elf = ELFFile(f)
        glob, = [r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                 if r["r_offset"] == 0x64df508]
        if not (glob["r_info_type"] == 6):
            raise AssertionError()
        if not (elf.get_section_by_name(".dynsym").get_symbol(glob["r_info_sym"]).name == "memcpy"):
            raise AssertionError()
    if not (dyn[0x64df848] == 0x1681e40 and dyn[0x64df520] == 0x1681da0):
        raise AssertionError()
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    witnesses = build(True)
    if not (witnesses == build()):
        raise AssertionError()
    records, blob = [], bytearray()
    image = unwind.Image(node, unwind.TARGET_NAMES)
    registry = {w["start"]: w for w in byte_progress.load_registry(ROOT)["windows"]
                if w["target"] == "node115"}
    caller = 0x46b9320
    if not (fdes[caller]["end"] == 0x46bae39):
        raise AssertionError()
    branches = {p: o for p, _, m, o in cs.disasm_lite(
        node[caller-4096:fdes[caller]["end"]-4096], caller) if m == "jmp"}
    for loc, line in [(0x6493878, 2022), (0x6493848, 2032)]:
        if not (node[dyn[loc]:dyn[loc]+59].endswith(b"z_vendor/serde_json/src/ser.rs")):
            raise AssertionError()
        if not (struct.unpack_from("<QII", node, loc+8-8192) == (59, line, 9)):
            raise AssertionError()
    for index, (case, witness) in enumerate(zip(CASES, witnesses, strict=True)):
        a, site, payload, literal, tag = case
        symbol, obj, fields, frame = witness
        target_frame = image.frame(a)
        result = unwind.cause(frame, target_frame)
        if not (result == ("equal" if tag == "LL" else "padding")):
            raise AssertionError()
        if not (unwind.cause(dict(frame, range=len(obj)-1), target_frame) == "range"):
            raise AssertionError()
        dynamic = tag == "LL"
        inner = None
        if dynamic:
            if not (node[site-37-4096:site-33-4096] == bytes.fromhex("4883c308")):
                raise AssertionError()
            if not (node[site-21-4096:site-12-4096] == bytes.fromhex("4889f74889c64889d9")):
                raise AssertionError()
            callee = registry[payload]
            if not ("OutcomeDeployOperation" in callee["label"] and callee["end"] == fdes[payload]["end"]):
                raise AssertionError()
            if not (callee["target_body_sha256"] == sha(node[payload-4096:callee["end"]-4096])):
                raise AssertionError()
            inner = callee["id"]
        else:
            if not (fdes[payload]["end"] == 0x46d0468):
                raise AssertionError()
            table = 0x7d7b04
            targets = [table + x for x in struct.unpack_from("<7i", node, table)]
            if not (targets == [0x46cf225, 0x46cf40a, 0x46cf30a, 0x46cf38a,
                               0x46cf28a, 0x46cf485, 0x46cf4aa]):
                raise AssertionError()
            for pc, text in [(0x46cf215, None), (0x46cf86f, b"D"), (0x46cf40a, b"Q"),
                             (0x46cf30a, b"C"), (0x46cf38a, b"P"), (0x46cf28a, b"G"),
                             (0x46cf485, b"O"), (0x46cf4aa, b"E"), (0x46cf502, b"token"),
                             (0x46cf59b, b"technicalStaker"), (0x46cf629, b"treasuryStaker"),
                             (0x46cf64c, b"treasuryEvmAddress"), (0x46cf66f, b"evmRebalanceContract")]:
                instr = node[pc-4096:pc-4096+7]
                if not (instr[1] == 0x8d and instr[2] & 0xc7 == 5):
                    raise AssertionError()
                ref = pc + 7 + struct.unpack_from("<i", instr, 3)[0]
                if text is None:
                    if not (ref == table):
                        raise AssertionError()
                else:
                    if not (node[ref:ref+len(text)] == text):
                        raise AssertionError()
            if not (node[site-22-4096:site-4096][:10] == bytes.fromhex("4883c3084889f74889de")):
                raise AssertionError()
        end = fdes[a]["end"]
        if not (end == ledger[a] == a + len(obj) and fdes[a]["lsda"] is None):
            raise AssertionError()
        if not (("12emit_dynamic" if dynamic else "8emit_tag") in symbol):
            raise AssertionError()
        target = node[a-4096:end-4096]
        if not (branches[site] == hex(a) and node[site-4096] == 0xe9):
            raise AssertionError()
        if not (node[literal:literal+len(tag)] == tag.encode()):
            raise AssertionError()
        lea = site - 33 if dynamic else a + 236
        if not (node[lea-4096:lea-4096+3] == bytes.fromhex("488d05" if dynamic else "488d35")):
            raise AssertionError()
        if not (lea + 7 + struct.unpack_from("<i", node, lea-4096+3)[0] == literal):
            raise AssertionError()
        if not (node[lea-4096+7:lea-4096+12] == bytes.fromhex("ba02000000")):
            raise AssertionError()
        if not (all(q in fdes for q in (0x43bd910, 0x46708b0, payload))):
            raise AssertionError()
        bindings = {"memcpy": 0x64df508, "do_reserve_and_handle": 0x43bd910,
                    "format_escaped_str_contents": 0x46708b0, f"Row{index}$": payload,
                    "panic_const_sub": 0x64df848, "panic_const_add": 0x64df520}
        data = {len(obj)-23: 0x6493878, len(obj)-10: 0x6493848}

        if not dynamic:
            data[239] = literal
            if not (struct.unpack_from("<Q", target, 322)[0] == (1 << 63) + 20):
                raise AssertionError()
            if not (target[368:372] == b"null"):
                raise AssertionError()
        expected = []
        for p, kind, d, name in fields:
            if not (d == -4 and obj[p:p+4] == bytes(4)):
                raise AssertionError()
            if kind == 2:
                expected.append(data[p])
            else:
                role, = [k for k in bindings if k in name]
                if not (kind == (9 if role.startswith(("memcpy", "panic")) else 4)):
                    raise AssertionError((p, kind, name))
                expected.append(bindings[role])
        if not (len(fields) == (17 if dynamic else 19) and set(expected) == {*bindings.values(), *data.values()}):
            raise AssertionError()
        if not (destinations(a, target, fields) == expected):
            raise AssertionError((hex(a),fields,destinations(a,target,fields),expected))
        rels = [dict(offset=p, kind=k, width=4, addend=d) for p, k, d, _ in fields]
        cmp = byte_progress.compare(obj, target, rels)
        if not (cmp["relocation_qualified"]):
            raise AssertionError((hex(a), len(obj), cmp["non_relocation_difference_offsets"][:10]))
        bad = bytearray(target)
        bad[0] ^= 1
        if not (not byte_progress.compare(obj, bad, rels)["relocation_qualified"]):
            raise AssertionError()
        bad = bytearray(target)
        bad[fields[0][0]] ^= 1
        if not (byte_progress.compare(obj, bad, rels)["relocation_qualified"]):
            raise AssertionError()
        if not (destinations(a, bad, fields) != expected):
            raise AssertionError()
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
    if not (__debug__):
        raise AssertionError()
    blob, doc = measure()
    print(doc["summary"])
    for name, data in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=1)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(data)
        else:
            if not (data == (HERE / name).read_bytes()):
                raise AssertionError(name)
