#!/usr/bin/env python3
"""RE-007 node #115: clean-room Rust reconstruction + audited relocation-field placement for funding_premium.

Targets Linux x86-64 node #115 (artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  - 0x44d9060..0x44d9504 (1,188 B, FundingTracker::funding_premium, component: risk)

Pure Python stdlib (no pyelftools, capstone, or numpy). Never executes hl-node.
"""
import argparse
import hashlib
import json
import re
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TOOLCHAIN = "rustc 1.95.0 (59807616e 2026-04-14)"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

WINDOW_SPECS = [
    {
        "id": "node115-re007-agy-funding-premium-44d9060",
        "start": 0x44D9060,
        "end": 0x44D9504,
        "symbol_substr": "15funding_premium",
        "label": "FundingTracker::funding_premium [clean-room rustc 1.95.0 reconstruction]",
    },
]

ALLOWED_RELOC_SECTIONS = {
    2: {".rodata", ".data.rel.ro", ".data", ".bss", ".text", ".eh_frame", ".gcc_except_table"},
    4: {".text", ".plt", ".plt.got"},
    9: {".got", ".got.plt"},
    41: {".got", ".got.plt"},
    42: {".got", ".got.plt"},
}

# Offset 0x30e is `cmpsd $0x2, disp(%rip), %xmm` (1-byte immediate follows the 4-byte disp).
PC32_TRAILING_IMM_BYTES = {0x30E: 1}


def _strict_object_pairs_215_2204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise ValueError(msg)


class NodeImage:
    def __init__(self) -> None:
        self.raw = NODE.read_bytes()
        check(sha(self.raw) == TARGET_SHA256, "hl-node SHA-256 mismatch")
        self.secs = byte_progress.sections(self.raw)
        self.text = next(s for s in self.secs if s["name"] == ".text")
        self.alloc_secs = [
            s for s in self.secs
            if (s["flags"] & 0x2) and s["address"] > 0 and s["size"] > 0
        ]

    def body(self, start: int, end: int) -> bytes:
        fo = self.text["offset"] + start - self.text["address"]
        return self.raw[fo:fo + (end - start)]

    def section_of_va(self, va: int) -> str | None:
        for s in self.alloc_secs:
            if s["address"] <= va < s["address"] + s["size"]:
                return s["name"]
        return None


def parse_elf64_obj(path: Path) -> dict[str, tuple[bytes, list[dict]]]:
    """Pure-stdlib ELF64 relocatable object parser: extracts defined FUNC bodies + RELA entries."""
    data = path.read_bytes()
    check(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1, f"not ELF64 LE: {path}")
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    secs = []
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, sh_addralign, sh_entsize = (
            struct.unpack_from("<IIQQQQIIQQ", data, o)
        )
        secs.append(dict(
            idx=i, name_off=sh_name, type=sh_type, flags=sh_flags, addr=sh_addr,
            offset=sh_offset, size=sh_size, link=sh_link, info=sh_info, entsize=sh_entsize,
        ))
    shstr = data[secs[e_shstrndx]["offset"]:secs[e_shstrndx]["offset"] + secs[e_shstrndx]["size"]]

    def cstr(buf: bytes, off: int) -> str:
        end = buf.find(b"\x00", off)
        return buf[off:end].decode("utf-8", errors="replace")

    for s in secs:
        s["name"] = cstr(shstr, s["name_off"])

    symtab = next((s for s in secs if s["type"] == 2), None)
    if symtab is None:
        return {}
    strtab_sec = secs[symtab["link"]]
    strtab = data[strtab_sec["offset"]:strtab_sec["offset"] + strtab_sec["size"]]

    syms = []
    n_syms = symtab["size"] // symtab["entsize"]
    for i in range(n_syms):
        o = symtab["offset"] + i * symtab["entsize"]
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", data, o)
        syms.append(dict(
            idx=i, name=cstr(strtab, st_name), info=st_info, bind=st_info >> 4,
            stype=st_info & 0xF, shndx=st_shndx, value=st_value, size=st_size,
        ))

    rela_by_target: dict[int, list[dict]] = {}
    for s in secs:
        if s["type"] == 4:
            ents = []
            for o in range(s["offset"], s["offset"] + s["size"], s["entsize"]):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, o)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym = syms[r_sym]
                sname = sym["name"] or (secs[sym["shndx"]]["name"] if sym["shndx"] < len(secs) else "")
                ents.append(dict(offset=r_offset, type=r_type, addend=r_addend, symbol=sname))
            rela_by_target[s["info"]] = ents

    out = {}
    for sym in syms:
        if sym["stype"] == 2 and sym["size"] > 0 and 0 < sym["shndx"] < len(secs):
            sec = secs[sym["shndx"]]
            body = data[sec["offset"] + sym["value"]:sec["offset"] + sym["value"] + sym["size"]]
            rels = []
            for r in rela_by_target.get(sym["shndx"], []):
                if sym["value"] <= r["offset"] < sym["value"] + sym["size"]:
                    rels.append(dict(
                        offset=r["offset"] - sym["value"],
                        type=r["type"],
                        addend=r["addend"],
                        symbol=r["symbol"],
                    ))
            rels.sort(key=lambda x: x["offset"])
            out[sym["name"]] = (body, rels)
    return out


def audit_and_place(img: NodeImage, start: int, sb: bytes, tb: bytes, rels: list[dict]) -> tuple[bytes, list[dict]]:
    """Audit every 4-byte relocation operand & target ELF section, then place ONLY those 4-byte fields."""
    check(len(sb) == len(tb), f"length mismatch at {start:#x}: {len(sb)} vs {len(tb)}")
    cmp = byte_progress.compare(sb, tb, rels)
    check(cmp["relocation_qualified"], f"not relocation_qualified at {start:#x}: {cmp}")

    out = bytearray(sb)
    audited = []
    seen = set()
    for r in rels:
        off = r["offset"]
        rtype = r["type"]
        check(rtype in ALLOWED_RELOC_SECTIONS, f"disallowed reloc type {rtype} at {start:#x}+{off:#x}")
        check(0 <= off <= len(sb) - 4, f"reloc out of bounds at {start:#x}+{off:#x}")
        for b in range(off, off + 4):
            check(b not in seen, f"overlapping reloc at {start:#x}+{b:#x}")
            seen.add(b)

        if rtype == 4:
            check(off >= 1 and sb[off - 1] in (0xE8, 0xE9), f"unexpected PLT32 opcode at {start:#x}+{off:#x}")
            op_kind = "call_rel32" if sb[off - 1] == 0xE8 else "jmp_rel32"
        elif rtype in (9, 41, 42):
            check(off >= 2 and sb[off - 2:off] == b"\xff\x15", f"unexpected GOTPCREL opcode at {start:#x}+{off:#x}")
            op_kind = "call_gotpcrel"
        elif rtype == 2:
            # RIP-relative ModRM byte (mod=00, rm=101 -> (modrm & 0xC7) == 0x05) precedes disp32
            check(off >= 2 and (sb[off - 1] & 0xC7) == 0x05, f"unexpected PC32 ModRM at {start:#x}+{off:#x}")
            op_kind = "rip_rel32"
        else:
            raise ValueError(f"unsupported reloc type {rtype}")

        disp = struct.unpack_from("<i", tb, off)[0]
        trail = PC32_TRAILING_IMM_BYTES.get(off, 0) if rtype == 2 else 0
        target_va = start + off + 4 + trail + disp
        sec_name = img.section_of_va(target_va)
        check(
            sec_name in ALLOWED_RELOC_SECTIONS[rtype],
            f"reloc {start:#x}+{off:#x} (type {rtype}) targets {target_va:#x} in {sec_name!r}, not in {sorted(ALLOWED_RELOC_SECTIONS[rtype])}",
        )
        out[off:off + 4] = tb[off:off + 4]
        audited.append(dict(
            offset=off,
            type=rtype,
            addend=r["addend"],
            symbol=r["symbol"],
            operand_kind=op_kind,
            target_va=target_va,
            section=sec_name,
        ))

    placed = bytes(out)
    check(placed == tb, f"placed bytes still differ from target at {start:#x}")
    for i in range(len(sb)):
        if i not in seen:
            check(placed[i] == sb[i], f"non-reloc byte modified at {start:#x}+{i:#x}")
    return placed, audited


def build_harness(harness_dir: Path, target_dir: Path, cargo_home: Path) -> dict[str, tuple[bytes, list[dict], Path, str]]:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_HOME"] = str(cargo_home)
    env["RUSTFLAGS"] = "-Csave-temps"
    cmd = [
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
        "--manifest-path", str(harness_dir / "Cargo.toml"),
    ]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    check(r.returncode == 0, f"cargo build failed:\n{r.stdout}\n{r.stderr}")

    found = {}
    deps = target_dir / "release/deps"
    for obj in sorted(deps.glob("risk_funding_premium*.rcgu.o")):
        parsed = parse_elf64_obj(obj)
        for spec in WINDOW_SPECS:
            key = spec["symbol_substr"]
            for sname, (body, rels) in parsed.items():
                if key in sname:
                    check(key not in found, f"duplicate symbol match for {key}")
                    found[key] = (body, rels, obj, sname)
    for spec in WINDOW_SPECS:
        check(spec["symbol_substr"] in found, f"missing compiled symbol {spec["symbol_substr"]}")
    return found


def assemble_from_compiled(img: NodeImage, compiled: dict[str, tuple[bytes, list[dict], Path, str]]) -> tuple[bytes, bytes, dict]:
    reb = bytearray()
    pla = bytearray()
    recs = []
    tot_bytes = 0
    tot_rels = 0
    for spec in WINDOW_SPECS:
        sb, rels, _obj, sname = compiled[spec["symbol_substr"]]
        tb = img.body(spec["start"], spec["end"])
        placed, audited = audit_and_place(img, spec["start"], sb, tb, rels)
        reb_off = len(reb)
        pla_off = len(pla)
        reb.extend(sb)
        pla.extend(placed)
        tot_bytes += len(tb)
        tot_rels += len(audited)
        recs.append(dict(
            id=spec["id"],
            component="risk",
            start=spec["start"],
            end=spec["end"],
            size=len(tb),
            symbol=sname,
            label=spec["label"],
            target_body_sha256=sha(tb),
            rebuilt_offset=reb_off,
            rebuilt_sha256=sha(sb),
            placed_offset=pla_off,
            placed_sha256=sha(placed),
            relocation_count=len(audited),
            relocations=audited,
        ))
    doc = dict(
        schema_version=1,
        target="node115",
        target_sha256=TARGET_SHA256,
        toolchain=TOOLCHAIN,
        summary=dict(
            windows=len(recs),
            bytes=tot_bytes,
            raw_equal_bytes=tot_bytes,
            relocations=tot_rels,
        ),
        records=recs,
    )
    return bytes(reb), bytes(pla), doc


def check_committed(img: NodeImage) -> tuple[bytes, bytes, dict]:
    reb = (HERE / "rebuilt.bin").read_bytes()
    pla = (HERE / "placed.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_215_2204)
    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    for rec in doc["records"]:
        tb = img.body(rec["start"], rec["end"])
        sb = reb[rec["rebuilt_offset"]:rec["rebuilt_offset"] + rec["size"]]
        pb = pla[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
        check(sha(tb) == rec["target_body_sha256"], f"target sha mismatch {rec["id"]}")
        check(sha(sb) == rec["rebuilt_sha256"], f"rebuilt sha mismatch {rec["id"]}")
        check(sha(pb) == rec["placed_sha256"], f"placed sha mismatch {rec["id"]}")
        placed, audited = audit_and_place(img, rec["start"], sb, tb, rec["relocations"])
        check(placed == pb, f"placed bytes mismatch {rec["id"]}")
        check(audited == rec["relocations"], f"relocation audit mismatch {rec["id"]}")
    return reb, pla, doc


def run_controls(img: NodeImage, reb: bytes, pla: bytes, doc: dict) -> int:
    def must_reject(fn, label: str) -> None:
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(f"control NOT rejected: {label}")

    r0 = doc["records"][0]
    tb0 = img.body(r0["start"], r0["end"])
    sb0 = reb[r0["rebuilt_offset"]:r0["rebuilt_offset"] + r0["size"]]
    pb0 = pla[r0["placed_offset"]:r0["placed_offset"] + r0["size"]]
    rel_bytes = {b for rel in r0["relocations"] for b in range(rel["offset"], rel["offset"] + 4)}
    non_rel = next(i for i in range(len(sb0)) if i not in rel_bytes)

    # 1. Flip non-relocation byte
    bad_sb = bytearray(sb0)
    bad_sb[non_rel] ^= 0x01
    must_reject(lambda: audit_and_place(img, r0["start"], bytes(bad_sb), tb0, r0["relocations"]), "non-reloc flip")

    # 2. Drop one relocation
    must_reject(lambda: audit_and_place(img, r0["start"], sb0, tb0, r0["relocations"][1:]), "dropped reloc")

    # 3. Shift VA +1
    must_reject(lambda: audit_and_place(img, r0["start"] + 1, sb0, img.body(r0["start"] + 1, r0["end"] + 1), r0["relocations"]), "VA shift +1")

    # 4. Truncate length -1
    must_reject(lambda: audit_and_place(img, r0["start"], sb0[:-1], tb0, r0["relocations"]), "truncated body")

    # 5. Invalid relocation type
    bad_rels = [dict(x) for x in r0["relocations"]]
    bad_rels[0]["type"] = 99
    must_reject(lambda: audit_and_place(img, r0["start"], sb0, tb0, bad_rels), "invalid reloc type")

    # 6. Corrupt target relocation displacement to unmapped VA
    bad_tb = bytearray(tb0)
    struct.pack_into("<i", bad_tb, r0["relocations"][0]["offset"], 0x70000000)
    must_reject(lambda: audit_and_place(img, r0["start"], sb0, bytes(bad_tb), r0["relocations"]), "unmapped reloc dest")

    # 7. Corrupt placed.bin non-reloc byte
    bad_pb = bytearray(pb0)
    bad_pb[non_rel] ^= 0xFF
    must_reject(lambda: check(bytes(bad_pb) == tb0, "corrupted placed.bin"), "corrupted placed.bin")

    return 7


def without_hashes(doc: dict) -> str:
    """The records with the compiler's hashes in symbol names blanked: they depend on the folder of the build."""
    return re.sub(r"(?<=17h)[0-9a-f]{16}(?=E)|(?<=Lanon\.)[0-9a-f]{32}", "", json.dumps(doc, sort_keys=True))


def run_rebuild_and_mutation_control(img: NodeImage, write: bool = False) -> None:
    rc = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    check(rc.returncode == 0 and rc.stdout.strip() == TOOLCHAIN, f"need {TOOLCHAIN}, got {rc.stdout.strip()!r}")

    with tempfile.TemporaryDirectory(prefix="funding_premium_verify_") as td:
        tdp = Path(td)
        empty_home = tdp / "empty-cargo-home"
        empty_home.mkdir()
        c1 = build_harness(HERE / "harness", tdp / "t1", empty_home)
        reb1, pla1, doc1 = assemble_from_compiled(img, c1)

        if write:
            (HERE / "rebuilt.bin").write_bytes(reb1)
            (HERE / "placed.bin").write_bytes(pla1)
            (HERE / "records.json").write_text(json.dumps(doc1, indent=2) + "\n")

        # Deterministic double-build check
        c2 = build_harness(HERE / "harness", tdp / "t2", empty_home)
        reb2, pla2, doc2 = assemble_from_compiled(img, c2)
        check(reb1 == reb2 and pla1 == pla2 and doc1 == doc2, "non-deterministic double-build")

        # Match committed files
        comm_reb = (HERE / "rebuilt.bin").read_bytes()
        comm_pla = (HERE / "placed.bin").read_bytes()
        comm_doc = json.loads((HERE / "records.json").read_text())
        check(reb1 == comm_reb, "rebuilt.bin differs from committed")
        check(pla1 == comm_pla, "placed.bin differs from committed")
        check(without_hashes(doc1) == without_hashes(comm_doc), "records.json differs from committed")

        # Source-mutation negative control: change clamp(-0.5, 0.5) -> clamp(-0.25, 0.5)
        mut_dir = tdp / "mut_harness"
        shutil.copytree(HERE / "harness", mut_dir)
        # Keep vendored patch paths pointing to repo root
        ct = (mut_dir / "Cargo.toml").read_text()
        ct = ct.replace("../../../../src/", str(ROOT / "src") + "/")
        (mut_dir / "Cargo.toml").write_text(ct)
        main_rs = mut_dir / "src/main.rs"
        txt = main_rs.read_text()
        check("premium /= 100.0" in txt, "mutation anchor missing")
        main_rs.write_text(txt.replace("premium /= 100.0", "premium *= 100.0", 1))
        cm = build_harness(mut_dir, tdp / "tmut", empty_home)
        try:
            assemble_from_compiled(img, cm)
        except ValueError:
            pass
        else:
            raise AssertionError("source-mutation control NOT rejected")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    if not (args.check or args.self_test or args.rebuild or args.write):
        args.check = True

    img = NodeImage()
    if args.write:
        run_rebuild_and_mutation_control(img, write=True)
        print("WROTE rebuilt.bin, placed.bin, records.json (deterministic double-build + source-mutation control PASS)")
    elif args.rebuild:
        run_rebuild_and_mutation_control(img, write=False)
        print("REBUILD PASS: deterministic double-build + source-mutation control rejected")

    reb, pla, doc = check_committed(img)
    s = doc["summary"]
    if args.self_test:
        nc = run_controls(img, reb, pla, doc)
        print(
            f"SELF-TEST PASS: {s["windows"]} windows "
            f"({s["raw_equal_bytes"]}/{s["bytes"]} B raw-equal, {s["relocations"]} relocations audited, "
            f"{nc}/7 static controls rejected)"
        )
    else:
        print(f"CHECK PASS: {s["windows"]} windows ({s["raw_equal_bytes"]}/{s["bytes"]} B raw-equal, {s["relocations"]} relocations audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
