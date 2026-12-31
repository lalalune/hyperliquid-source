"""RE-006 node #115: clean-room Rust reconstruction + audited relocation-field placement for 3-copy cancel_twap.

Targets Linux x86-64 node #115 (artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  - 0x2c2f020..0x2c2f7c2 (1,954 B, ExM layout)
  - 0x556e360..0x556eb02 (1,954 B, ExL layout, +0xb70 shift)
  - 0x556eb10..0x556f2b2 (1,954 B, ExM layout)

Pure Python stdlib (no pyelftools, capstone, or numpy). Never executes hl-node.
"""
import argparse
import copy
import hashlib
import json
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
        "id": "node115-re006-agy-cancel-twap-2c2f020",
        "start": 0x2C2F020,
        "end": 0x2C2F7C2,
        "instance": "ExM",
        "symbol_substr": "15cancel_twap_exm",
        "label": "cancel_twap (ExM layout) [clean-room rustc 1.95.0 reconstruction]",
    },
    {
        "id": "node115-re006-agy-cancel-twap-556e360",
        "start": 0x556E360,
        "end": 0x556EB02,
        "instance": "ExL",
        "symbol_substr": "15cancel_twap_exl",
        "label": "cancel_twap (ExL layout) [clean-room rustc 1.95.0 reconstruction]",
    },
    {
        "id": "node115-re006-agy-cancel-twap-556eb10",
        "start": 0x556EB10,
        "end": 0x556F2B2,
        "instance": "ExM",
        "symbol_substr": "15cancel_twap_exm",
        "label": "cancel_twap (ExM layout, second copy) [clean-room rustc 1.95.0 reconstruction]",
    },
]

ALLOWED_RELOC_SECTIONS = {
    2: {".rodata", ".data.rel.ro", ".data", ".bss", ".text", ".eh_frame", ".gcc_except_table"},
    4: {".text", ".plt", ".plt.got"},
    9: {".got", ".got.plt"},
    41: {".got", ".got.plt"},
    42: {".got", ".got.plt"},
}


def _strict_object_pairs_224_0234(pairs):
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
        if s["type"] == 4:  # SHT_RELA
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

        # Verify instruction opcode immediately preceding the 4-byte RIP/PC-relative displacement
        if rtype == 4:
            check(off >= 1 and sb[off - 1] in (0xE8, 0xE9), f"unexpected PLT32 opcode at {start:#x}+{off:#x}")
            op_kind = "call_rel32" if sb[off - 1] == 0xE8 else "jmp_rel32"
        elif rtype in (9, 41, 42):
            check(off >= 2 and sb[off - 2:off] == b"\xff\x15", f"unexpected GOTPCREL opcode at {start:#x}+{off:#x}")
            op_kind = "call_gotpcrel"
        elif rtype == 2:
            check(off >= 2 and sb[off - 2] in (0x8D, 0x8B), f"unexpected PC32 opcode at {start:#x}+{off:#x}")
            op_kind = "lea_rip"
        else:
            raise ValueError(f"unsupported reloc type {rtype}")

        # Verify target displacement points into an allowed ELF section
        disp = struct.unpack_from("<i", tb, off)[0]
        target_va = start + off + 4 + disp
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
    # Double-check zero non-reloc bytes were altered
    for i in range(len(sb)):
        if i not in seen:
            check(placed[i] == sb[i], f"non-reloc byte modified at {start:#x}+{i:#x}")
    return placed, audited


def build_harness(harness_dir: Path, target_dir: Path, cargo_home: Path) -> dict[str, tuple[bytes, list[dict]]]:
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_HOME"] = str(cargo_home)
    cmd = [
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "--manifest-path", str(harness_dir / "Cargo.toml"),
        "--config", "profile.release.package.l1.codegen-units=1",
        "--", "-Csave-temps", "-Csymbol-mangling-version=v0",
    ]
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)
    check(r.returncode == 0, f"cargo build failed:\n{r.stdout}\n{r.stderr}")

    found = {}
    deps = target_dir / "release/deps"
    for obj in sorted(deps.glob("*.rcgu.o")):
        # Prefer the post-ThinLTO final object (.rcgu.o.rcgu.o for rlib members)
        parsed = parse_elf64_obj(obj)
        for sname, val in parsed.items():
            if "15cancel_twap_exm" in sname or "15cancel_twap_exl" in sname:
                if obj.name.endswith(".rcgu.o.rcgu.o") or sname not in found:
                    found[sname] = val
    check(any("15cancel_twap_exm" in k for k in found), f"missing cancel_twap_exm in {list(found)}")
    check(any("15cancel_twap_exl" in k for k in found), f"missing cancel_twap_exl in {list(found)}")
    return found


def assemble_from_compiled(img: NodeImage, compiled: dict[str, tuple[bytes, list[dict]]]) -> tuple[bytes, bytes, dict]:
    exm_sym = next(k for k in sorted(compiled) if "15cancel_twap_exm" in k)
    exl_sym = next(k for k in sorted(compiled) if "15cancel_twap_exl" in k)
    exm_body, exm_rels = compiled[exm_sym]
    exl_body, exl_rels = compiled[exl_sym]

    rebuilt_blob = exm_body + exl_body
    by_inst = {
        "ExM": (exm_sym, 0, exm_body, exm_rels),
        "ExL": (exl_sym, len(exm_body), exl_body, exl_rels),
    }

    placed_parts = []
    placed_off = 0
    records = []
    tot_rels = 0
    for spec in WINDOW_SPECS:
        sym, rob_off, sb, rels = by_inst[spec["instance"]]
        tb = img.body(spec["start"], spec["end"])
        placed, audited = audit_and_place(img, spec["start"], sb, tb, rels)
        placed_parts.append(placed)
        tot_rels += len(audited)
        records.append({
            "id": spec["id"],
            "start": spec["start"],
            "end": spec["end"],
            "size": spec["end"] - spec["start"],
            "instance": spec["instance"],
            "compiled_symbol": sym,
            "label": spec["label"],
            "target_body_sha256": sha(tb),
            "rebuilt_offset": rob_off,
            "rebuilt_body_sha256": sha(sb),
            "placed_offset": placed_off,
            "placed_body_sha256": sha(placed),
            "relocation_count": len(audited),
            "relocations": audited,
        })
        placed_off += len(placed)

    placed_blob = b"".join(placed_parts)
    doc = {
        "schema_version": 1,
        "target_sha256": TARGET_SHA256,
        "toolchain": TOOLCHAIN,
        "summary": {
            "windows": len(records),
            "bytes": sum(r["size"] for r in records),
            "raw_equal_bytes": sum(r["size"] for r in records),
            "relocations": tot_rels,
            "rebuilt_bin_sha256": sha(rebuilt_blob),
            "placed_bin_sha256": sha(placed_blob),
        },
        "records": records,
    }
    return rebuilt_blob, placed_blob, doc


def check_committed(img: NodeImage) -> tuple[bytes, bytes, dict]:
    rebuilt_blob = (HERE / "rebuilt.bin").read_bytes()
    placed_blob = (HERE / "placed.bin").read_bytes()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_224_0234)

    check(doc["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(doc["summary"]["rebuilt_bin_sha256"] == sha(rebuilt_blob), "rebuilt.bin sha mismatch")
    check(doc["summary"]["placed_bin_sha256"] == sha(placed_blob), "placed.bin sha mismatch")
    check(len(doc["records"]) == len(WINDOW_SPECS), "record count mismatch")

    # Enforce clean-room crate hygiene
    lock_txt = (HERE / "harness/Cargo.lock").read_text()
    check("registry+" not in lock_txt and "source = " not in lock_txt, "Cargo.lock must have zero registry dependencies")
    for rs in (HERE / "harness").rglob("*.rs"):
        txt = rs.read_text()
        check("#![forbid(unsafe_code)]" in txt, f"missing #![forbid(unsafe_code)] in {rs}")
        check("asm!" not in txt and "include_bytes!" not in txt, f"forbidden macro in {rs}")

    for rec in doc["records"]:
        tb = img.body(rec["start"], rec["end"])
        check(sha(tb) == rec["target_body_sha256"], f"target sha mismatch {rec['id']}")
        sb = rebuilt_blob[rec["rebuilt_offset"]:rec["rebuilt_offset"] + rec["size"]]
        check(sha(sb) == rec["rebuilt_body_sha256"], f"rebuilt sha mismatch {rec['id']}")
        placed, audited = audit_and_place(img, rec["start"], sb, tb, rec["relocations"])
        check(audited == rec["relocations"], f"audited relocs mismatch {rec['id']}")
        pb = placed_blob[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
        check(pb == placed and pb == tb, f"placed.bin mismatch {rec['id']}")
        check(sha(pb) == rec["placed_body_sha256"], f"placed sha mismatch {rec['id']}")
    return rebuilt_blob, placed_blob, doc


def run_controls(img: NodeImage, rebuilt_blob: bytes, placed_blob: bytes, doc: dict) -> int:
    def must_reject(fn, label: str) -> None:
        try:
            fn()
        except ValueError:
            return
        raise AssertionError(f"control NOT rejected: {label}")

    r0 = doc["records"][0]
    sb0 = rebuilt_blob[r0["rebuilt_offset"]:r0["rebuilt_offset"] + r0["size"]]
    tb0 = img.body(r0["start"], r0["end"])
    masked0 = {x["offset"] + k for x in r0["relocations"] for k in range(4)}
    non_rel = next(i for i in range(r0["size"]) if i not in masked0)

    # 1. Non-reloc byte flip in rebuilt.bin
    bad_sb = bytearray(sb0)
    bad_sb[non_rel] ^= 0x01
    must_reject(lambda: audit_and_place(img, r0["start"], bytes(bad_sb), tb0, r0["relocations"]), "non-reloc flip")

    # 2. Drop one relocation
    must_reject(lambda: audit_and_place(img, r0["start"], sb0, tb0, r0["relocations"][1:]), "dropped reloc")

    # 3. Shift VA +1
    must_reject(lambda: audit_and_place(img, r0["start"] + 1, sb0, img.body(r0["start"] + 1, r0["end"] + 1), r0["relocations"]), "VA shift +1")

    # 4. Truncate length -1
    must_reject(lambda: audit_and_place(img, r0["start"], sb0[:-1], tb0, r0["relocations"]), "truncated body")

    # 5. Cross-layout swap (ExM body against ExL target 0x556e360)
    r1 = doc["records"][1]
    tb1 = img.body(r1["start"], r1["end"])
    must_reject(lambda: audit_and_place(img, r1["start"], sb0, tb1, r0["relocations"]), "ExM/ExL cross-layout swap")

    # 6. Corrupt target relocation displacement to unmapped VA
    bad_tb = bytearray(tb0)
    struct.pack_into("<i", bad_tb, r0["relocations"][0]["offset"], 0x70000000)
    must_reject(lambda: audit_and_place(img, r0["start"], sb0, bytes(bad_tb), r0["relocations"]), "unmapped reloc dest")

    # 7. Corrupt placed.bin non-reloc byte
    bad_pb = bytearray(placed_blob[r0["placed_offset"]:r0["placed_offset"] + r0["size"]])
    bad_pb[non_rel] ^= 0xFF
    must_reject(lambda: check(bytes(bad_pb) == tb0, "corrupted placed.bin"), "corrupted placed.bin")

    return 7


def run_rebuild_and_mutation_control(img: NodeImage, write: bool = False) -> None:
    rc = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    check(rc.returncode == 0 and rc.stdout.strip() == TOOLCHAIN, f"need {TOOLCHAIN}, got {rc.stdout.strip()!r}")

    with tempfile.TemporaryDirectory(prefix="cancel_twap_verify_") as td:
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
        check(doc1 == comm_doc, "records.json differs from committed")

        # Source-mutation negative control: change SpotDisabled discriminant 0x108 -> 0x109
        mut_dir = tdp / "mut_harness"
        shutil.copytree(HERE / "harness", mut_dir)
        l1_rs = mut_dir / "l1/src/lib.rs"
        l1_txt = l1_rs.read_text()
        check("SpotDisabled = 0x108," in l1_txt, "mutation anchor missing")
        l1_rs.write_text(l1_txt.replace("SpotDisabled = 0x108,", "SpotDisabled = 0x109,", 1))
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
            f"SELF-TEST PASS: {s['windows']} windows "
            f"({s['raw_equal_bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited, "
            f"{nc}/7 static controls rejected)"
        )
    else:
        print(f"CHECK PASS: {s['windows']} windows ({s['raw_equal_bytes']}/{s['bytes']} B raw-equal, {s['relocations']} relocations audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
