#!/usr/bin/env python3
"""RE-007 #3916: offline rustc 1.95.0 ThinLTO rebuild and verification for
node #115 SpotClearinghouse outcome payout collector 0x3bf4430..0x3bf48df (1,199 B).

Static analysis only: artifacts/node/115/hl-node is read-only and never executed.
"""
import argparse
import copy
import hashlib
import io
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x3BF4430
END = 0x3BF48DF
SIZE = END - START  # 1199
SYM_SUFFIX = "17SpotClearinghouse15collect_payouts"
BODIES_PATH = HERE / "bodies.bin"
RECORDS_PATH = HERE / "records.json"

# (offset, elf_type, addend, section, target_va, category, detail)
EXPECTED_SITES = [
    (0x060, 4, -4, ".text", 0x47172C0, "target_filled_text_callee", {"fde_size": 371, "role": "IndexMap::hash (SipHasher)"}),
    (0x070, 4, -4, ".text", 0x3ED2B10, "target_filled_text_callee", {"fde_size": 244, "role": "IndexMapCore<u64, OutcomeInfo>::get_index_of"}),
    (0x0FB, 4, -4, ".text", 0x47172C0, "target_filled_text_callee", {"fde_size": 371, "role": "IndexMap::hash (SipHasher)"}),
    (0x10B, 4, -4, ".text", 0x3ED2280, "target_filled_text_callee", {"fde_size": 244, "role": "IndexMapCore<u64, TokenInfo>::get_index_of"}),
    (0x14C, 4, -4, ".text", 0x47172C0, "target_filled_text_callee", {"fde_size": 371, "role": "IndexMap::hash (SipHasher)"}),
    (0x15C, 4, -4, ".text", 0x3ED2280, "target_filled_text_callee", {"fde_size": 244, "role": "IndexMapCore<u64, TokenInfo>::get_index_of"}),
    (0x24F, 4, -4, ".text", 0x3C6DDD0, "target_filled_text_callee", {"fde_size": 394, "role": "L1Map<User, (u64, u64)>::from_par_iter"}),
    (0x3A4, 4, -4, ".text", 0x37C2EF0, "target_filled_text_callee", {"fde_size": 552, "role": "btree_map::Iter<User, (u64, u64)>::next"}),
    (0x3D2, 2, -4, ".data.rel.ro", 0x646E978, "content_verified_location", {"file": "l1/src/qtys/mod.rs", "line": 835, "col": 1}),
    (0x3D8, 9, -4, ".got", 0x64E4EA8, "target_filled_got_relative", {"rel_target": 0x4524E40, "role": "overflow_event"}),
    (0x408, 4, -4, ".text", 0x3BF4950, "target_filled_text_callee", {"fde_size": 424, "role": "SpotClearinghouse::check_available_wei"}),
    (0x43A, 4, -4, ".text", 0x392E6B0, "target_filled_text_callee", {"fde_size": 849, "role": "drop_in_place<BTreeMap<User, (u64, u64)>>"}),
    (0x473, 9, -4, ".got", 0x64DF4A0, "target_filled_got_relative", {"rel_target": 0x635DE30, "role": "_rjem_sdallocx"}),
    (0x47F, 2, -4, ".data.rel.ro", 0x6493B30, "content_verified_location", {"file": "/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map.rs", "line": 762, "col": 26}),
    (0x48E, 9, -4, ".got", 0x64DF620, "target_filled_got_relative", {"rel_target": 0x1680CBF, "role": "core::panicking::panic_bounds_check"}),
    (0x49D, 4, -4, ".text", 0x3CEF2F0, "target_filled_text_callee", {"fde_size": 43, "role": "drop_in_place<L1Map<User, (u64, u64)>>"}),
    (0x4A5, 4, -4, ".plt", 0x63F0A50, "predicted_dynamic_plt", {"role": "_Unwind_Resume"}),
    (0x4AB, 9, -4, ".got", 0x64DF4C0, "target_filled_got_relative", {"rel_target": 0x1680CAB, "role": "core::panicking::panic_in_cleanup"}),
]


def require(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_target_elf():
    path = ROOT / TARGET_REL
    raw = path.read_bytes()
    require(sha256_bytes(raw) == TARGET_SHA256, "node #115 target SHA-256 mismatch")
    elf = ELFFile(io.BytesIO(raw))
    secs = [(s.name, s["sh_addr"], s["sh_addr"] + s["sh_size"], s) for s in elf.iter_sections() if s["sh_addr"]]
    rela_dyn = elf.get_section_by_name(".rela.dyn")
    rel_map = {r["r_offset"]: r["r_addend"] for r in rela_dyn.iter_relocations() if r["r_info_type"] == 8}
    return raw, elf, secs, rel_map


def sec_of(secs, addr: int):
    for name, lo, hi, sec in secs:
        if lo <= addr < hi:
            return name, sec, addr - lo
    raise ValueError(f"address {hex(addr)} not in any loaded ELF section")


def cargo_env(tmp_dir: Path) -> dict:
    env = dict(os.environ)
    for k in ("CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS"):
        env.pop(k, None)
    env["CARGO_HOME"] = str(tmp_dir / "cargo-home")
    env["CARGO_TARGET_DIR"] = str(tmp_dir / "target")
    env["CARGO_INCREMENTAL"] = "0"
    env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps"
    return env


def build_once(src_dir: Path, target_img) -> dict:
    with tempfile.TemporaryDirectory(prefix="re007-3bf4430-") as td:
        tmp = Path(td)
        cmd = [
            "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
            "--quiet", "-j4", "--", "-Clinker=true",
        ]
        res = subprocess.run(cmd, cwd=src_dir, env=cargo_env(tmp), capture_output=True, text=True)
        require(res.returncode == 0, f"cargo rustc failed: {res.stderr[:800]}")
        hits = []
        for obj_path in sorted((tmp / "target/release/deps").glob("payouts-*.rcgu.o")):
            data = obj_path.read_bytes()
            if data[:4] != b"\x7fELF":
                continue
            obj = uc.Object(data)
            for names, sec, pos, size in obj.functions():
                if any(n.endswith(SYM_SUFFIX) for n in names):
                    body, _ = obj.body(sec, pos, size)
                    rels = sorted(obj.relocations(sec).items())
                    rel_list = []
                    for off, (rtype, sym_idx, addend) in rels:
                        rel_off = off - pos
                        if 0 <= rel_off < size:
                            cand_sym = obj.text(obj.syms[sym_idx][0]) or obj.section_name(obj.syms[sym_idx][2])
                            rel_list.append((rel_off, rtype, addend, cand_sym))
                    frame = obj.frame(sec, pos)
                    tframe = target_img.frame(START)
                    cause = uc.cause(frame, tframe)
                    fde_bytes, lsda_bytes = ur.frame_sizes(frame)
                    digest = ur.frame_digest(frame)
                    hits.append({
                        "symbol": names[0],
                        "body": body,
                        "relocations": rel_list,
                        "unwind_result": cause,
                        "unwind_record": digest,
                        "fde_bytes": fde_bytes,
                        "lsda_bytes": lsda_bytes,
                        "sites": len(frame["sites"] or []),
                    })
        require(len(hits) == 1, f"expected 1 symbol matching {SYM_SUFFIX}, found {len(hits)}")
        return hits[0]


def verify_body_and_relocs(body: bytes, rel_entries: list, unwind_meta: dict, target_img, secs, rel_map) -> dict:
    tframe = target_img.frame(START)
    require(tframe["range"] == SIZE, f"target FDE size {tframe['range']} != {SIZE}")
    tgt = target_img.body(START, SIZE)
    require(len(body) == SIZE, f"candidate body length {len(body)} != {SIZE}")
    require(len(rel_entries) == len(EXPECTED_SITES), f"relocation count {len(rel_entries)} != {len(EXPECTED_SITES)}")

    mask = set()
    audit = []
    for entry, exp in zip(rel_entries, EXPECTED_SITES):
        off, rtype, addend, exp_sec, exp_va, cat, detail = exp
        require(entry["offset"] == off, f"reloc offset {entry['offset']:#x} != {off:#x}")
        require(entry["length"] == 4, f"reloc length {entry['length']} != 4")
        require(entry["elf_type"] == rtype, f"reloc type at {off:#x}: {entry['elf_type']} != {rtype}")
        require(entry["addend"] == addend, f"reloc addend at {off:#x}: {entry['addend']} != {addend}")
        # Unlinked object MUST leave all 4 relocation bytes zeroed (no target bytes patched in)
        require(body[off:off + 4] == b"\x00\x00\x00\x00", f"non-zero relocation slot at {off:#x}: {body[off:off+4].hex()}")
        for j in range(4):
            mask.add(off + j)
        disp = struct.unpack_from("<i", tgt, off)[0]
        target_va = START + off + 4 + disp
        require(target_va == exp_va, f"target VA at {off:#x}: {hex(target_va)} != {hex(exp_va)}")
        sname, ssec, soff = sec_of(secs, target_va)
        require(sname == exp_sec, f"target section at {off:#x}: {sname} != {exp_sec}")
        if cat == "target_filled_text_callee":
            cframe = target_img.frame(target_va)
            require(cframe["range"] == detail["fde_size"], f"callee FDE size at {hex(target_va)}: {cframe['range']} != {detail['fde_size']}")
        elif cat == "content_verified_location":
            raw_loc = ssec.data()[soff:soff + 24]
            _, slen, line, col = struct.unpack("<QQII", raw_loc)
            str_va = rel_map.get(target_va, 0)
            _, str_sec, str_off = sec_of(secs, str_va)
            fname = str_sec.data()[str_off:str_off + slen].decode("utf-8")
            require((fname, line, col) == (detail["file"], detail["line"], detail["col"]),
                    f"Location mismatch at {off:#x}: {(fname, line, col)}")
        elif cat == "target_filled_got_relative":
            require(rel_map.get(target_va, 0) == detail["rel_target"],
                    f"GOT R_X86_64_RELATIVE target at {hex(target_va)} mismatch")
        elif cat == "predicted_dynamic_plt":
            require(sname == ".plt", f"expected .plt at {off:#x}")
        audit.append({
            "offset": off,
            "length": 4,
            "elf_type": rtype,
            "addend": addend,
            "section": exp_sec,
            "target_va": hex(exp_va),
            "category": cat,
        })

    non_reloc_total = SIZE - len(mask)
    diffs = [i for i in range(SIZE) if i not in mask and body[i] != tgt[i]]
    require(not diffs, f"{len(diffs)} non-relocation byte diffs starting at {[hex(x) for x in diffs[:8]]}")
    raw_equal = sum(1 for i in range(SIZE) if body[i] == tgt[i])

    # Validate unwind metadata strictly via tools/unwind_registry.py
    ur.validate_unwind_record(unwind_meta, START, target_img)
    require(unwind_meta["result"] == "equal", f"unwind result {unwind_meta['result']} != equal")

    return {
        "size": SIZE,
        "non_reloc_bytes": non_reloc_total,
        "non_reloc_equal": non_reloc_total - len(diffs),
        "raw_equal": raw_equal,
        "reloc_count": len(audit),
        "body_sha256": sha256_bytes(body),
        "target_body_sha256": sha256_bytes(tgt),
        "unwind": unwind_meta,
        "relocation_audit": audit,
    }


def make_records_payload(built: dict, summary: dict) -> dict:
    return {
        "schema_version": 1,
        "work_item": "RE-007-i3916-risk-spot-payouts-3bf4430",
        "component": "risk",
        "target": "node115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "compiler": "rustc 1.95.0 (59807616e 2026-04-14)",
        "profile": {
            "opt_level": 3,
            "overflow_checks": True,
            "lto": "thin",
            "codegen_units": 8,
            "package_codegen_units": 256,
        },
        "bodies_path": "research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430/bodies.bin",
        "bodies_sha256": summary["body_sha256"],
        "records": [
            {
                "id": "node115-risk-spot-payouts-3bf4430",
                "name": "SpotClearinghouse::collect_payouts",
                "symbol": built["symbol"],
                "start": START,
                "end": END,
                "start_hex": hex(START),
                "end_hex": hex(END),
                "size": SIZE,
                "offset": 0,
                "source_offset": 0,
                "source_body_sha256": summary["body_sha256"],
                "body_sha256": summary["body_sha256"],
                "target_body_sha256": summary["target_body_sha256"],
                "non_relocation_bytes": summary["non_reloc_bytes"],
                "equal_non_relocation_bytes": summary["non_reloc_equal"],
                "raw_equal_bytes": summary["raw_equal"],
                "relocation_bytes": len(EXPECTED_SITES) * 4,
                "relocations": [
                    {
                        "offset": s["offset"],
                        "length": s["length"],
                        "elf_type": s["elf_type"],
                        "kind": s["elf_type"],
                        "addend": s["addend"],
                        "section": s["section"],
                        "target_va": s["target_va"],
                        "category": s["category"],
                    }
                    for s in summary["relocation_audit"]
                ],
                "unwind": summary["unwind"],
            }
        ],
    }


def build_unwind_meta(built: dict) -> dict:
    return {
        "result": built["unwind_result"],
        "record": built["unwind_record"],
        "fde_bytes": built["fde_bytes"],
        "lsda_bytes": built["lsda_bytes"],
        "evidence": "research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430/records.json",
        "harness": "research/work-items/RE-007-i3916-risk-spot-payouts-3bf4430/Cargo.toml",
        "symbol": built["symbol"],
    }


def check_committed(target_img, secs, rel_map) -> dict:
    require(BODIES_PATH.exists() and RECORDS_PATH.exists(), "missing bodies.bin or records.json")
    body = BODIES_PATH.read_bytes()
    rec_doc = json.loads(RECORDS_PATH.read_text())
    require(rec_doc["target_sha256"] == TARGET_SHA256, "records.json target_sha256 mismatch")
    require(rec_doc["bodies_sha256"] == sha256_bytes(body), "records.json bodies_sha256 mismatch")
    rec = rec_doc["records"][0]
    require(rec["body_sha256"] == sha256_bytes(body), "record body_sha256 mismatch")
    return verify_body_and_relocs(body, rec["relocations"], rec["unwind"], target_img, secs, rel_map)


def run_self_test(target_img, secs, rel_map, include_source_controls: bool) -> int:
    body = BODIES_PATH.read_bytes()
    rec_doc = json.loads(RECORDS_PATH.read_text())
    rec = rec_doc["records"][0]
    rels = rec["relocations"]
    unw = rec["unwind"]
    rejected = 0

    def expect_fail(label: str, fn):
        nonlocal rejected
        try:
            fn()
        except Exception:
            rejected += 1
            return
        raise AssertionError(f"negative control {label!r} unexpectedly passed")

    # 1. Flip 1 byte outside relocation slots (prologue / body / epilogue)
    for pos in (0x000, 0x050, 0x1A9, 0x240, 0x3A0, 0x450):
        mut = bytearray(body)
        mut[pos] ^= 0x01
        expect_fail(f"byte-flip-{pos:#x}", lambda m=bytes(mut): verify_body_and_relocs(m, rels, unw, target_img, secs, rel_map))

    # 2. Non-zero patched relocation slot in bodies.bin
    mut = bytearray(body)
    mut[0x060] = 0x90
    expect_fail("patched-rela-slot", lambda m=bytes(mut): verify_body_and_relocs(m, rels, unw, target_img, secs, rel_map))

    # 3. Missing relocation entry
    expect_fail("missing-reloc", lambda: verify_body_and_relocs(body, rels[:-1], unw, target_img, secs, rel_map))

    # 4. Wrong relocation offset
    bad_rels = copy.deepcopy(rels)
    bad_rels[0]["offset"] += 1
    expect_fail("wrong-reloc-offset", lambda: verify_body_and_relocs(body, bad_rels, unw, target_img, secs, rel_map))

    # 5. Wrong relocation ELF type
    bad_rels2 = copy.deepcopy(rels)
    bad_rels2[0]["elf_type"] = 2
    expect_fail("wrong-reloc-type", lambda: verify_body_and_relocs(body, bad_rels2, unw, target_img, secs, rel_map))

    # 6. Truncated body extent
    expect_fail("truncated-body", lambda: verify_body_and_relocs(body[:-1], rels, unw, target_img, secs, rel_map))

    # 7. Corrupted unwind digest
    bad_unw = dict(unw, record="0" * 16)
    expect_fail("bad-unwind-digest", lambda: verify_body_and_relocs(body, rels, bad_unw, target_img, secs, rel_map))

    # 8. Source-level controls when rebuilding
    if include_source_controls:
        for label, old, new in [
            ("src-ref-user-arg",
             "pub fn check_available_wei(&self, user: User, tok: u64, total: u64)",
             "pub fn check_available_wei(&self, user: &User, tok: u64, total: u64)"),
            ("src-inline-sum",
             "let total = sum_payouts(&payouts);",
             "let mut total = 0u64;\n        for (_, &(_, amt)) in payouts.iter() { total = sat_add_warn(total, amt); }"),
        ]:
            with tempfile.TemporaryDirectory(prefix=f"ctrl-{label}-") as td:
                cdir = Path(td) / "pkt"
                shutil.copytree(HERE, cdir, ignore=shutil.ignore_patterns("bodies.bin", "records.json", "offline.log", "MANIFEST.sha256", "__pycache__"))
                # Rewrite relative vendor paths inside temp copy's Cargo.toml
                toml_txt = (cdir / "Cargo.toml").read_text().replace("../../../src/", str(ROOT / "src") + "/")
                (cdir / "Cargo.toml").write_text(toml_txt)
                main_txt = (cdir / "main.rs").read_text()
                require(old in main_txt, f"control pattern not found for {label}")
                main_txt = main_txt.replace(old, new)
                if label == "src-ref-user-arg":
                    main_txt = main_txt.replace("self.check_available_wei(sys2, tok2, total)?;", "self.check_available_wei(&sys2, tok2, total)?;")
                (cdir / "main.rs").write_text(main_txt)
                cb = build_once(cdir, target_img)
                crels = [{"offset": o, "length": 4, "elf_type": t, "addend": a} for o, t, a, _ in cb["relocations"]]
                cunw = build_unwind_meta(cb)
                expect_fail(label, lambda b=cb["body"], r=crels, u=cunw: verify_body_and_relocs(b, r, u, target_img, secs, rel_map))

    return rejected


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild and write bodies.bin and records.json")
    ap.add_argument("--rebuild", action="store_true", help="run dual clean offline rustc 1.95.0 ThinLTO builds")
    ap.add_argument("--check", action="store_true", help="verify committed bodies.bin and records.json against node #115")
    ap.add_argument("--self-test", action="store_true", help="run negative corruption controls")
    args = ap.parse_args()
    if not (args.write or args.rebuild or args.check or args.self_test):
        args.rebuild = True
        args.check = True
        args.self_test = True

    _, _, secs, rel_map = load_target_elf()
    target_img = uc.load_target()

    if args.write or args.rebuild:
        pass_a = build_once(HERE, target_img)
        pass_b = build_once(HERE, target_img)
        require(pass_a["body"] == pass_b["body"], "dual clean offline builds diverged in machine code")
        require(pass_a["relocations"] == pass_b["relocations"], "dual clean offline builds diverged in relocations")
        require(pass_a["unwind_record"] == pass_b["unwind_record"], "dual clean offline builds diverged in unwind record")
        built_rels = [{"offset": o, "length": 4, "elf_type": t, "addend": a} for o, t, a, _ in pass_a["relocations"]]
        unw_meta = build_unwind_meta(pass_a)
        summary = verify_body_and_relocs(pass_a["body"], built_rels, unw_meta, target_img, secs, rel_map)
        if args.write:
            BODIES_PATH.write_bytes(pass_a["body"])
            RECORDS_PATH.write_text(json.dumps(make_records_payload(pass_a, summary), indent=2) + "\n")
        else:
            require(BODIES_PATH.read_bytes() == pass_a["body"], "rebuilt body differs from committed bodies.bin")
        print(
            f"REBUILD OK: pass A == pass B ({summary['body_sha256']}), "
            f"{summary['size']} B, {summary['non_reloc_equal']}/{summary['non_reloc_bytes']} non-reloc equal (0 diffs), "
            f"{summary['raw_equal']}/{summary['size']} raw-equal, {summary['reloc_count']} unlinked 00000000 reloc fields, "
            f"unwind={summary['unwind']['result']} ({summary['unwind']['record']}, FDE={summary['unwind']['fde_bytes']} B, LSDA={summary['unwind']['lsda_bytes']} B)"
        )

    if args.check:
        summary = check_committed(target_img, secs, rel_map)
        print(
            f"CHECK OK: 0x{START:x}..0x{END:x} ({summary['size']} B), "
            f"{summary['non_reloc_equal']}/{summary['non_reloc_bytes']} non-reloc equal (0 diffs), "
            f"{summary['raw_equal']}/{summary['size']} raw-equal, {summary['reloc_count']} relocs verified, "
            f"unwind={summary['unwind']['result']} ({summary['unwind']['record']})"
        )

    if args.self_test:
        n_rej = run_self_test(target_img, secs, rel_map, include_source_controls=(args.rebuild or args.write))
        print(f"SELF-TEST OK: {n_rej}/{n_rej} negative corruption controls rejected")


if __name__ == "__main__":
    main()
