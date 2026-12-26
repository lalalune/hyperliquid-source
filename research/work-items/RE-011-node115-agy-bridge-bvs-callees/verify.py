#!/usr/bin/env python3
"""Clean-room Rust 1.95.0 reconstruction & verifier for Node #115 bridge callees 0x3968880 & 0x396d0a0.

Pure Python stdlib + repo tools/ only (no elftools, capstone, or numpy).
Static parsing of artifacts/node/115/hl-node only; never executes hl-node.

Usage:
  python3 -B verify.py --check
  python3 -B verify.py --self-test
  python3 -B verify.py --rebuild --self-test
  python3 -B verify.py --write
"""
import argparse
import copy
import glob
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import elf_index  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD_REL = "research/byte-windows/agy-bridge-bvs-callees.json"
PACKET_REL = "research/work-items/RE-011-node115-agy-bridge-bvs-callees"

TARGETS = [
    {
        "id": "node115-agy-bridge-bvs-callee-3968880",
        "start": 0x3968880,
        "end": 0x3968C01,
        "size": 897,
        "format": "serde_json",
        "label": "serde 1.0.229 <ContentDeserializer<serde_json::Error> as Deserializer>::deserialize_seq for BTreeSet<ValidatorProfile> (callee of 0x3a346d0)",
    },
    {
        "id": "node115-agy-bridge-bvs-callee-396d0a0",
        "start": 0x396D0A0,
        "end": 0x396D4AB,
        "size": 1035,
        "format": "rmp_serde",
        "label": "serde 1.0.229 <ContentDeserializer<rmp_serde::decode::Error> as Deserializer>::deserialize_seq for BTreeSet<ValidatorProfile> (callee of 0x3a8a1f0)",
    },
]

R_X86_64_PC32 = 2
R_X86_64_PLT32 = 4
R_X86_64_GOTPCREL = 9
R_X86_64_GOTPCRELX = 41
R_X86_64_REX_GOTPCRELX = 42
ALLOWED_RELOC_KINDS = {R_X86_64_PC32, R_X86_64_PLT32, R_X86_64_GOTPCREL, R_X86_64_GOTPCRELX, R_X86_64_REX_GOTPCRELX}


def check(ok: bool, msg: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {msg}")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_target_text(root: Path) -> tuple[bytes, dict]:
    p = root / TARGET_REL
    check(p.is_file(), f"missing target {p}")
    raw = p.read_bytes()
    check(sha256_bytes(raw) == TARGET_SHA256, "target SHA-256 mismatch")
    secs = {s["name"]: s for s in elf_index.sections(raw)}
    return raw, secs[".text"]


def read_target_slice(raw: bytes, tsec: dict, start: int, end: int) -> bytes:
    off = tsec["offset"] + (start - tsec["address"])
    return raw[off : off + (end - start)]


def parse_elf_object(obj_bytes: bytes) -> tuple[list[dict], dict[str, list[dict]]]:
    """Pure-stdlib ELF64 object parser returning STT_FUNC symbols and per-section relocations."""
    check(obj_bytes[:4] == b"\x7fELF", "not an ELF object")
    secs = elf_index.sections(obj_bytes)
    by_idx = {i: s for i, s in enumerate(secs)}
    symtab = None
    strtab = None
    for i, s in enumerate(secs):
        if s["type"] == 2:  # SHT_SYMTAB
            symtab = s
            # link field is in section header at +40
            e_shoff, = struct.unpack_from("<Q", obj_bytes, 40)
            e_shent, = struct.unpack_from("<H", obj_bytes, 58)
            sh_link, = struct.unpack_from("<I", obj_bytes, e_shoff + i * e_shent + 40)
            strtab = by_idx[sh_link]
            break
    check(symtab is not None and strtab is not None, "missing symtab/strtab")
    str_bytes = obj_bytes[strtab["offset"] : strtab["offset"] + strtab["size"]]

    def cstr(off: int) -> str:
        end = str_bytes.index(b"\0", off)
        return str_bytes[off:end].decode("utf-8", "replace")

    syms = []
    funcs = []
    for off in range(symtab["offset"], symtab["offset"] + symtab["size"], 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from("<IBBHQQ", obj_bytes, off)
        name = cstr(st_name)
        syms.append((name, st_info, st_shndx, st_value, st_size))
        if (st_info & 0xF) == 2 and st_shndx != 0 and st_shndx < len(secs):  # STT_FUNC, defined
            sec = secs[st_shndx]
            body = obj_bytes[sec["offset"] + st_value : sec["offset"] + st_value + st_size]
            funcs.append({
                "name": name,
                "section": sec["name"],
                "size": st_size,
                "bytes": body,
            })

    relas: dict[str, list[dict]] = {}
    e_shoff, = struct.unpack_from("<Q", obj_bytes, 40)
    e_shent, = struct.unpack_from("<H", obj_bytes, 58)
    for i, s in enumerate(secs):
        if s["type"] == 4:  # SHT_RELA
            sh_info, = struct.unpack_from("<I", obj_bytes, e_shoff + i * e_shent + 44)
            target_sec = secs[sh_info]["name"]
            entries = []
            for roff in range(s["offset"], s["offset"] + s["size"], 24):
                r_offset, r_info, r_addend = struct.unpack_from("<QQq", obj_bytes, roff)
                r_sym = r_info >> 32
                r_type = r_info & 0xFFFFFFFF
                sym_name = syms[r_sym][0] if r_sym < len(syms) else ""
                if not sym_name and r_sym < len(syms) and (syms[r_sym][1] & 0xF) == 3:
                    shx = syms[r_sym][2]
                    if shx < len(secs):
                        sym_name = secs[shx]["name"]
                entries.append({
                    "offset": r_offset,
                    "width": 4,
                    "kind": r_type,
                    "addend": r_addend,
                    "symbol": sym_name,
                })
            entries.sort(key=lambda r: r["offset"])
            relas[target_sec] = entries
    return funcs, relas


def audit_harness_hygiene(harness_dir: Path) -> None:
    lock = (harness_dir / "Cargo.lock").read_text(encoding="utf-8")
    check("registry+" not in lock, "Cargo.lock contains registry+ dependency")
    check("source =" not in lock, "Cargo.lock contains source = entry")
    for rs in sorted(harness_dir.rglob("*.rs")):
        txt = rs.read_text(encoding="utf-8")
        for forbidden in ("asm!", "global_asm!", "include_bytes!"):
            check(forbidden not in txt, f"forbidden macro {forbidden} in {rs}")
        if rs.parent.parent.name != "jem":
            check("#![forbid(unsafe_code)]" in txt, f"missing #![forbid(unsafe_code)] in {rs}")


def build_harness(harness_dir: Path, target_dir: Path, cargo_home: Path, root: Path, run_tests: bool = True) -> list[Path]:
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = "3"
    manifest = str(harness_dir / "Cargo.toml")
    if run_tests:
        subprocess.run(
            ["cargo", "+1.95.0", "test", "-p", "mid", "--release", "--offline", "--locked", "--manifest-path", manifest],
            env=env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
    subprocess.run(
        [
            "cargo", "+1.95.0", "rustc", "--bin", "bvs-probe", "--release", "--offline", "--locked",
            "--manifest-path", manifest, "--", "-C", "linker=true", "-C", "save-temps",
            f"--remap-path-prefix={root}=/src",
        ],
        env=env,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    objs = sorted(Path(p) for p in glob.glob(str(target_dir / "release/deps/bvs_probe*.mid*.rcgu.o")))
    check(bool(objs), "no compiled mid rcgu objects found")
    return objs


def extract_matches(objs: list[Path], raw: bytes, tsec: dict) -> dict[int, dict]:
    matched = {}
    for obj in objs:
        ob = obj.read_bytes()
        if ob[:4] != b"\x7fELF" or b"deserialize_seq" not in ob:
            continue
        funcs, relas = parse_elf_object(ob)
        for fn in funcs:
            if "deserialize_seq" not in fn["name"]:
                continue
            for tgt in TARGETS:
                if fn["size"] != tgt["size"] or tgt["start"] in matched:
                    continue
                rels = relas.get(fn["section"], [])
                tbytes = read_target_slice(raw, tsec, tgt["start"], tgt["end"])
                cmp_res = byte_progress.compare(fn["bytes"], tbytes, rels)
                if cmp_res["relocation_qualified"] and not cmp_res["non_relocation_difference_offsets"]:
                    matched[tgt["start"]] = {
                        "obj": obj,
                        "symbol": fn["name"],
                        "rebuilt": fn["bytes"],
                        "target": tbytes,
                        "relocations": rels,
                    }
    return matched


def place_relocations(rebuilt: bytes, target: bytes, rels: list[dict]) -> bytes:
    check(len(rebuilt) == len(target), "length mismatch in place_relocations")
    out = bytearray(rebuilt)
    masked = set()
    for r in rels:
        off, w, kind = r["offset"], r["width"], r["kind"]
        check(w == 4, f"unexpected reloc width {w}")
        check(kind in ALLOWED_RELOC_KINDS, f"unexpected reloc kind {kind}")
        check(0 <= off and off + w <= len(out), f"reloc out of bounds {off}+{w}")
        for i in range(off, off + w):
            check(i not in masked, f"overlapping reloc byte {i}")
            masked.add(i)
            out[i] = target[i]
    for i in range(len(out)):
        if i not in masked:
            check(out[i] == target[i], f"non-reloc byte diff at {i:#x}")
    check(bytes(out) == target, "placed body does not equal target")
    return bytes(out)


def verify_unwind(obj: Path, sym: str, va: int, root: Path) -> dict:
    out = subprocess.check_output(
        ["python3", "-B", str(root / "tools/unwind_compare_115.py"), str(obj), sym, hex(va)],
        text=True,
    )
    kv = {}
    for line in out.splitlines():
        if " " in line:
            k, v = line.split(" ", 1)
            kv[k.strip()] = v.strip()
    check(kv.get("result") == "equal", f"unwind not equal for {va:#x}: {kv}")
    for field in ("range", "cfa", "cie", "personality", "lsda", "types"):
        check(kv.get(field) == "equal", f"unwind {field} != equal for {va:#x}: {kv}")
    return {
        "result": kv["result"],
        "range": kv["range"],
        "cfa": kv["cfa"],
        "cie": kv["cie"],
        "personality": kv["personality"],
        "lsda": kv["lsda"],
        "types": kv["types"],
    }


def check_record_metadata(rec_data: dict, rebuilt_all: bytes, placed_all: bytes) -> None:
    """Pin records.json metadata that verify_static() otherwise trusts.

    Offsets, total_bytes/total_relocations and the per-field unwind verdicts
    were never cross-checked: tampering any of them (e.g. unwind cfa != equal,
    a shifted offset, inflated totals) still passed --check as long as the
    body hashes matched.
    """
    records = rec_data["records"]
    check(len(records) == len(TARGETS), f"expected {len(TARGETS)} records")
    offset = 0
    for rec, tgt in zip(records, TARGETS):
        check(rec["offset"] == offset, f"offset {rec['offset']} != contiguous offset {offset} for {rec['id']}")
        check(rec["length"] == tgt["size"], f"length mismatch {rec['id']}")
        offset += tgt["size"]
        unwind = rec["unwind"]
        for field in ("result", "range", "cfa", "cie", "personality", "lsda", "types"):
            check(unwind.get(field) == "equal", f"unwind {field} != equal for {rec['id']}: {unwind.get(field)}")
        for rel in rec["relocations"]:
            check(rel["addend"] == -4, f"relocation addend {rel['addend']} != -4 in {rec['id']}")
    check(offset == rec_data["total_bytes"] == len(rebuilt_all) == len(placed_all),
          "total_bytes / rebuilt.bin / placed.bin lengths disagree")
    check(rec_data["total_relocations"] == sum(len(r["relocations"]) for r in records),
          "total_relocations disagrees with records")


def verify_static(root: Path, rec_data: dict, rebuilt_all: bytes, placed_all: bytes, raw: bytes, tsec: dict) -> tuple[int, int]:
    check(rec_data["target_sha256"] == TARGET_SHA256, "records target_sha256 mismatch")
    check(rec_data["rebuilt_sha256"] == sha256_bytes(rebuilt_all), "rebuilt_sha256 mismatch")
    check(rec_data["placed_sha256"] == sha256_bytes(placed_all), "placed_sha256 mismatch")
    check_record_metadata(rec_data, rebuilt_all, placed_all)
    records = rec_data["records"]
    total_bytes = 0
    total_relocs = 0
    for rec, tgt in zip(records, TARGETS):
        check(rec["id"] == tgt["id"], f"id mismatch {rec['id']}")
        check(rec["start"] == tgt["start"] and rec["end"] == tgt["end"], f"range mismatch {rec['id']}")
        sz = tgt["size"]
        off = rec["offset"]
        check(rec["length"] == sz, f"length mismatch {rec['id']}")
        rb = rebuilt_all[off : off + sz]
        pb = placed_all[off : off + sz]
        tb = read_target_slice(raw, tsec, tgt["start"], tgt["end"])
        check(sha256_bytes(rb) == rec["rebuilt_body_sha256"], f"rebuilt body sha mismatch {rec['id']}")
        check(sha256_bytes(pb) == rec["placed_body_sha256"], f"placed body sha mismatch {rec['id']}")
        check(sha256_bytes(tb) == rec["target_body_sha256"], f"target body sha mismatch {rec['id']}")
        cmp_rb = byte_progress.compare(rb, tb, rec["relocations"])
        check(cmp_rb["relocation_qualified"] and not cmp_rb["non_relocation_difference_offsets"], f"rebuilt compare failed {rec['id']}")
        recomputed_pb = place_relocations(rb, tb, rec["relocations"])
        check(recomputed_pb == pb == tb, f"placed body check failed {rec['id']}")
        check(rec["unwind"]["result"] == "equal", f"unwind result not equal {rec['id']}")
        total_bytes += sz
        total_relocs += len(rec["relocations"])
    return total_bytes, total_relocs


def run_static_controls(root: Path, rec_data: dict, rebuilt_all: bytes, placed_all: bytes, raw: bytes, tsec: dict) -> int:
    passed = 0

    def must_fail(name: str, fn) -> None:
        nonlocal passed
        try:
            fn()
        except Exception:
            passed += 1
            return
        raise AssertionError(f"negative control did NOT fail: {name}")

    # 1. Unmasked byte flip in rebuilt.bin
    b = bytearray(rebuilt_all)
    b[0] ^= 0xFF
    r1 = copy.deepcopy(rec_data)
    r1["rebuilt_sha256"] = sha256_bytes(bytes(b))
    r1["records"][0]["rebuilt_body_sha256"] = sha256_bytes(bytes(b[: TARGETS[0]["size"]]))
    must_fail("unmasked_byte_flip", lambda: verify_static(root, r1, bytes(b), placed_all, raw, tsec))

    # 2. Drop one relocation
    r2 = copy.deepcopy(rec_data)
    r2["records"][0]["relocations"].pop(0)
    must_fail("drop_relocation", lambda: verify_static(root, r2, rebuilt_all, placed_all, raw, tsec))

    # 3. Shift one relocation offset by +1
    r3 = copy.deepcopy(rec_data)
    r3["records"][0]["relocations"][0]["offset"] += 1
    must_fail("shift_relocation", lambda: verify_static(root, r3, rebuilt_all, placed_all, raw, tsec))

    # 4. Truncate rebuilt.bin
    must_fail("truncate_rebuilt", lambda: verify_static(root, rec_data, rebuilt_all[:-1], placed_all, raw, tsec))

    # 5. Tamper placed.bin byte
    p5 = bytearray(placed_all)
    p5[0] ^= 0x01
    r5 = copy.deepcopy(rec_data)
    r5["placed_sha256"] = sha256_bytes(bytes(p5))
    r5["records"][0]["placed_body_sha256"] = sha256_bytes(bytes(p5[: TARGETS[0]["size"]]))
    must_fail("tamper_placed", lambda: verify_static(root, r5, rebuilt_all, bytes(p5), raw, tsec))

    # 6. Out-of-bounds relocation
    r6 = copy.deepcopy(rec_data)
    r6["records"][0]["relocations"].append({"offset": TARGETS[0]["size"] - 2, "width": 4, "kind": 4, "addend": -4, "symbol": "bad"})
    must_fail("oob_reloc", lambda: verify_static(root, r6, rebuilt_all, placed_all, raw, tsec))

    # 7. Wrong target SHA-256
    r7 = copy.deepcopy(rec_data)
    r7["target_sha256"] = "0" * 64
    must_fail("wrong_target_sha", lambda: verify_static(root, r7, rebuilt_all, placed_all, raw, tsec))

    return passed


def verify_registry(root: Path, rec_data: dict) -> None:
    shard_path = root / SHARD_REL
    check(shard_path.is_file(), f"missing shard {SHARD_REL}")
    shard = json.loads(shard_path.read_text(encoding="utf-8"))
    check(shard.get("schema_version") == 1, "bad shard schema_version")
    by_id = {w["id"]: w for w in shard["windows"]}
    check(len(by_id) == len(TARGETS), "shard window count mismatch")
    for rec in rec_data["records"]:
        w = by_id[rec["id"]]
        check(w["component"] == "foundation" and w.get("dependency") == "vendored-crates", f"bad component/dep {w['id']}")
        check(w["start"] == rec["start"] and w["end"] == rec["end"], f"shard range mismatch {w['id']}")
        check(w["source"]["body_sha256"] == w["target_body_sha256"] == rec["target_body_sha256"], f"shard not raw-equal {w['id']}")
        pc = w.get("prior_candidate")
        check(isinstance(pc, dict), f"missing prior_candidate {w['id']}")
        check(pc["source"]["path"] == f"{PACKET_REL}/rebuilt.bin", f"bad prior_candidate path {w['id']}")
        check(pc["source"]["body_sha256"] == rec["rebuilt_body_sha256"], f"bad prior_candidate sha {w['id']}")

    idx = json.loads((root / "research/byte-windows.json").read_text(encoding="utf-8"))
    check(SHARD_REL in idx["shards"], f"{SHARD_REL} not in research/byte-windows.json shards")
    ev = idx["evidence_sha256"]
    for rel in (SHARD_REL, f"{PACKET_REL}/rebuilt.bin", f"{PACKET_REL}/placed.bin", f"{PACKET_REL}/records.json"):
        check(rel in ev and ev[rel] == sha256_bytes((root / rel).read_bytes()), f"evidence_sha256 mismatch for {rel}")


def run_rebuild(root: Path, raw: bytes, tsec: dict, write: bool = False) -> None:
    harness_dir = HERE / "harness"
    audit_harness_hygiene(harness_dir)
    with tempfile.TemporaryDirectory(prefix="agy-bridge-bvs-") as td_str:
        td = Path(td_str)
        cargo_home = td / "empty-cargo-home"
        cargo_home.mkdir()
        objs_a = build_harness(harness_dir, td / "build_a", cargo_home, root, run_tests=True)
        matches_a = extract_matches(objs_a, raw, tsec)
        check(len(matches_a) == len(TARGETS), f"build_a matched {len(matches_a)}/{len(TARGETS)}")

        objs_b = build_harness(harness_dir, td / "build_b", cargo_home, root, run_tests=False)
        matches_b = extract_matches(objs_b, raw, tsec)
        check(len(matches_b) == len(TARGETS), f"build_b matched {len(matches_b)}/{len(TARGETS)}")

        rebuilt_buf = bytearray()
        placed_buf = bytearray()
        records = []
        for tgt in TARGETS:
            va = tgt["start"]
            ma, mb = matches_a[va], matches_b[va]
            check(ma["rebuilt"] == mb["rebuilt"], f"nondeterministic rebuild for {va:#x}")
            check(ma["relocations"] == mb["relocations"], f"nondeterministic relocations for {va:#x}")
            unwind = verify_unwind(ma["obj"], ma["symbol"], va, root)
            pb = place_relocations(ma["rebuilt"], ma["target"], ma["relocations"])
            off = len(rebuilt_buf)
            rebuilt_buf.extend(ma["rebuilt"])
            placed_buf.extend(pb)
            records.append({
                "id": tgt["id"],
                "label": tgt["label"],
                "format": tgt["format"],
                "start": tgt["start"],
                "end": tgt["end"],
                "offset": off,
                "length": tgt["size"],
                "symbol": ma["symbol"],
                "rebuilt_body_sha256": sha256_bytes(ma["rebuilt"]),
                "placed_body_sha256": sha256_bytes(pb),
                "target_body_sha256": sha256_bytes(ma["target"]),
                "relocations": ma["relocations"],
                "unwind": unwind,
            })

        rebuilt_bytes = bytes(rebuilt_buf)
        placed_bytes = bytes(placed_buf)
        rec_obj = {
            "packet": "RE-011-node115-agy-bridge-bvs-callees",
            "target": TARGET_REL,
            "target_sha256": TARGET_SHA256,
            "rustc": subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
            "profile": "release (opt-level=3, overflow-checks=true, lto=thin, codegen-units=3)",
            "rebuilt_sha256": sha256_bytes(rebuilt_bytes),
            "placed_sha256": sha256_bytes(placed_bytes),
            "total_bytes": len(placed_bytes),
            "total_relocations": sum(len(r["relocations"]) for r in records),
            "records": records,
        }

        # Source-mutation negative control: add an extra u64 field to ValidatorProfile and confirm rebuild rejects!
        mut_harness = td / "mut_harness"
        shutil.copytree(harness_dir, mut_harness)
        # Fix relative [patch.crates-io] paths from temp dir back to repo root
        ct = (mut_harness / "Cargo.toml").read_text(encoding="utf-8")
        ct = ct.replace("../../../../src/", f"{root}/src/")
        (mut_harness / "Cargo.toml").write_text(ct, encoding="utf-8")
        lib_rs = mut_harness / "mid/src/lib.rs"
        ls = lib_rs.read_text(encoding="utf-8")
        mutated = ls.replace(
            "pub signer: [u8; 20],",
            "pub signer: [u8; 20],\n        pub extra_mutation_sentinel: u64,",
        ).replace(
            "signer,\n            })",
            "signer,\n                extra_mutation_sentinel: power,\n            })",
        )
        check(mutated != ls, "mutation did not modify mid/src/lib.rs")
        lib_rs.write_text(mutated, encoding="utf-8")
        mut_objs = build_harness(mut_harness, td / "build_mut", cargo_home, root, run_tests=False)
        mut_matches = extract_matches(mut_objs, raw, tsec)
        check(len(mut_matches) == 0, f"source-mutation control unexpectedly matched: {list(mut_matches)}")

        if write:
            (HERE / "rebuilt.bin").write_bytes(rebuilt_bytes)
            (HERE / "placed.bin").write_bytes(placed_bytes)
            (HERE / "records.json").write_text(json.dumps(rec_obj, indent=2) + "\n", encoding="utf-8")
            print(f"WROTE rebuilt.bin ({len(rebuilt_bytes)} B), placed.bin ({len(placed_bytes)} B), records.json")
        else:
            check((HERE / "rebuilt.bin").read_bytes() == rebuilt_bytes, "rebuilt.bin differs from clean rebuild")
            check((HERE / "placed.bin").read_bytes() == placed_bytes, "placed.bin differs from clean rebuild")
            print("REBUILD PASS: deterministic double-build + unwind equal + source-mutation control rejected")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()

    raw, tsec = load_target_text(ROOT)
    if args.write:
        run_rebuild(ROOT, raw, tsec, write=True)
        return 0

    if args.rebuild:
        run_rebuild(ROOT, raw, tsec, write=False)

    rec_data = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    rebuilt_all = (HERE / "rebuilt.bin").read_bytes()
    placed_all = (HERE / "placed.bin").read_bytes()
    audit_harness_hygiene(HERE / "harness")
    total_bytes, total_relocs = verify_static(ROOT, rec_data, rebuilt_all, placed_all, raw, tsec)
    verify_registry(ROOT, rec_data)
    if args.self_test:
        n_ctrl = run_static_controls(ROOT, rec_data, rebuilt_all, placed_all, raw, tsec)
        print(
            f"SELF-TEST PASS: {len(TARGETS)} windows ({total_bytes}/{total_bytes} B raw-equal, "
            f"{total_relocs} relocations audited, unwind=equal, {n_ctrl}/7 static controls rejected)"
        )
    else:
        print(f"CHECK PASS: {len(TARGETS)} windows ({total_bytes}/{total_bytes} B raw-equal, {total_relocs} relocations audited)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
