#!/usr/bin/env python3
"""RE-007 #3925 batch 9: node #115 Vault::modify (0x44ad030..0x44ad9d4, 2,468 B).

Rebuilds the clean-room Rust `Vault::modify` (`l1/src/vault/mod.rs`) implementation
with `rustc 1.95.0` ThinLTO (`opt-level = 3`, `overflow-checks = true`, `lto = "thin"`,
`codegen-units = 4`, `#![forbid(unsafe_code)]`, zero `crates.io` registry dependencies)
and verifies the complete `#115` `.eh_frame` FDE `0x44ad030..0x44ad9d4` (2,468 B,
28 relocations, 2,356/2,356 non-relocation bytes equal = 100.00%, 0 diffs).

Usage:
  --verify    verify committed bodies.bin + records.json against #115 + corruption controls (default)
  --rebuild   rebuild offline in an empty CARGO_HOME and require identical bodies.bin
  --generate  rebuild twice (determinism check), write bodies.bin, records.json, offline.log
  --register  add the window to research/byte-windows/vaults-batch9.json and byte-windows.json
"""
import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REL = HERE.relative_to(ROOT).as_posix()
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BIN_NAME = "hl_vmod_bin"

WINDOW_ID = "node115-i3925-b9-vaults-44ad030"
START = 0x44AD030
END = 0x44AD9D4
SIZE = END - START  # 2468
LABEL = "vaults Vault::modify (RE-007 i3925-b9; lead l1/src/vault/mod.rs)"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402


def _strict_object_pairs_212_2034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_obj_fn(obj_path: Path, substr: str):
    raw = obj_path.read_bytes()
    secs = sections(raw)
    symtab = [s for s in secs if s["type"] == 2][0]
    strtab = [s for s in secs if s["name"] == ".strtab"][0]

    def sym_name(idx: int) -> str:
        st_name = struct.unpack_from("<I", raw, symtab["offset"] + idx * 24)[0]
        end = raw.index(b"\x00", strtab["offset"] + st_name)
        return raw[strtab["offset"] + st_name : end].decode("utf-8", "replace")

    for s in secs:
        sname = s["name"]
        if s["type"] == 1 and sname.startswith(".text.") and substr in sname:
            body = raw[s["offset"] : s["offset"] + s["size"]]
            rel_sec = [r for r in secs if r["name"] == ".rela" + sname]
            rels = []
            if rel_sec:
                rs = rel_sec[0]
                for off in range(rs["offset"], rs["offset"] + rs["size"], 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", raw, off)
                    r_sym, r_type = r_info >> 32, r_info & 0xFFFFFFFF
                    rels.append(
                        {
                            "offset": r_off,
                            "size": 8 if r_type == 1 else 4,
                            "type": r_type,
                            "addend": r_add,
                            "symbol": sym_name(r_sym),
                        }
                    )
            rels.sort(key=lambda r: r["offset"])
            return sname, body, rels
    return None


def build_harness(work_dir: Path, locked: bool = True):
    cargo_home = work_dir / "cargo_home"
    target_dir = work_dir / "target"
    cargo_home.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["CARGO_HOME"] = str(cargo_home)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["CARGO_BUILD_JOBS"] = env.get("CARGO_BUILD_JOBS", "8")
    env["RUSTC_BOOTSTRAP"] = "0"
    cmd = [
        "cargo",
        "+1.95.0",
        "rustc",
        "-p",
        BIN_NAME,
        "--release",
        "--offline",
    ]
    if locked:
        cmd.append("--locked")
    cmd += ["--", "-C", "save-temps"]
    subprocess.run(cmd, cwd=HERE / "harness", env=env, check=True)
    deps_dir = target_dir / "release/deps"
    for obj in sorted(deps_dir.glob(f"{BIN_NAME}-*hl_vmod_l1*.rcgu.o")):
        found = parse_obj_fn(obj, "vault_modify")
        if found is not None:
            return found
    raise RuntimeError("vault_modify symbol not found in post-ThinLTO objects")


def load_target():
    data = TARGET.read_bytes()
    assert sha(data) == TARGET_SHA256, "target hl-node SHA-256 mismatch"
    secs = sections(data)
    text = [s for s in secs if s["name"] == ".text"][0]
    _, fde_recs, _ = fde_extents(data)
    fdes = {r["start"]: r["end"] for r in fde_recs}
    e_phoff = struct.unpack_from("<Q", data, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    segs = []
    for i in range(e_phnum):
        p_type, p_flags, p_off, p_va, _, p_fsz, p_msz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            segs.append((p_va, p_va + p_fsz, p_off))
    return data, text, fdes, segs


def va_to_off(segs, va: int) -> int:
    for lo, hi, off in segs:
        if lo <= va < hi:
            return off + (va - lo)
    raise ValueError(f"VA {hex(va)} not mapped")


def verify_target_reloc_anchors(data: bytes, text: dict, segs: list, rels: list):
    """Verify key #115 target relocation anchors directly from the ELF bytes."""
    t_off = text["offset"] + (START - text["address"])
    t_body = data[t_off : t_off + SIZE]
    checked = {}
    for r in rels:
        off = r["offset"]
        disp = struct.unpack_from("<i", t_body, off)[0]
        va = START + off + 4 + disp
        if off == 0x169:
            assert va == 0x4716BE0, f"UserMap::get expected 0x4716be0 got {hex(va)}"
            checked["UserMap::get"] = hex(va)
        elif off == 0x1E8:
            assert va == 0x3935F50, f"BTreeMap::drop expected 0x3935f50 got {hex(va)}"
            checked["BTreeMap::drop"] = hex(va)
        elif off == 0x4F9:
            fval = struct.unpack_from("<d", data, va_to_off(segs, va))[0]
            assert fval == 10000.0, f"expected 10000.0 f64 at {hex(va)}, got {fval}"
            checked["f64_10000"] = f"{hex(va)}={fval}"
        elif off == 0x57A:
            assert va == 0x3C6D1B0, f"iter_spot expected 0x3c6d1b0 got {hex(va)}"
            checked["iter_spot"] = hex(va)
        elif off == 0x689:
            assert va == 0x37C4880, f"BTreeIter_spot::next expected 0x37c4880 got {hex(va)}"
            checked["BTreeIter_spot::next"] = hex(va)
        elif off == 0x72A:
            assert va == 0x3C6D040, f"iter_hold expected 0x3c6d040 got {hex(va)}"
            checked["iter_hold"] = hex(va)
        elif off == 0x847:
            assert va == 0x37C9030, f"BTreeIter_hold::next expected 0x37c9030 got {hex(va)}"
            checked["BTreeIter_hold::next"] = hex(va)
    assert len(checked) == 7, f"expected 7 anchor checks, got {checked}"
    return checked


def check_controls(t_body: bytes, body: bytes, rels: list) -> int:
    mask = bytearray(len(body))
    for r in rels:
        for k in range(r["offset"], r["offset"] + r["size"]):
            mask[k] = 1
    rejected = 0
    for i in range(len(body)):
        if mask[i]:
            continue
        mut = bytearray(body)
        mut[i] ^= 1
        res = bp.compare(t_body, bytes(mut), rels)
        assert not res["relocation_qualified"], f"control failed at offset {i}"
        rejected += 1
    bad_rels = [dict(r, offset=r["offset"] + 1) if idx == 0 else r for idx, r in enumerate(rels)]
    res_shift = bp.compare(t_body, body, bad_rels)
    assert not res_shift["relocation_qualified"], "relocation-shift control was not rejected"
    rejected += 1
    return rejected


def do_generate():
    lock_txt = (HERE / "harness/Cargo.lock").read_text()
    assert "registry+" not in lock_txt, "Cargo.lock must have 0 crates.io registry entries"

    with tempfile.TemporaryDirectory(prefix="b9_gen1_") as td1:
        sym1, body1, rels1 = build_harness(Path(td1), locked=True)
    with tempfile.TemporaryDirectory(prefix="b9_gen2_") as td2:
        sym2, body2, rels2 = build_harness(Path(td2), locked=True)

    assert body1 == body2, "non-deterministic rebuild!"
    assert rels1 == rels2, "non-deterministic relocations!"
    assert len(body1) == SIZE, f"expected {SIZE} B, got {len(body1)}"

    data, text, fdes, segs = load_target()
    assert fdes.get(START) == END, f"FDE extent mismatch for {hex(START)}: {fdes.get(START)}"
    t_off = text["offset"] + (START - text["address"])
    t_body = data[t_off : t_off + SIZE]

    res = bp.compare(t_body, body1, rels1)
    assert res["relocation_qualified"], f"not relocation_qualified: {res}"
    assert res["non_relocation_difference_offsets"] == [], f"diffs: {res['non_relocation_difference_offsets'][:10]}"

    anchors = verify_target_reloc_anchors(data, text, segs, rels1)
    ctrl_rejected = check_controls(t_body, body1, rels1)

    (HERE / "bodies.bin").write_bytes(body1)
    rec = {
        "work_item": HERE.name,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (x86_64-unknown-linux-gnu, opt-level=3, overflow-checks=true, lto=thin, cgu=4)",
        "bodies_sha256": sha(body1),
        "double_build_deterministic": True,
        "registry_crates_io_entries": 0,
        "window_count": 1,
        "total_bytes": SIZE,
        "total_non_relocation_bytes": res["non_relocation_bytes"],
        "total_equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
        "total_raw_equal_bytes": res["raw_equal_bytes"],
        "total_controls_rejected": ctrl_rejected,
        "windows": [
            {
                "id": WINDOW_ID,
                "label": LABEL,
                "start": START,
                "end": END,
                "size": SIZE,
                "symbol": sym1,
                "target_body_sha256": sha(t_body),
                "source_offset": 0,
                "source_length": SIZE,
                "source_body_sha256": sha(body1),
                "relocation_count": len(rels1),
                "non_relocation_bytes": res["non_relocation_bytes"],
                "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
                "raw_equal_bytes": res["raw_equal_bytes"],
                "anchors_verified": anchors,
                "controls_rejected": ctrl_rejected,
                "relocations": rels1,
            }
        ],
    }
    (HERE / "records.json").write_text(json.dumps(rec, indent=2) + "\n")

    log_lines = [
        f"RE-007 #3925 batch 9 offline verification log (node #115 {TARGET_SHA256})",
        f"double_build_deterministic=True registry_crates_io_entries=0",
        f"bodies.bin sha256={sha(body1)} ({SIZE} B)",
        f"window: {WINDOW_ID} {hex(START)}..{hex(END)} ({SIZE} B)",
        f"  relocations={len(rels1)} unmasked={res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} raw_equal={res['raw_equal_bytes']} diffs=0",
        f"  anchors={anchors}",
        f"  controls_rejected={ctrl_rejected}/{ctrl_rejected}",
    ]
    (HERE / "offline.log").write_text("\n".join(log_lines) + "\n")
    print("\n".join(log_lines))


def do_verify(rebuild: bool = False):
    rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_212_2034)
    blob = (HERE / "bodies.bin").read_bytes()
    assert sha(blob) == rec["bodies_sha256"], "bodies.bin sha256 mismatch"
    lock_txt = (HERE / "harness/Cargo.lock").read_text()
    assert "registry+" not in lock_txt, "Cargo.lock must have 0 crates.io registry entries"

    if rebuild:
        with tempfile.TemporaryDirectory(prefix="b9_verify_") as td:
            _, body, _ = build_harness(Path(td), locked=True)
            assert body == blob, "rebuilt bodies.bin differs from committed bodies.bin"

    data, text, fdes, segs = load_target()
    w = rec["windows"][0]
    assert fdes.get(w["start"]) == w["end"], f"FDE mismatch {hex(w['start'])}"
    ln = w["end"] - w["start"]
    t_off = text["offset"] + (w["start"] - text["address"])
    t_body = data[t_off : t_off + ln]
    assert sha(t_body) == w["target_body_sha256"]
    body = blob[w["source_offset"] : w["source_offset"] + w["source_length"]]
    assert sha(body) == w["source_body_sha256"]
    res = bp.compare(t_body, body, w["relocations"])
    assert res["relocation_qualified"] and res["non_relocation_difference_offsets"] == []
    verify_target_reloc_anchors(data, text, segs, w["relocations"])
    ctrl = check_controls(t_body, body, w["relocations"])
    assert ctrl == rec["total_controls_rejected"]
    print(
        f"PASS {HERE.name}: 1 FDE, {ln} B, "
        f"{res['equal_non_relocation_bytes']}/{res['non_relocation_bytes']} unmasked equal, "
        f"{ctrl}/{ctrl} controls rejected"
        + (" (offline --rebuild PASS)" if rebuild else "")
    )


def do_register():
    rec = json.loads((HERE / "records.json").read_text())
    rec_rel = f"{REL}/records.json"
    rec_sha = sha((HERE / "records.json").read_bytes())
    shard_rel = "research/byte-windows/vaults-batch9.json"
    shard_path = ROOT / shard_rel
    if shard_path.exists():
        shard_data = json.loads(shard_path.read_text())
    else:
        shard_data = {"schema_version": 1, "windows": []}
    existing_starts = {w["start"] for w in shard_data["windows"]}
    new_ws = []
    for idx, w in enumerate(rec["windows"]):
        if w["start"] in existing_starts:
            continue
        new_ws.append(
            {
                "id": w["id"],
                "label": w["label"],
                "component": "vaults",
                "target": "node115",
                "start": w["start"],
                "end": w["end"],
                "target_body_sha256": w["target_body_sha256"],
                "source": {
                    "path": f"{REL}/bodies.bin",
                    "encoding": "binary",
                    "offset": w["source_offset"],
                    "length": w["source_length"],
                    "body_sha256": w["source_body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": "Complete #115 .eh_frame FDE and post-ThinLTO STT_FUNC of equal length",
                "evidence": rec_rel,
                "relocations": {
                    "path": rec_rel,
                    "pointer": ["windows", idx, "relocations"],
                },
            }
        )
    shard_data["windows"].extend(new_ws)
    shard_data["windows"].sort(key=lambda x: (x["start"], x["end"], x["id"]))
    shard_path.write_text(json.dumps(shard_data, separators=(",", ":")) + "\n")

    bw_path = ROOT / "research/byte-windows.json"
    bw = json.loads(bw_path.read_text())
    shards = bw.setdefault("shards", [])
    if shard_rel not in shards:
        shards.append(shard_rel)
        shards.sort()
    bw.setdefault("evidence_sha256", {})[rec_rel] = rec_sha
    bw["evidence_sha256"][f"{REL}/bodies.bin"] = sha((HERE / "bodies.bin").read_bytes())
    bw_path.write_text(json.dumps(bw, indent=2) + "\n")
    print(f"Registered {len(new_ws)} new window(s) into {shard_rel} and updated byte-windows.json")


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--register", action="store_true")
    ap.add_argument("--verify", action="store_true")
    args = ap.parse_args()
    if args.generate:
        do_generate()
    elif args.register:
        do_register()
    else:
        do_verify(rebuild=args.rebuild)
