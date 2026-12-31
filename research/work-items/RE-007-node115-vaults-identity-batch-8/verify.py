#!/usr/bin/env python3
"""RE-007 #3925 batch 8: node #115 vaults JSON PrettyFormatter serializers (9 FDEs, 7,155 B).

Rebuilds three clean-room Rust `serde::Serialize` implementations under `serde_json` 1.0.154
`PrettyFormatter` (`SubAccount`, `Vault`, `FollowerOwnership`) with `rustc 1.95.0` ThinLTO
(`#![forbid(unsafe_code)]`, zero `crates.io` registry dependencies) and verifies all 9 CGU
copies across node #115 `.text`:
  - `SubAccount` JSON pretty (3 x 836 B): 0x274bc70, 0x366b500, 0x4d6e0f0
  - `Vault` JSON pretty (3 x 976 B): 0x28ba160, 0x44a6320, 0x4d7ea60
  - `FollowerOwnership` JSON pretty (3 x 573 B): 0x28ba5b0, 0x44a6f30, 0x4d7f170

Usage:
  --verify    verify committed bodies.bin + records.json against #115 + corruption controls (default)
  --rebuild   rebuild offline in an empty CARGO_HOME and require identical bodies.bin
  --generate  rebuild twice (determinism check), write bodies.bin, records.json, offline.log
  --register  add the 9 windows to research/byte-windows/fp-vaults.json and evidence_sha256
"""
import argparse
import hashlib
import json
import os
import re
import shutil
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
BIN_NAME = "hl_i3925_b8_json_pretty"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGETS = [
    {
        "id": "node115-i3925-b8-vaults-274bc70",
        "start": 0x274BC70,
        "end": 0x274BFB4,
        "sym_substr": "sub..SubAccount$GT$9serialize",
        "kind": "SubAccount",
        "label": "vaults <SubAccount as Serialize>::serialize JSON pretty CGU-1 (RE-007 i3925-b8; lead l1/src/sub_account.rs)",
        "expected_keys": ["n", "s", "m"],
    },
    {
        "id": "node115-i3925-b8-vaults-366b500",
        "start": 0x366B500,
        "end": 0x366B844,
        "sym_substr": "sub..SubAccount$GT$9serialize",
        "kind": "SubAccount",
        "label": "vaults <SubAccount as Serialize>::serialize JSON pretty CGU-2 (RE-007 i3925-b8; lead l1/src/sub_account.rs)",
        "expected_keys": ["n", "s", "m"],
    },
    {
        "id": "node115-i3925-b8-vaults-4d6e0f0",
        "start": 0x4D6E0F0,
        "end": 0x4D6E434,
        "sym_substr": "sub..SubAccount$GT$9serialize",
        "kind": "SubAccount",
        "label": "vaults <SubAccount as Serialize>::serialize JSON pretty CGU-3 (RE-007 i3925-b8; lead l1/src/sub_account.rs)",
        "expected_keys": ["n", "s", "m"],
    },
    {
        "id": "node115-i3925-b8-vaults-28ba160",
        "start": 0x28BA160,
        "end": 0x28BA530,
        "sym_substr": "sub..Vault$GT$9serialize",
        "kind": "Vault",
        "label": "vaults <Vault as Serialize>::serialize JSON pretty CGU-1 (RE-007 i3925-b8; lead l1/src/vault/mod.rs)",
        "expected_keys": [
            "name", "description", "create_time", "vault_user", "leader",
            "leader_commission", "is_closed", "lockup_duration", "allow_deposits",
            "always_close_on_withdraw",
        ],
    },
    {
        "id": "node115-i3925-b8-vaults-44a6320",
        "start": 0x44A6320,
        "end": 0x44A66F0,
        "sym_substr": "sub..Vault$GT$9serialize",
        "kind": "Vault",
        "label": "vaults <Vault as Serialize>::serialize JSON pretty CGU-2 (RE-007 i3925-b8; lead l1/src/vault/mod.rs)",
        "expected_keys": [
            "name", "description", "create_time", "vault_user", "leader",
            "leader_commission", "is_closed", "lockup_duration", "allow_deposits",
            "always_close_on_withdraw",
        ],
    },
    {
        "id": "node115-i3925-b8-vaults-4d7ea60",
        "start": 0x4D7EA60,
        "end": 0x4D7EE30,
        "sym_substr": "sub..Vault$GT$9serialize",
        "kind": "Vault",
        "label": "vaults <Vault as Serialize>::serialize JSON pretty CGU-3 (RE-007 i3925-b8; lead l1/src/vault/mod.rs)",
        "expected_keys": [
            "name", "description", "create_time", "vault_user", "leader",
            "leader_commission", "is_closed", "lockup_duration", "allow_deposits",
            "always_close_on_withdraw",
        ],
    },
    {
        "id": "node115-i3925-b8-vaults-28ba5b0",
        "start": 0x28BA5B0,
        "end": 0x28BA7ED,
        "sym_substr": "sub..FollowerOwnership$GT$9serialize",
        "kind": "FollowerOwnership",
        "label": "vaults <FollowerOwnership as Serialize>::serialize JSON pretty CGU-1 (RE-007 i3925-b8; lead l1/src/vault/mod.rs)",
        "expected_keys": ["f", "b"],
    },
    {
        "id": "node115-i3925-b8-vaults-44a6f30",
        "start": 0x44A6F30,
        "end": 0x44A716D,
        "sym_substr": "sub..FollowerOwnership$GT$9serialize",
        "kind": "FollowerOwnership",
        "label": "vaults <FollowerOwnership as Serialize>::serialize JSON pretty CGU-2 (RE-007 i3925-b8; lead l1/src/vault/mod.rs)",
        "expected_keys": ["f", "b"],
    },
    {
        "id": "node115-i3925-b8-vaults-4d7f170",
        "start": 0x4D7F170,
        "end": 0x4D7F3AD,
        "sym_substr": "sub..FollowerOwnership$GT$9serialize",
        "kind": "FollowerOwnership",
        "label": "vaults <FollowerOwnership as Serialize>::serialize JSON pretty CGU-3 (RE-007 i3925-b8; lead l1/src/vault/mod.rs)",
        "expected_keys": ["f", "b"],
    },
]


def _strict_object_pairs_220_0034(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def load_target():
    data = TARGET.read_bytes()
    assert sha(data) == TARGET_SHA256, "target SHA-256 mismatch"
    text = [s for s in sections(data) if s["name"] == ".text"][0]
    _, fde_recs, _ = fde_extents(data)
    fdes = {r["start"]: r["end"] for r in fde_recs}
    # Load PT_LOAD segments for VA -> bytes
    phoff = struct.unpack_from("<Q", data, 32)[0]
    phentsize, phnum = struct.unpack_from("<HH", data, 54)
    segs = []
    for i in range(phnum):
        pt, _, po, pv, _, pfs, _, _ = struct.unpack_from("<IIQQQQQQ", data, phoff + i * phentsize)
        if pt == 1:
            segs.append((pv, pv + pfs, po))
    return data, text, fdes, segs


def read_va(data, segs, va, n):
    for lo, hi, off in segs:
        if lo <= va and va + n <= hi:
            return data[off + va - lo : off + va - lo + n]
    raise ValueError(f"VA {hex(va)} not file-backed")


def parse_o_for_sym(path: Path, substr: str):
    raw = path.read_bytes()
    if raw[:4] != b"\x7fELF":
        return []
    shoff = struct.unpack_from("<Q", raw, 40)[0]
    shentsize, shnum, _ = struct.unpack_from("<HHH", raw, 58)
    secs = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * shentsize) for i in range(shnum)]

    def gstr(off, pos):
        end = raw.index(b"\x00", off + pos)
        return raw[off + pos : end].decode("utf-8", "replace")

    relas = {}
    symtab = None
    str_off = 0
    for s in secs:
        if s[1] == 2:
            symtab = s
            str_off = secs[s[6]][4]
    sym_names = []
    if symtab:
        for p in range(symtab[4], symtab[4] + symtab[5], symtab[9]):
            st_name = struct.unpack_from("<I", raw, p)[0]
            sym_names.append(gstr(str_off, st_name))

    for s in secs:
        if s[1] == 4:
            relas[s[7]] = [
                struct.unpack_from("<QQq", raw, p) for p in range(s[4], s[4] + s[5], s[9])
            ]

    hits = []
    if symtab:
        for p in range(symtab[4], symtab[4] + symtab[5], symtab[9]):
            st_name, _, _, st_shndx, st_val, st_size = struct.unpack_from("<IBBHQQ", raw, p)
            if st_size == 0 or st_shndx == 0 or st_shndx >= len(secs):
                continue
            nm = gstr(str_off, st_name)
            if substr in nm:
                sc = secs[st_shndx]
                body = raw[sc[4] + st_val : sc[4] + st_val + st_size]
                rels = []
                for r_off, r_info, r_add in relas.get(st_shndx, []):
                    if st_val <= r_off < st_val + st_size:
                        sym_idx = r_info >> 32
                        rels.append(
                            {
                                "offset": r_off - st_val,
                                "kind": r_info & 0xFFFFFFFF,
                                "addend": r_add,
                                "symbol": sym_names[sym_idx] if sym_idx < len(sym_names) else "",
                            }
                        )
                rels.sort(key=lambda r: r["offset"])
                hits.append((nm, body, rels))
    return hits


def build_harness(target_dir: Path, locked: bool = True):
    with tempfile.TemporaryDirectory(prefix="cargo_home_b8_") as ch:
        env = os.environ.copy()
        env["CARGO_HOME"] = ch
        env["CARGO_TARGET_DIR"] = str(target_dir)
        env["RUSTFLAGS"] = "-C save-temps -C codegen-units=256"
        env["CARGO_BUILD_JOBS"] = "8"
        cmd = [
            "cargo",
            "+1.95.0",
            "build",
            "--release",
            "--target",
            "x86_64-unknown-linux-gnu",
            "--offline",
            "--manifest-path",
            str(HERE / "harness/Cargo.toml"),
        ]
        if locked:
            cmd.append("--locked")
        subprocess.check_call(cmd, env=env)
    deps = target_dir / "x86_64-unknown-linux-gnu/release/deps"
    extracted = {}
    for kind, substr in [
        ("SubAccount", "sub..SubAccount$GT$9serialize"),
        ("Vault", "sub..Vault$GT$9serialize"),
        ("FollowerOwnership", "sub..FollowerOwnership$GT$9serialize"),
    ]:
        hits = []
        for o in sorted(deps.glob(f"{BIN_NAME}*.rcgu.o")):
            hits.extend(parse_o_for_sym(o, substr))
        assert len(hits) == 1, f"expected 1 symbol for {kind}, got {len(hits)}"
        extracted[kind] = hits[0]
    return extracted


def verify_key_literals(data, text, segs, start, end, expected_keys):
    """Verify every expected JSON key literal is loaded via lea rsi,[rip+disp] in the target FDE."""
    t_off = text["offset"] + (start - text["address"])
    body = data[t_off : t_off + (end - start)]
    found_prefixes = []
    # Match 48 8d 35 <disp32> (lea rsi, [rip + disp32])
    i = 0
    while True:
        i = body.find(b"\x48\x8d\x35", i)
        if i == -1 or i + 7 > len(body):
            break
        disp = struct.unpack_from("<i", body, i + 3)[0]
        va = start + i + 7 + disp
        try:
            s = read_va(data, segs, va, 32).decode("ascii", "replace")
            found_prefixes.append(s)
        except ValueError:
            pass
        i += 1
    for k in expected_keys:
        assert any(p.startswith(k) for p in found_prefixes), (
            f"key {k!r} not found in target {hex(start)} lea rsi,[rip+...]: {found_prefixes}"
        )
    return len(expected_keys)


def check_controls(t_body: bytes, body: bytes, rels: list):
    """Verify single-bit unmasked corruption + relocation shift negative controls."""
    mask = set()
    for r in rels:
        mask.update(range(r["offset"], r["offset"] + 4))
    unmasked = [i for i in range(len(body)) if i not in mask]
    # Flip bit 0 of every unmasked byte -> must fail relocation_qualified
    for pos in unmasked:
        mut = bytearray(body)
        mut[pos] ^= 1
        res = bp.compare(t_body, bytes(mut), rels)
        assert not res["relocation_qualified"], f"bit-flip control at {pos} unexpectedly passed"
    # Shift first relocation by +8 -> must fail
    shifted = [dict(r) for r in rels]
    shifted[0]["offset"] = (shifted[0]["offset"] + 8) % (len(body) - 4)
    res_shift = bp.compare(t_body, body, shifted)
    assert not res_shift["relocation_qualified"], "reloc-shift control unexpectedly passed"
    return len(unmasked)


def do_generate():
    # Ensure Cargo.lock exists and has 0 registry+ entries
    lock_path = HERE / "harness/Cargo.lock"
    with tempfile.TemporaryDirectory(prefix="b8_gen_a_") as td_a, tempfile.TemporaryDirectory(
        prefix="b8_gen_b_"
    ) as td_b:
        ex_a = build_harness(Path(td_a), locked=lock_path.exists())
        lock_txt = lock_path.read_text()
        assert "registry+" not in lock_txt, "Cargo.lock contains crates.io registry entry!"
        ex_b = build_harness(Path(td_b), locked=True)
        for k in ex_a:
            assert ex_a[k][1] == ex_b[k][1], f"double-build nondeterminism for {k}"
            assert [(r["offset"], r["kind"], r["addend"]) for r in ex_a[k][2]] == [
                (r["offset"], r["kind"], r["addend"]) for r in ex_b[k][2]
            ], f"reloc nondeterminism for {k}"

    data, text, fdes, segs = load_target()
    # Pack 3 distinct rebuilt bodies into bodies.bin in canonical order
    order = ["SubAccount", "Vault", "FollowerOwnership"]
    blob = bytearray()
    offsets = {}
    for k in order:
        nm, body, rels = ex_a[k]
        offsets[k] = (len(blob), len(body), sha(body), nm, rels)
        blob.extend(body)

    (HERE / "bodies.bin").write_bytes(bytes(blob))
    windows_rec = []
    tot_bytes = 0
    tot_unmasked = 0
    tot_controls = 0
    for spec in TARGETS:
        s, e = spec["start"], spec["end"]
        assert fdes.get(s) == e, f"FDE extent mismatch for {hex(s)}: {fdes.get(s)} != {e}"
        off, ln, bsha, nm, rels = offsets[spec["kind"]]
        assert ln == e - s, f"size mismatch for {hex(s)}: {ln} != {e - s}"
        t_off = text["offset"] + (s - text["address"])
        t_body = data[t_off : t_off + ln]
        body = bytes(blob[off : off + ln])
        res = bp.compare(t_body, body, rels)
        assert res["relocation_qualified"], f"compare failed for {hex(s)}: {res}"
        assert res["non_relocation_difference_offsets"] == []
        keys_ok = verify_key_literals(data, text, segs, s, e, spec["expected_keys"])
        ctrl_ok = check_controls(t_body, body, rels)
        tot_bytes += ln
        tot_unmasked += res["equal_non_relocation_bytes"]
        tot_controls += ctrl_ok + 1
        windows_rec.append(
            {
                "id": spec["id"],
                "label": spec["label"],
                "component": "vaults",
                "target": "node115",
                "kind": spec["kind"],
                "start": s,
                "end": e,
                "size": ln,
                "target_body_sha256": sha(t_body),
                "source_offset": off,
                "source_length": ln,
                "source_body_sha256": bsha,
                "symbol": nm,
                "relocations": [
                    {"offset": r["offset"], "kind": r["kind"], "addend": r["addend"]}
                    for r in rels
                ],
                "relocation_symbols": [r["symbol"] for r in rels],
                "non_relocation_bytes": res["non_relocation_bytes"],
                "equal_non_relocation_bytes": res["equal_non_relocation_bytes"],
                "raw_equal_bytes": res["raw_equal_bytes"],
                "verified_keys": spec["expected_keys"],
                "keys_checked": keys_ok,
                "controls_rejected": ctrl_ok + 1,
            }
        )

    rec = {
        "schema_version": 1,
        "work_item": HERE.name,
        "component": "vaults",
        "issue": 3925,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (59807616e 2026-04-14)",
        "profile": "opt-level=3, overflow-checks=true, lto=thin, codegen-units=256, #![forbid(unsafe_code)], 0 crates.io registry entries",
        "bodies_sha256": sha(bytes(blob)),
        "double_build_deterministic": True,
        "window_count": len(windows_rec),
        "total_bytes": tot_bytes,
        "total_equal_non_relocation_bytes": tot_unmasked,
        "total_controls_rejected": tot_controls,
        "windows": windows_rec,
    }
    (HERE / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
    log_lines = [
        f"RE-007-node115-vaults-identity-batch-8 generation & verification log",
        f"target={TARGET_SHA256}",
        f"bodies.bin sha256={rec['bodies_sha256']} (double-build deterministic PASS, empty CARGO_HOME, 0 registry+ entries)",
        f"matched={len(windows_rec)} FDEs, total_bytes={tot_bytes} B, equal_non_relocation={tot_unmasked}/{tot_unmasked} (100.00%), controls_rejected={tot_controls}/{tot_controls}",
    ]
    for w in windows_rec:
        log_lines.append(
            f"  {w['id']} {hex(w['start'])}..{hex(w['end'])} ({w['size']} B) "
            f"unmasked={w['equal_non_relocation_bytes']}/{w['non_relocation_bytes']} "
            f"raw={w['raw_equal_bytes']} keys={w['keys_checked']} controls={w['controls_rejected']}"
        )
    (HERE / "offline.log").write_text("\n".join(log_lines) + "\n")
    print("\n".join(log_lines))


def do_verify(rebuild: bool = False):
    rec = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_220_0034)
    blob = (HERE / "bodies.bin").read_bytes()
    assert sha(blob) == rec["bodies_sha256"], "bodies.bin sha256 mismatch"
    lock_txt = (HERE / "harness/Cargo.lock").read_text()
    assert "registry+" not in lock_txt, "Cargo.lock must have 0 crates.io registry entries"

    if rebuild:
        with tempfile.TemporaryDirectory(prefix="b8_verify_") as td:
            ex = build_harness(Path(td), locked=True)
            rebuilt_blob = b"".join(ex[k][1] for k in ["SubAccount", "Vault", "FollowerOwnership"])
            assert rebuilt_blob == blob, "rebuilt bodies.bin differs from committed bodies.bin"

    data, text, fdes, segs = load_target()
    total_ctrl = 0
    for w in rec["windows"]:
        s, e = w["start"], w["end"]
        assert fdes.get(s) == e, f"FDE mismatch {hex(s)}"
        ln = e - s
        t_off = text["offset"] + (s - text["address"])
        t_body = data[t_off : t_off + ln]
        assert sha(t_body) == w["target_body_sha256"]
        body = blob[w["source_offset"] : w["source_offset"] + w["source_length"]]
        assert sha(body) == w["source_body_sha256"]
        res = bp.compare(t_body, body, w["relocations"])
        assert res["relocation_qualified"] and res["non_relocation_difference_offsets"] == []
        verify_key_literals(data, text, segs, s, e, w["verified_keys"])
        c = check_controls(t_body, body, w["relocations"])
        total_ctrl += c + 1
    assert total_ctrl == rec["total_controls_rejected"]
    print(
        f"PASS {HERE.name}: {rec['window_count']} FDEs, {rec['total_bytes']} B, "
        f"{rec['total_equal_non_relocation_bytes']}/{rec['total_equal_non_relocation_bytes']} unmasked equal, "
        f"{total_ctrl}/{total_ctrl} controls rejected"
        + (" (offline --rebuild PASS)" if rebuild else "")
    )


def do_register():
    rec = json.loads((HERE / "records.json").read_text())
    rec_rel = f"{REL}/records.json"
    rec_sha = sha((HERE / "records.json").read_bytes())
    fp_path = ROOT / "research/byte-windows/fp-vaults.json"
    fp_data = json.loads(fp_path.read_text())
    existing_starts = {w["start"] for w in fp_data["windows"]}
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
    fp_data["windows"].extend(new_ws)
    fp_data["windows"].sort(key=lambda x: (x["start"], x["end"], x["id"]))
    fp_path.write_text(json.dumps(fp_data, separators=(",", ":")) + "\n")

    bw_path = ROOT / "research/byte-windows.json"
    bw = json.loads(bw_path.read_text())
    bw.setdefault("evidence_sha256", {})[rec_rel] = rec_sha
    bw["evidence_sha256"][f"{REL}/bodies.bin"] = sha((HERE / "bodies.bin").read_bytes())
    bw_path.write_text(json.dumps(bw, indent=2) + "\n")
    print(f"Registered {len(new_ws)} new windows into fp-vaults.json and updated evidence_sha256")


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
