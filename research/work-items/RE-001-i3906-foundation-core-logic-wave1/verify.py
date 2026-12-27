#!/usr/bin/env python3
"""Independent verification and negative controls for RE-001 (#3906) foundation core-logic Wave 1."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032

TARGETS = [
    {
        "id": "node115-i3906-lazy-mutex-run-3str-14c2a40",
        "symbol": "lazy_mutex_run_3str",
        "label": "base/src/lazy_mutex.rs:46:17 LazyLockId::run (3-Option<String> closure)",
        "start": 0x14C2A40,
        "end": 0x14C2B4C,
    },
    {
        "id": "node115-i3906-lazy-mutex-run-2str-14c2b50",
        "symbol": "lazy_mutex_run_2str",
        "label": "base/src/lazy_mutex.rs:46:17 LazyLockId::run (2-Option<String> closure)",
        "start": 0x14C2B50,
        "end": 0x14C2C47,
    },
    {
        "id": "node115-i3906-liner-new-14c3b30",
        "symbol": "liner_new_with_flush_period",
        "label": "base/src/liner.rs:28:38 Liner::new",
        "start": 0x14C3B30,
        "end": 0x14C3C86,
    },
    {
        "id": "node115-i3906-wallet-sign-heap-36aaf10",
        "symbol": "wallet_sign_heap_payload",
        "label": "base/src/wallet.rs:38:55 heap-backed payload sign and op",
        "start": 0x36AAF10,
        "end": 0x36AAFF6,
    },
    {
        "id": "node115-i3906-wallet-checked-marker-3d37d70",
        "symbol": "wallet_checked_marker_number",
        "label": "base/src/wallet.rs:38:55 checked marker and number dispatch",
        "start": 0x3D37D70,
        "end": 0x3D37E72,
    },
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def extract_from_rcgu(obj_path: Path) -> dict[str, tuple[bytes, list[dict]]]:
    ob = obj_path.read_bytes()
    shoff = struct.unpack_from("<Q", ob, 40)[0]
    shent, shnum, shstrndx = struct.unpack_from("<HHH", ob, 58)
    s_off = struct.unpack_from("<Q", ob, shoff + shstrndx * shent + 24)[0]
    s_sz = struct.unpack_from("<Q", ob, shoff + shstrndx * shent + 32)[0]
    s_str = ob[s_off : s_off + s_sz]
    shs = []
    for i in range(shnum):
        o = shoff + i * shent
        no, st, fl, ad, fo, sz, lk, inf, al, es = struct.unpack_from("<IIQQQQIIQQ", ob, o)
        nm = s_str[no : s_str.index(b"\0", no)].decode()
        shs.append((nm, st, fo, sz, lk, inf, es))

    relas: dict[int, list[dict]] = {}
    for nm, st, fo, sz, lk, inf, es in shs:
        if st == 4:
            rs = []
            for pp in range(fo, fo + sz, es):
                ro, ri, ra = struct.unpack_from("<QQq", ob, pp)
                rs.append({"offset": ro, "width": 4, "kind": ri & 0xFFFFFFFF, "addend": ra})
            relas[inf] = rs

    want_syms = {t["symbol"] for t in TARGETS}
    out: dict[str, tuple[bytes, list[dict]]] = {}
    for nm, st, fo, sz, lk, inf, es in shs:
        if nm == ".symtab":
            str_fo, str_sz = shs[lk][2], shs[lk][3]
            strtab = ob[str_fo : str_fo + str_sz]
            for pp in range(fo, fo + sz, es):
                sn, si, so, ssh, sv, ssz = struct.unpack_from("<IBBHQQ", ob, pp)
                if ssz == 0 or ssh >= len(shs):
                    continue
                symn = strtab[sn : strtab.index(b"\0", sn)].decode()
                if symn in want_syms:
                    sec_fo = shs[ssh][2]
                    body = ob[sec_fo + sv : sec_fo + sv + ssz]
                    rels = sorted(
                        (
                            dict(r, offset=r["offset"] - sv)
                            for r in relas.get(ssh, [])
                            if sv <= r["offset"] < sv + ssz
                        ),
                        key=lambda r: r["offset"],
                    )
                    out[symn] = (body, rels)
    return out


def build_once(target_dir: Path) -> tuple[bytes, list[dict]]:
    harness = PACKET_DIR / "harness"
    env = dict(os.environ)
    env["CARGO_TARGET_DIR"] = str(target_dir)
    env["RUSTFLAGS"] = "-C relocation-model=pie -C save-temps"
    if not env.get("CARGO_HOME") and Path("/srv/cargo").is_dir():
        env["CARGO_HOME"] = "/srv/cargo"
    p = subprocess.run(
        ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"],
        cwd=str(harness),
        env=env,
        capture_output=True,
        text=True,
    )
    if "error[E" in p.stderr:
        raise RuntimeError(f"Compile error:\n{p.stderr}")
    objs = sorted(
        (target_dir / "release/deps").glob(
            "foundation_core_logic_wave1-*.foundation_core_logic_wave1.*.rcgu.o"
        ),
        key=lambda x: x.stat().st_mtime,
    )
    if not objs:
        raise RuntimeError(f"No post-ThinLTO rcgu.o emitted:\n{p.stderr}")
    extracted = extract_from_rcgu(objs[-1])
    bodies = bytearray()
    recs = []
    for t in TARGETS:
        body, rels = extracted[t["symbol"]]
        size = t["end"] - t["start"]
        if len(body) != size:
            raise RuntimeError(f"{t['symbol']} size {len(body)} != expected {size}")
        off = len(bodies)
        bodies.extend(body)
        recs.append(
            {
                "id": t["id"],
                "symbol": t["symbol"],
                "label": t["label"],
                "component": "foundation",
                "start": t["start"],
                "end": t["end"],
                "size": size,
                "source_offset": off,
                "source_body_sha256": sha256_bytes(body),
                "relocations": rels,
            }
        )
    return bytes(bodies), recs


def verify_records(bodies: bytes, recs: list[dict], run_controls: bool = True) -> dict:
    img = (REPO_ROOT / TARGET_REL).read_bytes()
    if len(img) != TARGET_SIZE or sha256_bytes(img) != TARGET_SHA256:
        raise RuntimeError("Target binary digest/size mismatch")
    text = [s for s in sections(img) if s["name"] == ".text"][0]
    t_delta = text["offset"] - text["address"]

    enriched = []
    tot_bytes = 0
    tot_raw = 0
    tot_rel_b = 0
    tot_rel_c = 0
    tot_non_rel = 0
    tot_non_rel_diffs = 0
    neg = {
        "bit_flip_rejected": 0,
        "reloc_shift_rejected": 0,
        "bad_kind_rejected": 0,
        "truncation_rejected": 0,
    }

    for rec in recs:
        s_va, e_va = rec["start"], rec["end"]
        size = e_va - s_va
        body = bodies[rec["source_offset"] : rec["source_offset"] + size]
        if sha256_bytes(body) != rec["source_body_sha256"]:
            raise RuntimeError(f"Body sha256 mismatch for {rec['id']}")
        tgt = img[s_va + t_delta : e_va + t_delta]
        rels = rec["relocations"]
        cmp = bp.compare(body, tgt, rels)
        if not cmp["relocation_qualified"] or cmp["non_relocation_difference_offsets"]:
            raise RuntimeError(f"Target comparison failed for {rec['id']}: {cmp}")

        tot_bytes += size
        tot_raw += cmp["raw_equal_bytes"]
        tot_rel_b += cmp["relocation_bytes"]
        tot_rel_c += len(rels)
        tot_non_rel += cmp["non_relocation_bytes"]
        tot_non_rel_diffs += len(cmp["non_relocation_difference_offsets"])

        if run_controls:
            # 1. Non-relocation 1-bit flip must fail relocation_qualified
            rmask = set()
            for r in rels:
                rmask.update(range(r["offset"], r["offset"] + r["width"]))
            flip_pos = next(i for i in range(size) if i not in rmask)
            bad_body = bytearray(body)
            bad_body[flip_pos] ^= 1
            if bp.compare(bytes(bad_body), tgt, rels)["relocation_qualified"]:
                raise RuntimeError(f"bit_flip control passed unexpectedly for {rec['id']}")
            neg["bit_flip_rejected"] += 1

            # 2. Shifting first relocation by +1 byte must fail
            shifted = [dict(r) for r in rels]
            shifted[0]["offset"] += 1
            try:
                ok = bp.compare(body, tgt, shifted)["relocation_qualified"]
            except ValueError:
                ok = False
            if ok:
                raise RuntimeError(f"reloc_shift control passed unexpectedly for {rec['id']}")
            neg["reloc_shift_rejected"] += 1

            # 3. Unsupported relocation kind (99) must raise ValueError
            bad_kind = [dict(r) for r in rels]
            bad_kind[0]["kind"] = 99
            try:
                bp.compare(body, tgt, bad_kind)
                raise RuntimeError(f"bad_kind control did not raise for {rec['id']}")
            except ValueError:
                neg["bad_kind_rejected"] += 1

            # 4. Truncated body must raise ValueError
            try:
                bp.compare(body[:-1], tgt, rels)
                raise RuntimeError(f"truncation control did not raise for {rec['id']}")
            except ValueError:
                neg["truncation_rejected"] += 1

        row = dict(rec)
        row["target_body_sha256"] = sha256_bytes(tgt)
        row["comparison"] = {
            "bytes": cmp["bytes"],
            "raw_equal_bytes": cmp["raw_equal_bytes"],
            "relocation_bytes": cmp["relocation_bytes"],
            "non_relocation_bytes": cmp["non_relocation_bytes"],
            "equal_non_relocation_bytes": cmp["equal_non_relocation_bytes"],
            "raw_equal": cmp["raw_equal"],
            "relocation_qualified": cmp["relocation_qualified"],
            "non_relocation_difference_offsets": cmp["non_relocation_difference_offsets"],
        }
        enriched.append(row)

    return {
        "schema_version": 1,
        "issue": 3906,
        "component": "foundation",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "bodies_sha256": sha256_bytes(bodies),
        "summary": {
            "window_count": len(enriched),
            "total_bytes": tot_bytes,
            "raw_equal_bytes": tot_raw,
            "relocation_bytes": tot_rel_b,
            "relocation_count": tot_rel_c,
            "non_relocation_bytes": tot_non_rel,
            "non_relocation_diffs": tot_non_rel_diffs,
        },
        "negative_controls": neg,
        "records": enriched,
    }


EXPECTED_README_MD_EXACT = ['# RE-001 (#3906): Node #115 First-Party `foundation` Core-Logic Wave 1', '', '- **Target:** `artifacts/node/115/hl-node` (Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, `105,896,032` bytes).', '- **Toolchain:** Pinned offline `rustc +1.95.0` (`edition = "2024"`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `codegen-units = 1`, `-C relocation-model=pie`, `tikv-jemallocator = "0.6"`).', '- **Reproducibility:** Double-build verified across two independent fresh target directories (`verify.py --double-build`), producing byte-identical `bodies.bin` (`sha256 = ce83a64f3a1356f3bc802d5fac550b2aff2e34dadd34d5c799eb3c779638e42e`).', '', '## Newly Matched Uncovered First-Party `foundation` FDEs (`5` FDEs, `1345` B, `0` Non-Relocation Diffs)', '', '| Target FDE | Size | Source Anchor | Non-Reloc Exact | Relocs |', '| --- | ---: | --- | ---: | ---: |', '| `0x14c2a40..0x14c2b4c` | 268 B | `base/src/lazy_mutex.rs:46:17` (`LazyLockId::run`, 3-`Option<String>` closure) | 220/220 (0 diffs) | 12 (48 B) |', '| `0x14c2b50..0x14c2c47` | 247 B | `base/src/lazy_mutex.rs:46:17` (`LazyLockId::run`, 2-`Option<String>` closure) | 203/203 (0 diffs) | 11 (44 B) |', '| `0x14c3b30..0x14c3c86` | 342 B | `base/src/liner.rs:28:38` (`Liner::new` with `LazyLock` flush period) | 278/278 (0 diffs) | 16 (64 B) |', '| `0x36aaf10..0x36aaff6` | 230 B | `base/src/wallet.rs:38:55` (heap-backed payload -> sign -> op) | 182/182 (0 diffs) | 12 (48 B) |', '| `0x3d37d70..0x3d37e72` | 258 B | `base/src/wallet.rs:38:55` (checked marker/number -> sign -> op) | 214/214 (0 diffs) | 11 (44 B) |', '| **Total** | **1345 B** | **5 uncovered first-party `foundation` FDEs** | **1097/1097 (0 diffs)** | **62 (248 B)** |', '', '## Negative Controls (`verify.py --self-test`)', '', '- `bit_flip_rejected`: `5/5`', '- `reloc_shift_rejected`: `5/5`', '- `bad_kind_rejected`: `5/5`', '- `truncation_rejected`: `5/5`']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main() -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Rebuild and write bodies.bin & records.json")
    ap.add_argument("--double-build", action="store_true", help="Run 2 independent builds and assert identical bodies.bin")
    ap.add_argument("--self-test", action="store_true", help="Verify committed bodies.bin + records.json + negative controls")
    args = ap.parse_args()

    if args.write or args.double_build:
        with tempfile.TemporaryDirectory(prefix="s1f_b5_t1_") as d1:
            b1, r1 = build_once(Path(d1))
        if args.double_build:
            with tempfile.TemporaryDirectory(prefix="s1f_b5_t2_") as d2:
                b2, _ = build_once(Path(d2))
            if b1 != b2:
                raise RuntimeError("Non-deterministic double-build: bodies.bin differs!")
        doc = verify_records(b1, r1, run_controls=True)
        if args.write:
            (PACKET_DIR / "bodies.bin").write_bytes(b1)
            (PACKET_DIR / "records.json").write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(doc, indent=2))
        return 0

    bodies = (PACKET_DIR / "bodies.bin").read_bytes()
    committed = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
    doc = verify_records(bodies, committed["records"], run_controls=True)
    if doc["bodies_sha256"] != committed["bodies_sha256"]:
        raise RuntimeError("Committed bodies_sha256 mismatch")
    print(json.dumps(doc, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
