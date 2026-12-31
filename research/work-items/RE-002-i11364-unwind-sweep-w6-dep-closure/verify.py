#!/usr/bin/env python3
"""RE-002 #11364: verify 181 compiled dependency unwind records (W6-dep closure).

Auto-imported by tools/unwind_registry.py via RE-002-i11364-unwind-sweep-*/results.tsv.
Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check       verify committed records.json, results.tsv, and MANIFEST.sha256
  python3 -B verify.py --self-test   --check plus fail-closed field, swap, and manifest corruption controls
"""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry as registry  # noqa: E402

HEADER = ("start", "packet", "result", "record", "symbol")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RESULTS = ("equal", "padding")
ALLOWED_DEPS = ("rust-alloc", "rust-core", "rust-std", "vendored-crates")
EXPECTED_COUNTS = (138, 43)
EXPECTED_TOTAL = 181
EXPECTED_FDE_BYTES = 13652
EXPECTED_LSDA_BYTES = 4633
EXPECTED_LSDA_COUNT = 122


def need(ok: bool, why: str) -> None:
    if not ok:
        raise ValueError(f"FAIL: {why}")


def to_frame(c: dict) -> dict:
    return {
        "range": c["range"],
        "cfa": bytes.fromhex(c["cfa"]),
        "cie": bytes.fromhex(c["cie"]),
        "personality": c["personality"],
        "lsda": None if c["lsda"] is None else bytes.fromhex(c["lsda"]),
        "types": None if c["types"] is None else tuple(c["types"]),
    }


def matches_target(fr: dict, tfr: dict, expected_result: str) -> bool:
    if (
        fr["range"] != tfr["range"]
        or fr["cie"] != tfr["cie"]
        or fr["personality"] != tfr["personality"]
        or fr["lsda"] != tfr["lsda"]
        or fr["types"] != tfr["types"]
    ):
        return False
    if expected_result == "equal":
        return fr["cfa"] == tfr["cfa"]
    if expected_result == "padding":
        return unwind.trimmed(fr["cfa"]) == unwind.trimmed(tfr["cfa"])
    return False


def flip_hex(h: str, at: int) -> str:
    b = bytearray.fromhex(h)
    b[at] ^= 1
    return b.hex()


def table(rows: list) -> str:
    lines = ["\t".join(HEADER)]
    for r in rows:
        lines.append("\t".join([r["start"][2:], r["packet"], r["result"], r["record"], r["symbol"]]))
    return "\n".join(lines) + "\n"


def check_manifest(manifest_text: str, file_bytes: dict) -> None:
    entries = {}
    for line in manifest_text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = line.split(None, 1)
        need(len(parts) == 2, f"malformed manifest line: {line!r}")
        entries[parts[1]] = parts[0]
    need(sorted(entries.keys()) == sorted(file_bytes.keys()),
         f"manifest file set mismatch: {sorted(entries.keys())} vs {sorted(file_bytes.keys())}")
    for rel, want in entries.items():
        got = hashlib.sha256(file_bytes[rel]).hexdigest()
        need(got == want, f"manifest SHA-256 mismatch for {rel}: {got} != {want}")


def verify(self_test: bool = False) -> None:
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    need(doc["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    need(doc["partition"] == "dependency-only", "partition must be dependency-only")
    rows = doc["records"]
    need(len(rows) == EXPECTED_TOTAL, f"expected {EXPECTED_TOTAL} unwind records, got {len(rows)}")
    starts = [int(r["start"], 16) for r in rows]
    need(starts == sorted(set(starts)), "records must have unique ascending start VAs")
    need((HERE / "results.tsv").read_text(encoding="utf-8") == table(rows), "results.tsv != records.json")

    # Verify MANIFEST.sha256 covers 100% of non-manifest files
    actual_files = {
        p.relative_to(HERE).as_posix(): p.read_bytes()
        for p in sorted(HERE.rglob("*"))
        if p.is_file() and p.name != "MANIFEST.sha256" and "__pycache__" not in p.parts
    }
    manifest_text = (HERE / "MANIFEST.sha256").read_text(encoding="utf-8")
    check_manifest(manifest_text, actual_files)

    image = unwind.load_target()
    eh_sec = image.secs[".eh_frame"]
    eq_cnt = pad_cnt = fde_bytes = lsda_bytes = lsda_cnt = 0
    for r in rows:
        va = int(r["start"], 16)
        need(r["dependency"] in ALLOWED_DEPS, f"{r['start']}: non-dependency record {r['dependency']!r}")
        need(r["result"] in ALLOWED_RESULTS, f"{r['start']}: unexpected result {r['result']!r}")
        fr = to_frame(r["compiled"])
        tfr = image.frame(va)
        cause = unwind.cause(fr, tfr)
        need(cause == r["result"], f"{r['start']}: cause {cause!r} != {r['result']!r}")
        dig = registry.frame_digest(fr)
        need(dig == r["record"], f"{r['start']}: digest {dig} != {r['record']}")
        fva = image.fdes[va]["fde"]
        want_fde = int.from_bytes(
            image.data[eh_sec["offset"] + (fva - eh_sec["address"]):eh_sec["offset"] + (fva - eh_sec["address"]) + 4],
            "little",
        ) + 4
        want_lsda = 0 if tfr["lsda"] is None else len(tfr["lsda"])
        need(r["fde_bytes"] == want_fde and r["lsda_bytes"] == want_lsda, f"{r['start']}: byte length mismatch")
        if cause == "equal":
            eq_cnt += 1
        else:
            pad_cnt += 1
        fde_bytes += want_fde
        lsda_bytes += want_lsda
        if want_lsda > 0:
            lsda_cnt += 1

    need((eq_cnt, pad_cnt) == EXPECTED_COUNTS, f"unexpected verdict counts: {(eq_cnt, pad_cnt)}")
    need(fde_bytes == EXPECTED_FDE_BYTES, f"unexpected fde_bytes: {fde_bytes}")
    need(lsda_bytes == EXPECTED_LSDA_BYTES, f"unexpected lsda_bytes: {lsda_bytes}")
    need(lsda_cnt == EXPECTED_LSDA_COUNT, f"unexpected lsda_cnt: {lsda_cnt}")

    if not self_test:
        print(
            f"CHECK PASS: {len(rows)} unwind records verified "
            f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B across {lsda_cnt} LSDAs; "
            f"MANIFEST {len(actual_files)}/{len(actual_files)} OK)"
        )
        return

    rejected = 0
    for r in rows:
        va = int(r["start"], 16)
        tfr = image.frame(va)
        c = r["compiled"]
        bads = [
            dict(c, range=c["range"] + 1),
            dict(c, cfa=flip_hex(c["cfa"], 0)),
            dict(c, cie=flip_hex(c["cie"], 0)),
            dict(c, personality=None if c["personality"] else "rust_eh_personality"),
        ]
        if c["lsda"] is not None:
            bads.append(dict(c, lsda=flip_hex(c["lsda"], 0)))
        for bc in bads:
            if matches_target(to_frame(bc), tfr, r["result"]):
                raise AssertionError(f"{r['start']}: corrupted unwind record was accepted!")
            rejected += 1

    # Cross-function swap control on every single record
    swaps = 0
    n = len(rows)
    for i, a in enumerate(rows):
        b = next(rows[(i + k) % n] for k in range(1, n) if rows[(i + k) % n]["record"] != a["record"])
        va = int(a["start"], 16)
        if matches_target(to_frame(b["compiled"]), image.frame(va), a["result"]):
            raise AssertionError(f"{a['start']}: swapped unwind record from {b['start']} was accepted!")
        swaps += 1
        rejected += 1
    need(swaps == EXPECTED_TOTAL, f"expected {EXPECTED_TOTAL} swap controls, got {swaps}")

    # 4 manifest corruption controls
    mlines = [l for l in manifest_text.splitlines() if l.strip()]
    m_controls = [
        ("tampered digest", manifest_text.replace(mlines[0][:8], "00000000" if mlines[0][:8] != "00000000" else "ffffffff", 1), actual_files),
        ("missing entry", "\n".join(mlines[1:]) + "\n", actual_files),
        ("extra entry", manifest_text + "0" * 64 + "  bogus.txt\n", actual_files),
        ("mutated file byte", manifest_text, dict(actual_files, **{mlines[0].split(None, 1)[1]: actual_files[mlines[0].split(None, 1)[1]] + b"X"})),
    ]
    for label, mtxt, fdict in m_controls:
        try:
            check_manifest(mtxt, fdict)
        except ValueError:
            rejected += 1
            continue
        raise AssertionError(f"manifest corruption accepted: {label}")

    print(
        f"SELF-TEST PASS: {len(rows)} unwind records "
        f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B across {lsda_cnt} LSDAs; "
        f"MANIFEST {len(actual_files)}/{len(actual_files)} OK; {rejected} controls rejected)"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    verify(self_test=args.self_test)


if __name__ == "__main__":
    main()
