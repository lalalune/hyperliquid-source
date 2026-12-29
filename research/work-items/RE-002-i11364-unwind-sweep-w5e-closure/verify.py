#!/usr/bin/env python3
"""RE-002 #11364: verify the 85 compiled multi-component FP unwind records (foundation, orderbook, exchange, node-runtime, risk, action-wire, l1-shared, action-dispatch, consensus).

Auto-imported by tools/unwind_registry.py via RE-002-i11364-unwind-sweep-*/results.tsv.
Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check       verify committed records.json, results.tsv, and MANIFEST.sha256
  python3 -B verify.py --self-test   --check plus fail-closed unwind, swap, and manifest corruption controls
"""
import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry as registry  # noqa: E402

HEADER = ("start", "packet", "result", "record", "symbol")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RESULTS = ("equal", "padding")
SWEEP_REL = "research/work-items/RE-002-i11364-unwind-sweep-w5e-closure/results.tsv"
EXPECTED_COUNTS = (68, 17)  # (equal, padding)
EXPECTED_TOTAL = 85
EXPECTED_MANIFEST_FILES = ("README.md", "offline.log", "records.json", "results.tsv", "verify.py")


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


def check_manifest_text(manifest_text: str, packet_dir: Path, actual_files: set[str] | None = None) -> int:
    """Validate MANIFEST.sha256 has exact non-duplicate entries covering all non-manifest packet files."""
    seen: set[str] = set()
    rows: list[tuple[str, str]] = []
    for raw_line in manifest_text.splitlines():
        if not raw_line.strip():
            continue
        parts = raw_line.split("  ", 1)
        need(len(parts) == 2 and len(parts[0]) == 64, f"malformed manifest line: {raw_line!r}")
        digest_hex, rel_name = parts
        need(rel_name != "MANIFEST.sha256", "MANIFEST.sha256 must not list itself")
        need(rel_name not in seen, f"duplicate manifest entry: {rel_name}")
        seen.add(rel_name)
        rows.append((digest_hex, rel_name))
    if actual_files is None:
        actual_files = {
            p.relative_to(packet_dir).as_posix()
            for p in packet_dir.rglob("*")
            if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"
        }
    need(seen == actual_files, f"manifest set mismatch: manifest={sorted(seen)} actual={sorted(actual_files)}")
    need(tuple(sorted(seen)) == EXPECTED_MANIFEST_FILES, f"unexpected packet files: {sorted(seen)}")
    for want, rel_name in rows:
        target_file = packet_dir / rel_name
        need(target_file.is_file(), f"missing file listed in manifest: {rel_name}")
        got = hashlib.sha256(target_file.read_bytes()).hexdigest()
        need(got == want, f"sha256 mismatch for {rel_name}: {got} != {want}")
    return len(rows)


def verify(self_test: bool = False) -> None:
    manifest_path = HERE / "MANIFEST.sha256"
    need(manifest_path.is_file(), "missing MANIFEST.sha256")
    manifest_text = manifest_path.read_text(encoding="utf-8")
    manifest_cnt = check_manifest_text(manifest_text, HERE)

    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    need(doc["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    rows = doc["records"]
    need(len(rows) == EXPECTED_TOTAL, f"expected {EXPECTED_TOTAL} unwind records, got {len(rows)}")
    starts = [int(r["start"], 16) for r in rows]
    need(starts == sorted(set(starts)), "records must have unique ascending start VAs")
    need((HERE / "results.tsv").read_text(encoding="utf-8") == table(rows), "results.tsv != records.json")

    image = unwind.load_target()
    eq_cnt = pad_cnt = fde_bytes = lsda_bytes = lsda_cnt = 0
    for r in rows:
        va = int(r["start"], 16)
        fr = to_frame(r["compiled"])
        tfr = image.frame(va)
        cause = unwind.cause(fr, tfr)
        need(cause in ALLOWED_RESULTS and cause == r["result"], f"{r['start']}: cause={cause} != {r['result']}")
        need(matches_target(fr, tfr, cause), f"{r['start']}: frame mismatch")
        dig = registry.frame_digest(fr)
        need(dig == r["record"], f"{r['start']}: digest mismatch")
        want_fde, want_lsda = registry.frame_sizes(tfr)
        need(r["fde_bytes"] == want_fde and r["lsda_bytes"] == want_lsda, f"{r['start']}: FDE/LSDA size mismatch")
        registry.validate_unwind_record(
            {
                "result": cause,
                "record": dig,
                "fde_bytes": want_fde,
                "lsda_bytes": want_lsda,
                "evidence": SWEEP_REL,
            },
            va,
            image,
        )
        if cause == "equal":
            eq_cnt += 1
        else:
            pad_cnt += 1
        fde_bytes += want_fde
        lsda_bytes += want_lsda
        if want_lsda > 0:
            lsda_cnt += 1

    need((eq_cnt, pad_cnt) == EXPECTED_COUNTS, f"unexpected verdict counts: {(eq_cnt, pad_cnt)}")

    if not self_test:
        print(
            f"CHECK PASS: {len(rows)} unwind records verified "
            f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B across {lsda_cnt} LSDAs; "
            f"MANIFEST {manifest_cnt}/{manifest_cnt} OK)"
        )
        return

    rejected = 0
    for r in rows:
        va = int(r["start"], 16)
        tfr = image.frame(va)
        comp = r["compiled"]
        muts = [
            {**comp, "range": comp["range"] + 1},
            {**comp, "cfa": flip_hex(comp["cfa"], 0)},
            {**comp, "cie": flip_hex(comp["cie"], -1)},
            {**comp, "personality": "bad_personality"},
        ]
        if comp["lsda"] is not None:
            muts.append({**comp, "lsda": flip_hex(comp["lsda"], 0)})
        for m in muts:
            if matches_target(to_frame(m), tfr, r["result"]):
                raise AssertionError(f"{r['start']}: mutated unwind record was accepted!")
            rejected += 1
        bad = {
            "result": r["result"],
            "record": f"{int(r['record'], 16) ^ 1:016x}" if r["result"] == "equal" else "not-a-hex-digest",
            "fde_bytes": r["fde_bytes"] if r["result"] == "equal" else r["fde_bytes"] + 1,
            "lsda_bytes": r["lsda_bytes"],
            "evidence": SWEEP_REL,
        }
        try:
            registry.validate_unwind_record(bad, va, image)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"{r['start']}: corrupted registry record was accepted!")

    swaps = 0
    n = len(rows)
    for i, a in enumerate(rows):
        b = next(rows[(i + k) % n] for k in range(1, n) if rows[(i + k) % n]["record"] != a["record"])
        va = int(a["start"], 16)
        if matches_target(to_frame(b["compiled"]), image.frame(va), a["result"]):
            raise AssertionError(f"{a['start']}: swapped unwind record from {b['start']} was accepted!")
        swaps += 1
        rejected += 1
    need(swaps == EXPECTED_TOTAL, f"expected {EXPECTED_TOTAL} distinct cross-function swap controls, got {swaps}")

    # Manifest corruption controls: tampered digest, duplicated entry, omitted entry, unlisted extra file
    m_lines = [ln for ln in manifest_text.splitlines() if ln.strip()]
    bad_hash_line = f"{'0' if m_lines[0][0] != '0' else '1'}{m_lines[0][1:]}"
    manifest_controls = [
        ("tampered_digest", "\n".join([bad_hash_line, *m_lines[1:]]) + "\n", None),
        ("duplicate_entry", "\n".join([*m_lines, m_lines[0]]) + "\n", None),
        ("omitted_entry", "\n".join(m_lines[1:]) + "\n", None),
        ("unlisted_file", manifest_text, set(EXPECTED_MANIFEST_FILES) | {"unlisted.tmp"}),
    ]
    for label, m_txt, fake_files in manifest_controls:
        try:
            check_manifest_text(m_txt, HERE, actual_files=fake_files)
        except ValueError:
            rejected += 1
        else:
            raise AssertionError(f"manifest control {label} was unexpectedly accepted!")

    print(
        f"SELF-TEST PASS: {len(rows)} unwind records "
        f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B across {lsda_cnt} LSDAs; "
        f"MANIFEST {manifest_cnt}/{manifest_cnt} OK; {rejected} controls rejected)"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    verify(self_test=args.self_test)


if __name__ == "__main__":
    main()
