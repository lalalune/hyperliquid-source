#!/usr/bin/env python3
"""RE-002 #11364 / RE-008 #3928: verify the 3 compiled staking unwind records (2 counted + 1 dep, pure stdlib).

Auto-imported by tools/unwind_registry.py via RE-002-i11364-unwind-sweep-*/results.tsv.
Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check       verify committed records.json + results.tsv
  python3 -B verify.py --self-test   --check plus fail-closed corruption & swap controls
  python3 -B verify.py --write       rewrite results.tsv from records.json and verify
"""
import argparse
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
        return fr["cfa"].rstrip(b"\x00") == tfr["cfa"].rstrip(b"\x00")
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


def verify(self_test: bool = False, write: bool = False) -> None:
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    need(doc["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    rows = doc["records"]
    need(len(rows) == 3, f"expected 3 unwind records, got {len(rows)}")
    if write:
        (HERE / "results.tsv").write_text(table(rows), encoding="utf-8")
    need((HERE / "results.tsv").read_text(encoding="utf-8") == table(rows), "results.tsv != records.json")

    image = unwind.load_target()
    eq_cnt = pad_cnt = fde_bytes = lsda_bytes = 0
    for r in rows:
        va = int(r["start"], 16)
        fr = to_frame(r["compiled"])
        tfr = image.frame(va)
        cause = unwind.cause(fr, tfr)
        need(cause == "equal" and cause == r["result"], f"{r['start']}: cause={cause} != {r['result']}")
        need(matches_target(fr, tfr, cause), f"{r['start']}: frame mismatch")
        dig = registry.frame_digest(fr)
        need(dig == r["record"], f"{r['start']}: digest mismatch")
        eq_cnt += 1
        fde_bytes += 16 + len(fr["cfa"])
        lsda_bytes += len(fr["lsda"] or b"")

    # Confirm tools/unwind_registry.py auto-imports all 3 rows as equal
    ledgers = registry.import_ledgers(
        image,
        root=ROOT,
        exclude=("research/work-items/RE-002-i11364-unwind-sweep-staking-list/results.tsv",),
    )
    for r in rows:
        va = int(r["start"], 16)
        rec = ledgers.get(va)
        need(rec is not None and rec["result"] == "equal" and rec["record"] == r["record"],
             f"unwind_registry import mismatch at {r['start']}: {rec}")

    if not self_test:
        print(f"CHECK PASS: {len(rows)} unwind records verified ({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B)")
        return

    rejected = 0
    for r in rows:
        va = int(r["start"], 16)
        tfr = image.frame(va)
        c = r["compiled"]
        bads = [
            dict(c, range=c["range"] + 1),
            dict(c, personality="__tampered_personality"),
            dict(c, types=["__tampered_type"]),
            dict(c, cfa=flip_hex(c["cfa"], 0)),
            dict(c, cie=flip_hex(c["cie"], 0)),
        ]
        if c["lsda"]:
            bads.append(dict(c, lsda=flip_hex(c["lsda"], 0)))
        for bc in bads:
            bfr = to_frame(bc)
            if matches_target(bfr, tfr, r["result"]):
                raise AssertionError(f"{r['start']}: corrupted unwind record was accepted!")
            rejected += 1
    swaps = 0
    for a, b in zip(rows, rows[1:] + rows[:1]):
        if a["record"] != b["record"]:
            va = int(a["start"], 16)
            if matches_target(to_frame(b["compiled"]), image.frame(va), a["result"]):
                raise AssertionError(f"{a['start']}: swapped unwind record from {b['start']} was accepted!")
            swaps += 1
            rejected += 1
    need(swaps == 3, f"expected 3 distinct cross-function swap controls, got {swaps}")
    print(f"SELF-TEST PASS: {len(rows)} unwind records ({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B; {rejected} controls rejected)")


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()
    verify(self_test=args.self_test, write=args.write)


if __name__ == "__main__":
    main()
