#!/usr/bin/env python3
"""RE-002 #11364 / RE-004 #3908: verify the 117 compiled assets unwind records (pure stdlib).

Auto-imported by tools/unwind_registry.py via RE-002-i11364-unwind-sweep-*/results.tsv.
Covers all 117 missing raw-equal assets functions (95 first-party excluding extent-mismatch
0x55c86c0, plus 22 dependency functions), bringing live tools/unwind_registry.py coverage
across all 1,031 raw-equal first-party assets windows and all 62 assets dependency windows
to 100.00% equal/padding (0 missing, 0 non-equal).
Static parsing only; never executes artifacts/node/115/hl-node.
Usage:
  python3 -B verify.py --check       verify committed records.json + results.tsv
  python3 -B verify.py --self-test   --check plus fail-closed corruption & swap controls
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
EXPECTED_COUNT = 117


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
        return fr["cfa"] != tfr["cfa"] and unwind.trimmed(fr["cfa"]) == unwind.trimmed(tfr["cfa"])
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


def verify(self_test: bool = False) -> None:
    doc = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    need(doc["target_sha256"] == TARGET_SHA256, "target_sha256 mismatch")
    rows = doc["records"]
    need(len(rows) == EXPECTED_COUNT, f"expected {EXPECTED_COUNT} unwind records, got {len(rows)}")
    starts = [int(r["start"], 16) for r in rows]
    need(starts == sorted(set(starts)), "records must have unique sorted start addresses")
    need((HERE / "results.tsv").read_text(encoding="utf-8") == table(rows), "results.tsv != records.json")

    image = unwind.load_target()
    eq_cnt = pad_cnt = fde_bytes = lsda_cnt = lsda_bytes = 0
    for r in rows:
        pkt_dir = ROOT / "research/work-items" / r["packet"]
        need(pkt_dir.is_dir(), f"{r['start']}: upstream packet directory missing: {r['packet']}")
        va = int(r["start"], 16)
        fr = to_frame(r["compiled"])
        tfr = image.frame(va)
        cause = unwind.cause(fr, tfr)
        need(cause in ("equal", "padding") and cause == r["result"], f"{r['start']}: cause={cause} != {r['result']}")
        need(matches_target(fr, tfr, cause), f"{r['start']}: frame mismatch")
        dig = registry.frame_digest(fr)
        need(dig == r["record"], f"{r['start']}: digest mismatch")
        if cause == "equal":
            eq_cnt += 1
        else:
            pad_cnt += 1
        fde_bytes += 16 + len(fr["cfa"])
        if fr["lsda"] is not None:
            lsda_cnt += 1
            lsda_bytes += len(fr["lsda"])

    if not self_test:
        print(
            f"CHECK PASS: {len(rows)} unwind records verified "
            f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_cnt} LSDAs / {lsda_bytes} LSDA B)"
        )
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
    need(swaps >= 80, f"expected >=80 distinct cross-function swap controls, got {swaps}")
    print(
        f"SELF-TEST PASS: {len(rows)} unwind records "
        f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_cnt} LSDAs / {lsda_bytes} LSDA B; "
        f"{rejected} controls rejected)"
    )


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    verify(self_test=args.self_test)


if __name__ == "__main__":
    main()
