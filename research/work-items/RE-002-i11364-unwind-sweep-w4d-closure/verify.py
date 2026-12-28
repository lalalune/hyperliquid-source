#!/usr/bin/env python3
"""RE-002 #11364: verify the 20 compiled multi-component unwind records (exchange, node-runtime, orderbook, l1-shared).

Auto-imported by tools/unwind_registry.py via RE-002-i11364-unwind-sweep-*/results.tsv.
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

MANIFEST_EXTERNAL = frozenset(set())


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    here = Path(__file__).resolve().parent
    entries = manifest_entries((here / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(here).as_posix() for p in here.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((here / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry as registry  # noqa: E402

HEADER = ("start", "packet", "result", "record", "symbol")
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ALLOWED_RESULTS = ("equal", "padding")
SWEEP_REL = "research/work-items/RE-002-i11364-unwind-sweep-w4d-closure/results.tsv"
EXPECTED_COUNTS = (12, 8)  # (equal, padding)
EXPECTED_TOTAL = 20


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


def verify(self_test: bool = False) -> None:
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
            f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B across {lsda_cnt} LSDAs)"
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
            dict(c, personality=not c["personality"]),
        ]
        if c["lsda"] is not None:
            bads.append(dict(c, lsda=flip_hex(c["lsda"], 0)))
        for bc in bads:
            bfr = to_frame(bc)
            if matches_target(bfr, tfr, r["result"]):
                raise AssertionError(f"{r['start']}: corrupted unwind record was accepted!")
            rejected += 1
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
    print(
        f"SELF-TEST PASS: {len(rows)} unwind records "
        f"({eq_cnt} equal, {pad_cnt} padding; {fde_bytes} FDE B, {lsda_bytes} LSDA B across {lsda_cnt} LSDAs; "
        f"{rejected} controls rejected)"
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args()
    verify(self_test=args.self_test)


if __name__ == "__main__":
    check_manifest()
    main()
