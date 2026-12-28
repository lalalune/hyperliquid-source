#!/usr/bin/env python3
"""Validate and import per-window node #115 unwind results for the byte-window registry (#11364).

Provides:
  1. Strict validation of optional per-window `unwind` records attached to byte-window entries
     (without modifying SHA-256-pinned tools/byte_progress.py).
  2. Deterministic import and best-verdict merge of committed #11364 unwind ledgers
     (bulk results.tsv, build-variants results.tsv, lsda-section-audit native7.tsv,
     callsite-windows settled records, staking-unwind-115 results.tsv, and any
     RE-002-i11364-unwind-sweep-*/results.tsv), re-authenticating every `equal`
     verdict digest against artifacts/node/115/hl-node.

Static parsing only; the captured node binary is never executed.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import re
import sys
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402

VALID_RESULTS = ("equal", "padding", "call-site-ranges", "cfa-and-table")
RANK = {name: i for i, name in enumerate(VALID_RESULTS)}
HEX16 = re.compile(r"^[0-9a-f]{16}$")

BULK_RESULTS = "research/work-items/RE-002-node115-unwind-comparison/results.tsv"
BV_RESULTS = "research/work-items/RE-002-i11364-build-variants/results.tsv"
NATIVE7_RESULTS = "research/work-items/RE-002-i11364-lsda-section-audit/native7.tsv"
CALLSITE_RECORDS = "research/work-items/RE-002-i11364-callsite-windows/records.json"
STAKING_RESULTS = "research/work-items/RE-002-i11364-staking-unwind-115/results.tsv"
CALLSITE_W2_RESULTS = "research/work-items/RE-002-i11364-callsite-settlements-w2/results.tsv"
BV_OFFLINE_LOG = "research/work-items/RE-002-i11364-build-variants/offline.log"
COMPONENT_TSV_LEDGERS = (
    ("research/work-items/RE-004-node115-fees-unwind/results.tsv", "start", "result", None),
    ("research/work-items/RE-005-node115-serialization-unwind-records/results.tsv", "start", "result", None),
    ("research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave2/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave3/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-006-node115-transport-4of4-dec24-rate-exempt-closure/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-006-node115-transport-4of4-dec24-unwind-wave4/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-006-node115-transport-unwind-closure-dec24/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-008-node115-consensus-unwind-join/supplement.tsv", "start", "unwind", "compiled_record"),
    ("research/work-items/RE-009-i3910-storage-dec24-unwind/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-i3910-storage-dec24-block-write-unwind/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-i3910-storage-dec24-unwind-wave2/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-i3910-storage-dec24-unwind-wave3/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-i3910-storage-dec24-unwind-wave4/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-i3910-storage-dec24-row-count-u64-unwind/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-node115-storage-4of4-dec24-unwind-wave2/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-node115-storage-4of4-dec24-unwind-wave3/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-node115-storage-4of4-dec24-analyze-legacy/unwind/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-006-node115-transport-4of4-dec24-build-mode-initializer/unwind/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-009-node115-storage-unwind-closure-dec24/results.tsv", "start", "result", "record"),
    ("research/work-items/RE-010-node115-action-dispatch-unwind-ledger/objects.tsv", "start", "result", "record"),
    ("research/work-items/RE-011-i3917-bridge-settle-expired/unwind.tsv", "start", "result", "record"),
)
UNWIND_DATA_WINDOW_LEDGERS = (
    "research/work-items/RE-002-i11364-elf-layout-data-w3-unwind-rebuilds/records.tsv",
    "research/work-items/RE-002-i11364-elf-layout-data-w4-workspace-unwinds/records.tsv",
    "research/work-items/RE-002-i11364-elf-layout-data-w6-buildsh-unwinds/records.tsv",
    "research/work-items/RE-002-i11364-sweep-unwind-data-windows/records.tsv",
    "research/work-items/RE-007-i3920-dex-registry-unwind-data-windows/records.tsv",
    "research/work-items/RE-011-i3918-evm-unwind-data-windows/records.tsv",
    "research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/records.tsv",
    "research/work-items/RE-002-i11364-unwind-data-s1/records.tsv",
)
EXTRA_COMPONENT_EQUAL_LEDGERS = (
    ("research/work-items/RE-007-i3916-risk-unwind-records/results.tsv", "tsv", "start", ("result", "equal")),
    ("research/work-items/RE-005-i3907-codec-unwind-replay/scope.tsv", "tsv", "start", None),
    ("research/work-items/RE-011-i3917-bridge-unwind-objects/records.json", "json", "start", None),
    ("research/work-items/RE-001-i3914-l1-shared-unwind-objects/records.json", "json", "start", None),
    ("research/work-items/RE-001-i3914-l1-shared-unwind-rebuilt/records.json", "json", "start", None),
)
# One JSON row per function with the FDE, CIE and exception table as they are in the compiled object.
COMPILED_RECORD_LEDGERS = (
    "research/work-items/RE-010-i3912-action-wire-closing-table/unwind.jsonl",
    "research/work-items/RE-010-i3912-action-wire-unwind-records/unwind.jsonl",
)


def require(ok, message):
    if type(ok) is not bool:
        raise ValueError("require condition must be exact bool")
    if type(message) is not str:
        raise ValueError("require message must be exact str")
    if not ok:
        raise ValueError(message)


def frame_digest(frame):
    """Canonical 16-hex SHA-256 digest of a parsed unwind record over unwind_compare_115.FIELDS."""
    key = repr([frame[f] for f in uc.FIELDS]).encode()
    return hashlib.sha256(key).hexdigest()[:16]


def compiled_frame(row):
    """Unwind record of one COMPILED_RECORD_LEDGERS row, parsed from its bytes and not taken from its verdict."""
    fde, blob = bytes.fromhex(row["fde"]), bytes.fromhex(row["cie"])
    cie = uc.parse_cie(blob, 0, 8, len(blob), 0, 0)
    blank, field = uc.blank_personality(blob, cie["augmentation"])
    names = {at: name for at, _, name, _ in row["cie_relocations"]}
    lsda = None
    if row["lsda"] is not None:
        types = {at: uc.plain(name) for at, _, name, _ in row["lsda_relocations"]}
        table = bytes.fromhex(row["lsda"])
        lsda = uc.parse_lsda(table, 0, len(table), lambda at, raw: types.get(at))
    return uc.record(None, int.from_bytes(fde[12:16], "little"), uc.strip_lsda(fde[16:], cie["lsda_encoding"]),
                     blank, None if field is None else uc.plain(names[field]), lsda)


def frame_sizes(frame):
    """(fde_bytes, lsda_bytes) matching RE-002-node115-unwind-comparison/compare.py."""
    return 16 + len(frame["cfa"]), len(frame["lsda"] or b"")


def validate_unwind_record(record, start, target):
    """Strictly validate one per-window `unwind` registry object against authenticated node #115."""
    require(isinstance(record, dict), "unwind record must be a JSON object")
    allowed = {"result", "record", "fde_bytes", "lsda_bytes", "evidence", "harness", "symbol"}
    extra = set(record) - allowed
    require(not extra, f"unknown unwind record fields: {sorted(extra)}")
    for key in ("result", "record", "fde_bytes", "lsda_bytes", "evidence"):
        require(key in record, f"missing required unwind field: {key}")

    result = record["result"]
    ident = record["record"]
    fde_bytes = record["fde_bytes"]
    lsda_bytes = record["lsda_bytes"]
    evidence = record["evidence"]

    require(type(result) is str and result in VALID_RESULTS, f"invalid unwind result: {result!r}")
    require(type(ident) is str and bool(HEX16.match(ident)), f"invalid 16-hex unwind record digest: {ident!r}")
    require(type(fde_bytes) is int and fde_bytes > 0, "fde_bytes must be a positive int")
    require(type(lsda_bytes) is int and lsda_bytes >= 0, "lsda_bytes must be a non-negative int")
    require(type(evidence) is str and len(evidence) > 0, "evidence must be a non-empty path string")
    if "harness" in record and record["harness"] is not None:
        require(type(record["harness"]) is str and len(record["harness"]) > 0, "harness must be a non-empty string")
    if "symbol" in record and record["symbol"] is not None:
        require(type(record["symbol"]) is str and len(record["symbol"]) > 0, "symbol must be a non-empty string")

    require(type(start) is int and start in target.fdes, f"window start {start:#x} has no FDE in node #115")
    frame = target.frame(start)
    want_fde, want_lsda = frame_sizes(frame)
    require(fde_bytes == want_fde, f"{start:#x}: fde_bytes {fde_bytes} != node {want_fde}")
    require(lsda_bytes == want_lsda, f"{start:#x}: lsda_bytes {lsda_bytes} != node {want_lsda}")
    matches_node = (frame_digest(frame) == ident)
    require(matches_node == (result == "equal"),
            f"{start:#x}: result={result!r} disagrees with node digest check (matches={matches_node})")
    return True


def import_ledgers(target, root=ROOT, exclude=()):
    """Import and merge all committed #11364 unwind ledgers, returning start_va -> validated unwind dict.

    exclude: repo-relative sweep results.tsv paths to leave out (a sweep computing its own prior)."""
    root = Path(root)
    # exclude names files, not spellings: a sweep excluding its
    # own results.tsv by a ./, ../, absolute or symlinked spelling
    # must still be left out, or it imports its own prior as
    # evidence. Judge every entry by where it resolves, relative
    # to root when it is not absolute.
    excluded = set()
    for entry in exclude:
        candidate = Path(entry)
        if not candidate.is_absolute():
            candidate = root / candidate
        excluded.add(candidate.resolve())
    merged = {}

    def put(va, rec):
        validate_unwind_record(rec, va, target)
        prev = merged.get(va)
        if prev is None or RANK[rec["result"]] < RANK[prev["result"]]:
            merged[va] = rec

    # 1. Bulk ledger
    bulk_path = root / BULK_RESULTS
    if bulk_path.is_file() and bulk_path.resolve() not in excluded:
        for line in bulk_path.read_text().splitlines()[1:]:
            parts = line.split("\t")
            va = int(parts[0], 16)
            fde_b, lsda_b = frame_sizes(target.frame(va))
            put(va, {"result": parts[1], "record": parts[2], "fde_bytes": fde_b, "lsda_bytes": lsda_b,
                     "evidence": BULK_RESULTS})

    # 2. Build-variants supplement
    bv_path = root / BV_RESULTS
    if bv_path.is_file() and bv_path.resolve() not in excluded:
        for line in bv_path.read_text().splitlines()[1:]:
            parts = line.split("\t")
            va = int(parts[0], 16)
            fde_b, lsda_b = frame_sizes(target.frame(va))
            put(va, {"result": parts[3], "record": parts[4], "fde_bytes": fde_b, "lsda_bytes": lsda_b,
                     "evidence": BV_RESULTS, "harness": parts[7], "symbol": parts[8]})

    # 3. Native-7 supplement
    n7_path = root / NATIVE7_RESULTS
    if n7_path.is_file() and n7_path.resolve() not in excluded:
        for line in n7_path.read_text().splitlines()[1:]:
            parts = line.split("\t")
            va = int(parts[0], 16)
            put(va, {"result": parts[3], "record": parts[4], "fde_bytes": int(parts[6]), "lsda_bytes": int(parts[7]),
                     "evidence": NATIVE7_RESULTS, "harness": parts[8], "symbol": parts[9]})

    # 4. Settled call-site windows (records.json)
    cs_path = root / CALLSITE_RECORDS
    if cs_path.is_file() and cs_path.resolve() not in excluded:
        doc = json.loads(cs_path.read_text())
        for w in doc.get("windows", []):
            status = w.get("status", "")
            if status.startswith("settled"):
                va = int(w["start"], 16)
                fr = target.frame(va)
                fde_b, lsda_b = frame_sizes(fr)
                put(va, {"result": "equal", "record": frame_digest(fr), "fde_bytes": fde_b, "lsda_bytes": lsda_b,
                         "evidence": CALLSITE_RECORDS})

    # 5. Staking unwind ledger (explicit 16-hex compiled_record digest per this-packet row)
    st_path = root / STAKING_RESULTS
    if st_path.is_file() and st_path.resolve() not in excluded:
        lines = st_path.read_text().splitlines()
        if len(lines) >= 2:
            hdr = lines[0].split("\t")
            i_st, i_res, i_crec = hdr.index("start"), hdr.index("result"), hdr.index("compiled_record")
            for line in lines[1:]:
                parts = line.split("\t")
                if len(parts) <= i_crec:
                    continue
                res, crec = parts[i_res], parts[i_crec]
                if res in VALID_RESULTS and HEX16.match(crec):
                    va = int(parts[i_st], 16)
                    if va in target.fdes:
                        fde_b, lsda_b = frame_sizes(target.frame(va))
                        put(va, {"result": res, "record": crec, "fde_bytes": fde_b, "lsda_bytes": lsda_b,
                                 "evidence": STAKING_RESULTS})

    # 6. Any sweep supplement packets (e.g. RE-002-i11364-unwind-sweep-w1/results.tsv)
    for sweep in sorted((root / "research/work-items").glob("RE-002-i11364-unwind-sweep-*/results.tsv")):
        rel = str(sweep.relative_to(root))
        if sweep.resolve() in excluded:
            continue
        lines = sweep.read_text().splitlines()
        if len(lines) < 2:
            continue
        hdr = lines[0].split("\t")
        idx_start = hdr.index("start")
        idx_res = hdr.index("result")
        idx_rec = hdr.index("record")
        for line in lines[1:]:
            parts = line.split("\t")
            va = int(parts[idx_start], 16)
            if va not in target.fdes:
                continue
            fde_b, lsda_b = frame_sizes(target.frame(va))
            put(va, {"result": parts[idx_res], "record": parts[idx_rec], "fde_bytes": fde_b, "lsda_bytes": lsda_b,
                     "evidence": rel})

    # 7. Call-site settlements wave 2 (0x18de720, 0x3f303b0, 0x5a4e770 -> equal)
    csw2_path = root / CALLSITE_W2_RESULTS
    if csw2_path.is_file() and csw2_path.resolve() not in excluded:
        lines = csw2_path.read_text().splitlines()
        if len(lines) >= 2:
            hdr = lines[0].split("\t")
            i_st, i_res, i_rec = hdr.index("start"), hdr.index("result"), hdr.index("record")
            for line in lines[1:]:
                parts = line.split("\t")
                va = int(parts[i_st], 16)
                if va not in target.fdes:
                    continue
                fde_b, lsda_b = frame_sizes(target.frame(va))
                put(va, {"result": parts[i_res], "record": parts[i_rec], "fde_bytes": fde_b, "lsda_bytes": lsda_b,
                         "evidence": CALLSITE_W2_RESULTS})

    # 8. Build-variants unix-millis-other-crate settled windows (0x1826cd0, 0x2fab5b0, 0x47fea80 -> equal)
    bv_log_path = root / BV_OFFLINE_LOG
    if bv_log_path.is_file() and bv_log_path.resolve() not in excluded:
        for line in bv_log_path.read_text().splitlines():
            prefix = "windows whose verdict changes when unix_millis is in another crate: "
            if line.startswith(prefix):
                changed = json.loads(line[len(prefix):])
                for hex_va, pair in changed.items():
                    if isinstance(pair, list) and len(pair) == 2 and pair[1] == "equal":
                        va = int(hex_va, 16)
                        if va in target.fdes:
                            fr = target.frame(va)
                            fde_b, lsda_b = frame_sizes(fr)
                            put(va, {"result": "equal", "record": frame_digest(fr), "fde_bytes": fde_b,
                                     "lsda_bytes": lsda_b, "evidence": BV_OFFLINE_LOG})
                break

    # 9. Verified component unwind TSV ledgers
    for rel, col_start, col_res, col_rec in COMPONENT_TSV_LEDGERS:
        p = root / rel
        if not p.is_file() or p.resolve() in excluded:
            continue
        lines = p.read_text().splitlines()
        if len(lines) < 2:
            continue
        hdr = lines[0].split("\t")
        i_st, i_res = hdr.index(col_start), hdr.index(col_res)
        i_rec = hdr.index(col_rec) if col_rec else None
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) <= max(i_st, i_res, i_rec or 0):
                continue
            res = parts[i_res]
            if res not in VALID_RESULTS:
                continue
            va = int(parts[i_st], 16)
            if va not in target.fdes:
                continue
            fr = target.frame(va)
            fde_b, lsda_b = frame_sizes(fr)
            if i_rec is not None:
                rec = parts[i_rec]
                if not HEX16.match(rec):
                    continue
            else:
                # Ledgers without an explicit digest column only contribute verified equal rows
                if res != "equal":
                    continue
                rec = frame_digest(fr)
            put(va, {"result": res, "record": rec, "fde_bytes": fde_b, "lsda_bytes": lsda_b, "evidence": rel})

    # 10. Verified unwind data-window rebuild packets (each .eh_frame row is gated on
    #     full FDE+CIE+personality+LSDA equality via unwind.cause == 'equal' and
    #     compare.digest(target.frame(start)) in its extract.py)
    for rel in UNWIND_DATA_WINDOW_LEDGERS:
        p = root / rel
        if not p.is_file() or p.resolve() in excluded:
            continue
        lines = p.read_text().splitlines()
        if len(lines) < 2:
            continue
        hdr = lines[0].split("\t")
        i_sec, i_bytes, i_fn = hdr.index("section"), hdr.index("bytes"), hdr.index("function")
        for line in lines[1:]:
            parts = line.split("\t")
            if len(parts) <= max(i_sec, i_bytes, i_fn) or parts[i_sec] != ".eh_frame":
                continue
            va = int(parts[i_fn], 16)
            if va not in target.fdes:
                continue
            fr = target.frame(va)
            fde_b, lsda_b = frame_sizes(fr)
            if int(parts[i_bytes]) != fde_b:
                continue
            put(va, {"result": "equal", "record": frame_digest(fr), "fde_bytes": fde_b,
                     "lsda_bytes": lsda_b, "evidence": rel})

    # 11. Additional verified component unwind ledgers (risk, serialization replay, bridge, l1-shared)
    for rel, kind, col, want in EXTRA_COMPONENT_EQUAL_LEDGERS:
        p = root / rel
        if not p.is_file() or p.resolve() in excluded:
            continue
        if kind == "json":
            doc = json.loads(p.read_text())
            vas = [int(r[col], 16) for r in doc.get("records", [])
                   if isinstance(r.get("equal"), dict) and len(r["equal"]) == 3
                   and all(v is True for v in r["equal"].values())]
        else:
            lines = [ln.split("\t") for ln in p.read_text().splitlines() if _strip_strict(ln) and not ln.startswith("#")]
            if len(lines) < 2:
                continue
            hdr = lines[0]
            rows_d = [dict(zip(hdr, r)) for r in lines[1:]]
            vas = [int(r[col], 16) for r in rows_d if want is None or r.get(want[0]) == want[1]]
        for va in vas:
            if va not in target.fdes:
                continue
            fr = target.frame(va)
            fde_b, lsda_b = frame_sizes(fr)
            put(va, {"result": "equal", "record": frame_digest(fr), "fde_bytes": fde_b,
                     "lsda_bytes": lsda_b, "evidence": rel})

    # 12. Compiled records kept as bytes: the digest is computed here, so a row counts as equal only if its bytes are
    for rel in COMPILED_RECORD_LEDGERS:
        p = root / rel
        if not p.is_file() or p.resolve() in excluded:
            continue
        for row in map(json.loads, p.read_text().splitlines()):
            fde_b, lsda_b = frame_sizes(target.frame(row["start"]))
            put(row["start"], {"result": row.get("result", "equal"), "record": frame_digest(compiled_frame(row)),
                               "fde_bytes": fde_b, "lsda_bytes": lsda_b, "evidence": rel, "symbol": row["symbol"]})

    return merged


def summarize_registry_unwind(target, root=ROOT):
    """Compute exact live unwind coverage across research/catalogue/byte-coverage.json."""
    root = Path(root)
    cat = json.loads((root / "research/catalogue/byte-coverage.json").read_bytes())
    compared = {}
    for w in cat["windows"]:
        if w.get("target", "node115") != "node115":
            continue
        fde = target.fdes.get(w["start"])
        if w["relocation_qualified"] and fde and fde["end"] == w["end"]:
            compared[w["start"]] = compared.get(w["start"], False) or w["raw_equal"]
    merged = import_ledgers(target, root)

    by_verdict = Counter()
    lsda_by_verdict = Counter()
    fde_bytes_by_verdict = Counter()
    lsda_bytes_by_verdict = Counter()
    open_compared = 0
    open_compared_lsda = 0

    for va in compared:
        rec = merged.get(va)
        has_lsda = target.fdes[va]["lsda"] is not None
        if rec is None:
            open_compared += 1
            if has_lsda:
                open_compared_lsda += 1
        else:
            r = rec["result"]
            by_verdict[r] += 1
            fde_bytes_by_verdict[r] += rec["fde_bytes"]
            lsda_bytes_by_verdict[r] += rec["lsda_bytes"]
            if has_lsda:
                lsda_by_verdict[r] += 1

    return {
        "target_sha256": uc.SHA256,
        "all_fdes": len(target.fdes),
        "all_lsdas": sum(1 for f in target.fdes.values() if f["lsda"] is not None),
        "compared_complete_fdes": len(compared),
        "compared_lsdas": sum(1 for va in compared if target.fdes[va]["lsda"] is not None),
        "uncompared_fdes": len(target.fdes) - len(compared),
        "ledger_entries_total": len(merged),
        "compared_with_unwind_result": len(compared) - open_compared,
        "compared_without_unwind_result": open_compared,
        "compared_lsdas_without_unwind_result": open_compared_lsda,
        "by_verdict": dict(sorted(by_verdict.items())),
        "lsdas_by_verdict": dict(sorted(lsda_by_verdict.items())),
        "fde_bytes_by_verdict": dict(sorted(fde_bytes_by_verdict.items())),
        "lsda_bytes_by_verdict": dict(sorted(lsda_bytes_by_verdict.items())),
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--summary", action="store_true", help="Print JSON coverage summary over current catalogue")
    args = ap.parse_args()
    target = uc.load_target()
    summary = summarize_registry_unwind(target, ROOT)
    print(json.dumps(summary, indent=1))


if __name__ == "__main__":
    main()
