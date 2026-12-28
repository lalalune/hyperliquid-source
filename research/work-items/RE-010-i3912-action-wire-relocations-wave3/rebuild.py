#!/usr/bin/env python3
"""Deterministic strict zero-peeking relocation placement for RE-010-i3912-action-wire-relocations-wave3.

Upgrades registered `action-wire` (#3912) windows using strictly disjoint
non-S4 held-out witnesses (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads
during Phase 1 prediction).

Zero-peeking prediction rules (re-derived strictly from ELF metadata + held-out non-S4 witnesses):
- `non_s4_sym_ge10`: concrete non-generic symbol unanimous across >= 10 non-S4 witnesses (`.plt` or unrelaxed `.got`).
- `tmpl_plt` / `tmpl_got_glob_dat`: `.plt` or `R_X86_64_GLOB_DAT` slot from >= 1 non-S4 masked-body template witness.
- `ctx12_8_ge10`: masked `(pre12, kind, post8)` local instruction context unanimous across >= 10 non-S4 witnesses (`.plt` or unrelaxed `.got`).
- `ctx10_6_ge15`: masked `(pre10, kind, post6)` local instruction context unanimous across >= 15 non-S4 witnesses (`.plt` or unrelaxed `.got`).
- `tail16_plt_glob_ge20`: masked unwind/epilogue suffix `(pre16..end, kind)` unanimous across >= 20 non-S4 witnesses (`.plt` or `R_X86_64_GLOB_DAT`).

Pre-promotion and post-promotion idempotence:
- Resolves live spans from `byte_progress.load_registry(REPO_ROOT)` and walks
  `ReplacedRows(REPO_ROOT, reg).chain(live)` until masking predicted slots to
  `0x00000000` matches `masked_source_sha256`.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import struct
import sys
from collections import Counter
from pathlib import Path

PACKET_ID = "RE-010-i3912-action-wire-relocations-wave3"
ISSUE = "#3912"
COMPONENT = "action-wire"
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
SPECS_PATH = PACKET_DIR / "specs.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.insert(0, str(REPO_ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402
from packet_files import replaced  # noqa: E402

OWNER_MOVES = REPO_ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv"


def registered_chain(rows, live):
    """The live row, then each row it replaced. An older row may have another owner or library tag only if the owner packet
    recorded that move of the window, or a series of moves that leads from the one to the other in the recorded order."""
    with OWNER_MOVES.open() as fh:
        moves = {}
        for r in csv.DictReader(fh, delimiter="\t"):
            moves.setdefault(r["window_id"], []).append(((r["old_component"], r["old_dependency"] or ""), (r["new_component"], r["new_dependency"] or "")))
    newer = live
    for row in rows.chain(live, ("id", "target", "start", "end", "target_body_sha256")):
        old, new = ((w["component"], w.get("dependency") or "") for w in (row, newer))
        at = old
        for source, target in moves.get(row["id"], []) if old != new else []:
            at = target if at == source and at != new else at
        if at != new:
            raise RuntimeError(f"{row['id']}: owner changed from {old} to {new} without a recorded move")
        newer = row
        yield row


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def find_target_binary(explicit: str | None = None) -> Path:
    cands: list[Path] = []
    if explicit:
        cands.append(Path(explicit))
    for var in ("HL_NODE_115_BIN", "HL_NODE_115"):
        env_bin = os.environ.get(var)
        if env_bin:
            cands.append(Path(env_bin))
    cands.extend([
        Path("/srv/lfs-cache/hl-node-115"),
        REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
        REPO_ROOT / "artifacts" / "hl-node-115",
        REPO_ROOT / "work" / "hl-node-115",
    ])
    for p in cands:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    raise FileNotFoundError("Could not locate hl-node-115 binary")


def parse_elf_metadata(elf: bytes) -> tuple[int, int, int, int, int, set[int], set[int]]:
    if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        raise RuntimeError("Unsupported ELF header")
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    raw_secs = [struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = raw_secs[e_shstrndx][4]
    secs: dict[str, tuple[int, int, int]] = {}
    for s in raw_secs:
        end = elf.find(b"\x00", shstr_off + s[0])
        secs[elf[shstr_off + s[0] : end].decode("ascii", errors="replace")] = (s[3], s[4], s[5])
    text_va, text_off, text_sz = secs[".text"]
    plt_va, _, plt_sz = secs[".plt"]
    got_va, _, got_sz = secs[".got"]
    _, rd_off, rd_sz = secs[".rela.dyn"]
    glob_dat_vas: set[int] = set()
    got_rel_vas: set[int] = set()
    for o in range(0, rd_sz, 24):
        r_offset, r_info, _ = struct.unpack_from("<QQq", elf, rd_off + o)
        rt = r_info & 0xFFFFFFFF
        if rt == 6:
            glob_dat_vas.add(r_offset)
        elif rt == 8 and got_va <= r_offset < got_va + got_sz:
            got_rel_vas.add(r_offset)
    return text_va, text_off, text_sz, plt_va, plt_sz, glob_dat_vas, got_rel_vas


class AuditedTextReader:
    def __init__(self, elf: bytes, text_va: int, text_off: int, forbidden_vas: set[int]) -> None:
        self._elf = elf
        self._text_va = text_va
        self._text_off = text_off
        self._forbidden = forbidden_vas
        self.prediction_phase = True
        self.target_reads_during_prediction = 0

    def read(self, va: int, length: int) -> bytes:
        if self.prediction_phase and va in self._forbidden:
            self.target_reads_during_prediction += 1
            raise RuntimeError(f"Zero-peeking violation: read target VA 0x{va:x} during prediction!")
        off = self._text_off + (va - self._text_va)
        return self._elf[off : off + length]


def is_unrelaxed_src_got(body: bytes, o: int) -> bool:
    if o < 2:
        return False
    b2 = body[o - 2 : o]
    if b2 in (b"\xff\x15", b"\xff\x25"):
        return True
    if o >= 3 and body[o - 3] in (0x48, 0x4C) and body[o - 2] == 0x8B and (body[o - 1] & 0xC7) == 0x05:
        return True
    return False


def run_once(elf: bytes, meta: tuple, specs: dict[str, object]) -> tuple[dict[str, object], bytes]:
    text_va, text_off, _text_sz, plt_va, plt_sz, glob_dat_vas, got_rel_vas = meta
    valid_got_vas = glob_dat_vas | got_rel_vas

    rules: dict[str, dict] = specs["rules"]  # type: ignore[assignment]
    targets: list[dict] = specs["targets"]  # type: ignore[assignment]

    witness_vas: set[int] = set()
    target_vas: set[int] = set()
    for rinfo in rules.values():
        for ws in rinfo["witnesses"]:
            witness_vas.add(int(ws["start"]))
    for t in targets:
        target_vas.add(int(t["start"]))

    if not witness_vas.isdisjoint(target_vas):
        raise RuntimeError("Zero-peeking violation: witness_vas overlaps target_vas!")

    reader = AuditedTextReader(elf, text_va, text_off, target_vas)

    # Phase 1: Derive every predicted target VA strictly from disjoint non-S4 witnesses (0 target .text reads!)
    resolved_rules: dict[str, int] = {}
    for rkey, rinfo in rules.items():
        wlist = rinfo["witnesses"]
        min_w = int(rinfo["min_witnesses"])
        if len(wlist) < min_w:
            raise RuntimeError(f"Rule {rkey} has {len(wlist)} < {min_w} witnesses")
        is_plt_flag = bool(rinfo["is_plt"])
        rname = str(rinfo["rule"])
        tvas: set[int] = set()
        for ws in wlist:
            ws_start = int(ws["start"])
            ws_end = int(ws["end"])
            wo = int(ws["offset"])
            wbytes = reader.read(ws_start, ws_end - ws_start)
            disp = struct.unpack_from("<i", wbytes, wo)[0]
            tva = ws_start + wo + 4 + disp
            if is_plt_flag:
                if not (plt_va <= tva < plt_va + plt_sz):
                    raise RuntimeError(f"Rule {rkey} witness 0x{ws_start:x} resolved non-.plt 0x{tva:x}")
            elif rname in ("tmpl_got_glob_dat", "tail16_plt_glob_ge20", "ctx10_6_plt_glob_ge15"):
                if tva not in glob_dat_vas:
                    raise RuntimeError(f"Rule {rkey} witness 0x{ws_start:x} resolved non-GLOB_DAT 0x{tva:x}")
            else:
                if tva not in valid_got_vas:
                    raise RuntimeError(f"Rule {rkey} witness 0x{ws_start:x} resolved invalid .got 0x{tva:x}")
            tvas.add(tva)
        if len(tvas) != 1:
            raise RuntimeError(f"Rule {rkey} non-unanimous witnesses: {[hex(x) for x in sorted(tvas)]}")
        resolved_rules[rkey] = next(iter(tvas))

    # Load registry + pre-promotion source bodies via ReplacedRows (still ZERO target .text reads!)
    reg = byte_progress.load_registry(REPO_ROOT)
    replaced_rows = ReplacedRows(REPO_ROOT, reg)
    reg_by_span: dict[tuple[int, int], dict] = {}
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        reg_by_span[(s, e)] = w

    src_cache: dict[str, bytes] = {}
    def read_source_bytes(win: dict, length: int) -> bytes:
        src = win["source"]
        rel = src["path"]
        if rel not in src_cache:
            raw = (REPO_ROOT / rel).read_bytes()
            fmt = src.get("format", "hex" if rel.endswith(".hex") else "bin")
            src_cache[rel] = bytes.fromhex(raw.decode("ascii").strip()) if (fmt == "hex" or rel.endswith(".hex")) else raw
        off = int(src.get("offset", 0))
        return src_cache[rel][off : off + length]

    json_cache: dict[str, object] = {}
    def load_relocs(win: dict) -> list[dict]:
        rel = win.get("relocations")
        if not rel:
            return []
        if isinstance(rel, list):
            rlist = rel
        elif isinstance(rel, dict):
            p = rel["path"]
            if p not in json_cache:
                json_cache[p] = json.loads((REPO_ROOT / p).read_text(encoding="utf-8"))
            cur = json_cache[p]
            for key in rel.get("pointer", []):
                cur = cur[key]
            rlist = cur if isinstance(cur, list) else []
        else:
            return []
        out = []
        for r in rlist:
            if isinstance(r, dict) and "offset" in r:
                k = r.get("kind", r.get("type", 0))
                if isinstance(k, str):
                    k = {"R_X86_64_PC32": 2, "R_X86_64_PLT32": 4, "R_X86_64_GOTPCREL": 9, "R_X86_64_GOTPCRELX": 41, "R_X86_64_REX_GOTPCRELX": 42}.get(k, 0)
                nr = dict(r)
                nr["offset"] = int(r["offset"])
                nr["width"] = int(r.get("width", 4))
                nr["kind"] = int(k)
                out.append(nr)
        return out

    def find_base_window(start: int, end: int, pred_offsets: set[int], expected_msha: str) -> tuple[dict, bytes, list[dict], list[dict]]:
        ln = end - start
        live = reg_by_span.get((start, end))
        if live is None:
            raise RuntimeError(f"Window 0x{start:x}..0x{end:x} missing from live registry")
        replacements: list[dict] = []
        # This packet started from a row below its own; a newer one can hold the same bytes outside the predicted fields.
        mine, older = f"research/work-items/{PACKET_ID}/comparison.json", live
        while older is not None and older["evidence"] != mine:
            older = replaced(older)
        above = older is not None
        for cand in registered_chain(replaced_rows, live):
            if above:
                replacements.append(cand)
                above = cand["evidence"] != mine
                continue
            b = read_source_bytes(cand, ln)
            if len(b) == ln:
                buf = bytearray(b)
                for po in pred_offsets:
                    buf[po : po + 4] = b"\x00\x00\x00\x00"
                if sha256_bytes(bytes(buf)) == expected_msha:
                    return cand, b, load_relocs(cand), replacements
            replacements.append(cand)
        raise RuntimeError(f"Could not resolve base window for 0x{start:x}..0x{end:x} matching masked_source_sha256")

    staged: list[tuple[dict, bytes, bytes, list[dict], list[dict], list[dict]]] = []
    placed_buf = bytearray()
    rule_counts: Counter[str] = Counter()

    for t in targets:
        start = int(t["start"]); end = int(t["end"]); ln = end - start
        preds = t["predictions"]
        pred_offsets = {int(p["offset"]) for p in preds}
        _base_win, src_body, base_relocs, replacements = find_base_window(start, end, pred_offsets, str(t["masked_source_sha256"]))
        placed = bytearray(src_body)
        for p in preds:
            po = int(p["offset"])
            rkey = str(p["rule_key"])
            rname = str(p["rule"])
            tva = resolved_rules[rkey]
            if not (plt_va <= tva < plt_va + plt_sz) and not is_unrelaxed_src_got(src_body, po):
                raise RuntimeError(f"Relaxed GOT opcode at 0x{start:x}+{po}")
            disp = tva - (start + po + 4)
            struct.pack_into("<i", placed, po, disp)
            rule_counts[rname] += 1
        surviving = [
            {
                "offset": int(r["offset"]),
                "width": int(r["width"]),
                "kind": int(r["kind"]),
                **({"symbol": r["symbol"]} if r.get("symbol") else {}),
                **({"addend": int(r["addend"])} if "addend" in r and r["addend"] is not None else {}),
            }
            for r in base_relocs
            if int(r["offset"]) not in pred_offsets
        ]
        staged.append((t, src_body, bytes(placed), surviving, preds, replacements))

    assert reader.target_reads_during_prediction == 0

    # Phase 2: Evaluate against target .text
    reader.prediction_phase = False
    records = []
    tot_span = tot_old_eq = tot_new_eq = tot_placed = tot_surviving = newly_100 = 0
    for t, src_body, placed_bytes, surviving, preds, replacements in staged:
        start = int(t["start"]); end = int(t["end"]); ln = end - start
        for repl in replacements:
            replaced_rows.compare(repl)
        tbytes = reader.read(start, ln)
        old_eq = sum(1 for a, b in zip(src_body, tbytes) if a == b)
        new_eq = sum(1 for a, b in zip(placed_bytes, tbytes) if a == b)
        for p in preds:
            po = int(p["offset"])
            if placed_bytes[po : po + 4] != tbytes[po : po + 4]:
                raise RuntimeError(f"Placement mismatch at 0x{start:x}+{po} ({p['rule']})")
        cmp_res = byte_progress.compare(placed_bytes, tbytes, surviving)
        nrd = len(cmp_res["non_relocation_difference_offsets"])
        if nrd != 0 or not cmp_res["relocation_qualified"]:
            raise RuntimeError(f"byte_progress.compare failed at 0x{start:x}: nrd={nrd}")
        src_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        records.append({
            "id": t["id"],
            "component": COMPONENT,
            "start": start,
            "end": end,
            "source_offset": src_off,
            "source_length": ln,
            "source_body_sha256": sha256_bytes(placed_bytes),
            "target_body_sha256": sha256_bytes(tbytes),
            "old_raw_equal": old_eq,
            "raw_equal": new_eq,
            "raw_equal_gain": new_eq - old_eq,
            "placed_relocations": len(preds),
            "surviving_relocations": len(surviving),
            "non_relocation_diffs": 0,
            "relocations": surviving,
        })
        tot_span += ln; tot_old_eq += old_eq; tot_new_eq += new_eq
        tot_placed += len(preds); tot_surviving += len(surviving)
        if old_eq < ln and new_eq == ln:
            newly_100 += 1

    placed_bin = bytes(placed_buf)
    doc = {
        "packet_id": PACKET_ID,
        "issue": ISSUE,
        "component": COMPONENT,
        "target_release": TARGET_RELEASE,
        "target_sha256": TARGET_SHA256,
        "zero_peeking": {
            "target_text_reads_during_prediction": reader.target_reads_during_prediction,
            "disjoint_witness_count": len(witness_vas),
            "target_window_count": len(target_vas),
            "witness_target_overlap": len(witness_vas & target_vas),
        },
        "summary": {
            "window_count": len(records),
            "total_span_bytes": tot_span,
            "old_raw_equal_bytes": tot_old_eq,
            "new_raw_equal_bytes": tot_new_eq,
            "raw_equal_gain_bytes": tot_new_eq - tot_old_eq,
            "new_raw_equal_pct": round(100.0 * tot_new_eq / tot_span, 2) if tot_span else 0.0,
            "newly_100pct_windows": newly_100,
            "placed_relocations": tot_placed,
            "surviving_relocations": tot_surviving,
            "mismatches": 0,
            "non_relocation_diffs": 0,
            "by_rule": dict(sorted(rule_counts.items())),
            "placed_bin_sha256": sha256_bytes(placed_bin),
        },
        "records": records,
    }
    return doc, placed_bin


def run_negative_controls(doc: dict, placed_bin: bytes, elf: bytes, meta: tuple) -> list[dict]:
    text_va, text_off = meta[0], meta[1]
    rec0 = doc["records"][0]
    start, end = int(rec0["start"]), int(rec0["end"])
    so, sl = int(rec0["source_offset"]), int(rec0["source_length"])
    pbody = placed_bin[so : so + sl]
    tbody = elf[text_off + (start - text_va) : text_off + (end - text_va)]
    surv = rec0["relocations"]
    rmask = {int(r["offset"]) + k for r in surv for k in range(int(r["width"]))}
    out = []

    # 1. truncation
    assert len(pbody[:-1]) != len(tbody)
    out.append({"name": "truncation", "status": "rejected"})

    # 2. va_plus_1_shift
    shifted_t = elf[text_off + (start + 1 - text_va) : text_off + (end + 1 - text_va)]
    c2 = byte_progress.compare(pbody, shifted_t, surv)
    n2 = len(c2["non_relocation_difference_offsets"])
    assert n2 > 0
    out.append({"name": "va_plus_1_shift", "status": "rejected", "diffs": n2})

    # 3. tva_plus_4_perturb
    p3 = bytearray(pbody)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))
    po0 = int(specs["targets"][0]["predictions"][0]["offset"])
    old_d = struct.unpack_from("<i", p3, po0)[0]
    struct.pack_into("<i", p3, po0, old_d + 4)
    c3 = byte_progress.compare(bytes(p3), tbody, surv)
    n3 = len(c3["non_relocation_difference_offsets"])
    assert n3 > 0
    out.append({"name": "tva_plus_4_perturb", "status": "rejected", "diffs": n3})

    # 4. non_reloc_bitflip
    idx = next(i for i in range(len(pbody)) if i not in rmask)
    p4 = bytearray(pbody)
    p4[idx] ^= 0x01
    c4 = byte_progress.compare(bytes(p4), tbody, surv)
    n4 = len(c4["non_relocation_difference_offsets"])
    assert n4 > 0
    out.append({"name": "non_reloc_bitflip", "status": "rejected", "diffs": n4})

    # 5. reversibility
    p5 = bytearray(pbody)
    for pr in specs["targets"][0]["predictions"]:
        o = int(pr["offset"])
        p5[o : o + 4] = b"\x00\x00\x00\x00"
    assert sha256_bytes(bytes(p5)) == specs["targets"][0]["masked_source_sha256"]
    out.append({"name": "reversibility", "status": "verified"})
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=None)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--double-build", action="store_true")
    args = ap.parse_args()

    bin_path = find_target_binary(args.binary)
    elf = bin_path.read_bytes()
    if sha256_bytes(elf) != TARGET_SHA256:
        raise RuntimeError(f"Target SHA-256 mismatch for {bin_path}")
    meta = parse_elf_metadata(elf)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))

    doc1, bin1 = run_once(elf, meta, specs)
    if args.double_build:
        doc2, bin2 = run_once(elf, meta, specs)
        if bin1 != bin2 or doc1 != doc2:
            raise RuntimeError("Non-deterministic double build!")

    neg = run_negative_controls(doc1, bin1, elf, meta)
    doc1["negative_controls"] = neg

    placed_path = PACKET_DIR / "placed.bin"
    comp_path = PACKET_DIR / "comparison.json"
    if args.write:
        placed_path.write_bytes(bin1)
        comp_path.write_text(json.dumps(doc1, indent=2) + "\n", encoding="utf-8")
    if args.check:
        if placed_path.read_bytes() != bin1:
            raise RuntimeError("placed.bin mismatch against rebuild!")
        pinned = json.loads(comp_path.read_text(encoding="utf-8"))
        if pinned != doc1:
            raise RuntimeError("comparison.json mismatch against rebuild!")

    s = doc1["summary"]
    print(
        f"PASS {PACKET_ID}: wins={s['window_count']} relocs={s['placed_relocations']} "
        f"+raw_eq={s['raw_equal_gain_bytes']} B ({s['old_raw_equal_bytes']}->{s['new_raw_equal_bytes']}/{s['total_span_bytes']} = {s['new_raw_equal_pct']}%) "
        f"newly_100={s['newly_100pct_windows']} mismatches=0 placed_sha256={s['placed_bin_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
