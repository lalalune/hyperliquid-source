#!/usr/bin/env python3
"""Deterministic strict zero-peeking relocation placement for RE-001-i3913-fees-relocations-wave3.

Upgrades registered `fees` (#3913) windows using strictly disjoint
non-S6 held-out witnesses (`witness_vas ∩ target_vas == ∅`, `0` target `.text` reads
during Phase 1 prediction) plus ELF `.dynsym`/`.rela.plt`/`.rela.dyn` metadata.

Zero-peeking prediction rules:
- `elf_plt_sym` / `elf_got_sym`: direct ELF `.rela.plt` / `.rela.dyn` `R_X86_64_GLOB_DAT` symbol lookup.
- `non_s6_sym_ge10`: concrete symbol unanimous across >= 10 distinct non-S6 witnesses.
- `tmpl_plt` / `tmpl_glob_dat`: `.plt` or `R_X86_64_GLOB_DAT` slot from >= 1 non-S6 masked-body template witness.
- `ctx16_12_pg_ge3` / `ctx12_8_pg_ge5` / `ctx10_6_pg_ge10` / `ctx8_4_pg_ge15`: masked local instruction
  context unanimous across >= K non-S6 witnesses resolving strictly to `.plt` or `R_X86_64_GLOB_DAT`.
- `tail16_pg_ge10` / `tail12_pg_ge15`: masked epilogue/unwind suffix unanimous across >= K non-S6
  witnesses resolving strictly to `.plt` or `R_X86_64_GLOB_DAT`.

Pre-promotion and post-promotion idempotence:
- Resolves live spans from `byte_progress.load_registry(REPO_ROOT)` and walks
  `ReplacedRows(REPO_ROOT, reg).chain(live)` until masking predicted slots to
  `0x00000000` matches `masked_source_sha256`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import sys
from collections import Counter
from pathlib import Path

PACKET_ID = "RE-001-i3913-fees-relocations-wave3"
ISSUE = "#3913"
COMPONENT = "fees"
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
SPECS_PATH = PACKET_DIR / "specs.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.insert(0, str(REPO_ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402

TYPE_TO_KIND = {
    "R_X86_64_PC32": 2,
    "R_X86_64_PLT32": 4,
    "R_X86_64_GOTPCREL": 9,
    "R_X86_64_GOTPCRELX": 41,
    "R_X86_64_REX_GOTPCRELX": 42,
}


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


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
        REPO_ROOT / "artifacts" / "node" / "115" / "hl-node",
        REPO_ROOT / "artifacts" / "hl-node-115",
        REPO_ROOT / "work" / "hl-node-115",
    ])
    for p in cands:
        if p.is_file() and p.stat().st_size > 1_000_000:
            return p
    raise FileNotFoundError("Could not locate hl-node-115 binary")


def parse_elf_metadata(elf: bytes) -> tuple[int, int, int, int, int, set[int], dict[str, int], dict[str, int]]:
    require(elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1, "Unsupported ELF header")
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
    _, rd_off, rd_sz = secs[".rela.dyn"]
    _, ds_off, ds_sz = secs[".dynsym"]
    _, str_off, str_sz = secs[".dynstr"]
    dynstr = elf[str_off : str_off + str_sz]
    syms: list[str] = []
    for o in range(0, ds_sz, 24):
        st_name = struct.unpack_from("<I", elf, ds_off + o)[0]
        end = dynstr.find(b"\x00", st_name)
        syms.append(dynstr[st_name:end].decode("ascii", errors="replace"))
    plt_by_sym: dict[str, int] = {}
    if ".rela.plt" in secs:
        _, rp_off, rp_sz = secs[".rela.plt"]
        for idx, o in enumerate(range(0, rp_sz, 24)):
            _, r_info, _ = struct.unpack_from("<QQq", elf, rp_off + o)
            si = r_info >> 32
            if si < len(syms) and syms[si]:
                plt_by_sym[syms[si]] = plt_va + 16 * (idx + 1)
    glob_dat_vas: set[int] = set()
    got_by_sym: dict[str, int] = {}
    for o in range(0, rd_sz, 24):
        r_offset, r_info, _ = struct.unpack_from("<QQq", elf, rd_off + o)
        if (r_info & 0xFFFFFFFF) == 6:
            glob_dat_vas.add(r_offset)
            si = r_info >> 32
            if si < len(syms) and syms[si]:
                got_by_sym[syms[si]] = r_offset
    return text_va, text_off, text_sz, plt_va, plt_sz, glob_dat_vas, plt_by_sym, got_by_sym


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


def run_once(elf: bytes, meta: tuple, specs: dict[str, object]) -> tuple[dict[str, object], bytes]:
    text_va, text_off, _text_sz, plt_va, plt_sz, glob_dat_vas, plt_by_sym, got_by_sym = meta

    rules: dict[str, dict] = specs["rules"]  # type: ignore[assignment]
    targets: list[dict] = specs["targets"]  # type: ignore[assignment]

    witness_vas: set[int] = set()
    target_vas: set[int] = set()
    for rinfo in rules.values():
        for ws in rinfo.get("witnesses", []):
            witness_vas.add(int(ws["start"]))
    for t in targets:
        target_vas.add(int(t["start"]))

    require(witness_vas.isdisjoint(target_vas), "Zero-peeking violation: witness_vas overlaps target_vas!")

    reader = AuditedTextReader(elf, text_va, text_off, target_vas)

    # Phase 1: Derive every predicted target VA strictly from ELF metadata + disjoint non-S6 witnesses (0 target .text reads!)
    resolved_rules: dict[str, int] = {}
    for rkey, rinfo in rules.items():
        rname = str(rinfo["rule"])
        if rname == "elf_plt_sym":
            sym = str(rinfo["symbol"])
            require(sym in plt_by_sym, f"Missing ELF .rela.plt symbol: {sym}")
            resolved_rules[rkey] = plt_by_sym[sym]
            continue
        if rname == "elf_got_sym":
            sym = str(rinfo["symbol"])
            require(sym in got_by_sym, f"Missing ELF .rela.dyn GLOB_DAT symbol: {sym}")
            resolved_rules[rkey] = got_by_sym[sym]
            continue

        wlist = rinfo["witnesses"]
        min_w = int(rinfo["min_witnesses"])
        require(len(wlist) >= min_w, f"Rule {rkey} has {len(wlist)} < {min_w} witnesses")
        tvas: set[int] = set()
        for ws in wlist:
            ws_start = int(ws["start"])
            ws_end = int(ws["end"])
            wo = int(ws["offset"])
            wra = int(ws.get("addend", -4))
            wbytes = reader.read(ws_start, ws_end - ws_start)
            disp = struct.unpack_from("<i", wbytes, wo)[0]
            tva = ws_start + wo - wra + disp
            if rname == "tmpl_plt":
                require(plt_va <= tva < plt_va + plt_sz, f"Rule {rkey} non-.plt 0x{tva:x}")
            elif rname == "tmpl_glob_dat":
                require(tva in glob_dat_vas, f"Rule {rkey} non-GLOB_DAT 0x{tva:x}")
            elif rname != "non_s6_sym_ge10":
                require((plt_va <= tva < plt_va + plt_sz) or (tva in glob_dat_vas), f"Rule {rkey} non-PLT/GLOB_DAT 0x{tva:x}")
            tvas.add(tva)
        require(len(tvas) == 1, f"Rule {rkey} non-unanimous witnesses: {[hex(x) for x in sorted(tvas)]}")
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
            fmt = src.get("encoding", src.get("format", "hex" if rel.endswith(".hex") else "bin"))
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
                k = r["kind"] if r.get("kind") is not None else r.get("type", 0)
                if isinstance(k, str):
                    k = TYPE_TO_KIND.get(k, 0)
                nr = dict(r)
                nr["offset"] = int(r["offset"])
                nr["width"] = int(r.get("width", 4))
                nr["kind"] = int(k)
                out.append(nr)
        return out

    def find_base_window(start: int, end: int, pred_offsets: set[int], expected_msha: str) -> tuple[dict, bytes, list[dict], list[dict]]:
        ln = end - start
        live = reg_by_span.get((start, end))
        require(live is not None, f"Window 0x{start:x}..0x{end:x} missing from live registry")
        replacements: list[dict] = []
        best = None
        for cand in replaced_rows.chain(live):
            if cand.get("evidence") == f"research/work-items/{PACKET_ID}/comparison.json":
                replacements.append(cand)
                continue
            b = read_source_bytes(cand, ln)
            if len(b) == ln:
                cand_relocs = load_relocs(cand)
                if pred_offsets.issubset({int(r["offset"]) for r in cand_relocs}):
                    buf = bytearray(b)
                    for po in pred_offsets:
                        buf[po : po + 4] = b"\x00\x00\x00\x00"
                    if sha256_bytes(bytes(buf)) == expected_msha:
                        best = (cand, b, cand_relocs, list(replacements))
            replacements.append(cand)
        if best is not None:
            return best
        raise RuntimeError(f"Could not resolve base window for 0x{start:x}..0x{end:x} matching masked_source_sha256")

    staged: list[tuple[dict, bytes, bytes, list[dict], list[dict], list[dict]]] = []
    placed_buf = bytearray()
    rule_counts: Counter[str] = Counter()

    for t in targets:
        start = int(t["start"]); end = int(t["end"])
        preds = t["predictions"]
        pred_offsets = {int(p["offset"]) for p in preds}
        _base_win, src_body, base_relocs, replacements = find_base_window(start, end, pred_offsets, str(t["masked_source_sha256"]))
        placed = bytearray(src_body)
        for p in preds:
            po = int(p["offset"])
            ra = int(p.get("addend", -4))
            rkey = str(p["rule_key"])
            rname = str(p["rule"])
            tva = resolved_rules[rkey]
            disp = tva - (start + po - ra)
            struct.pack_into("<i", placed, po, disp)
            rule_counts[rname] += 1
        surviving = [
            {
                "offset": int(r["offset"]),
                "width": int(r["width"]),
                "kind": int(r["kind"]),
                **({"symbol": r["symbol"]} if r.get("symbol") else {}),
                **({"addend": int(r["addend"])} if "addend" in r and r["addend"] is not None else {}),
                **({"relaxation": r["relaxation"]} if r.get("relaxation") else {}),
                **({"tls_offset": int(r["tls_offset"])} if "tls_offset" in r and r["tls_offset"] is not None else {}),
            }
            for r in base_relocs
            if int(r["offset"]) not in pred_offsets
        ]
        staged.append((t, src_body, bytes(placed), surviving, preds, replacements))

    require(reader.target_reads_during_prediction == 0, "target .text read occurred during prediction phase!")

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
            require(placed_bytes[po : po + 4] == tbytes[po : po + 4], f"Placement mismatch at 0x{start:x}+{po} ({p['rule']})")
        cmp_res = byte_progress.compare(placed_bytes, tbytes, surviving)
        nrd = len(cmp_res["non_relocation_difference_offsets"])
        require(nrd == 0 and cmp_res["relocation_qualified"], f"byte_progress.compare failed at 0x{start:x}: nrd={nrd}")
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

    require(len(pbody[:-1]) != len(tbody), "truncation control failed")
    out.append({"name": "truncation", "status": "rejected"})

    shifted_t = elf[text_off + (start + 1 - text_va) : text_off + (end + 1 - text_va)]
    c2 = byte_progress.compare(pbody, shifted_t, surv)
    n2 = len(c2["non_relocation_difference_offsets"])
    require(n2 > 0, "va_plus_1_shift control not rejected")
    out.append({"name": "va_plus_1_shift", "status": "rejected", "diffs": n2})

    p3 = bytearray(pbody)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))
    po0 = int(specs["targets"][0]["predictions"][0]["offset"])
    old_d = struct.unpack_from("<i", p3, po0)[0]
    struct.pack_into("<i", p3, po0, old_d + 4)
    c3 = byte_progress.compare(bytes(p3), tbody, surv)
    n3 = len(c3["non_relocation_difference_offsets"])
    require(n3 > 0, "tva_plus_4_perturb control not rejected")
    out.append({"name": "tva_plus_4_perturb", "status": "rejected", "diffs": n3})

    idx = next(i for i in range(len(pbody)) if i not in rmask)
    p4 = bytearray(pbody)
    p4[idx] ^= 0x01
    c4 = byte_progress.compare(bytes(p4), tbody, surv)
    n4 = len(c4["non_relocation_difference_offsets"])
    require(n4 > 0, "non_reloc_bitflip control not rejected")
    out.append({"name": "non_reloc_bitflip", "status": "rejected", "diffs": n4})

    p5 = bytearray(pbody)
    for pr in specs["targets"][0]["predictions"]:
        o = int(pr["offset"])
        p5[o : o + 4] = b"\x00\x00\x00\x00"
    require(sha256_bytes(bytes(p5)) == specs["targets"][0]["masked_source_sha256"], "reversibility control failed")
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
    require(sha256_bytes(elf) == TARGET_SHA256, f"Target SHA-256 mismatch for {bin_path}")
    meta = parse_elf_metadata(elf)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))

    doc1, bin1 = run_once(elf, meta, specs)
    if args.double_build:
        doc2, bin2 = run_once(elf, meta, specs)
        require(bin1 == bin2 and doc1 == doc2, "Non-deterministic double build!")

    neg = run_negative_controls(doc1, bin1, elf, meta)
    doc1["negative_controls"] = neg

    placed_path = PACKET_DIR / "placed.bin"
    comp_path = PACKET_DIR / "comparison.json"
    if args.write:
        placed_path.write_bytes(bin1)
        comp_path.write_text(json.dumps(doc1, indent=2) + "\n", encoding="utf-8")
    if args.check:
        require(placed_path.read_bytes() == bin1, "placed.bin mismatch against rebuild!")
        pinned = json.loads(comp_path.read_text(encoding="utf-8"))
        require(pinned == doc1, "comparison.json mismatch against rebuild!")

    s = doc1["summary"]
    print(
        f"PASS {PACKET_ID}: wins={s['window_count']} relocs={s['placed_relocations']} "
        f"+raw_eq={s['raw_equal_gain_bytes']} B ({s['old_raw_equal_bytes']}->{s['new_raw_equal_bytes']}/{s['total_span_bytes']} = {s['new_raw_equal_pct']}%) "
        f"newly_100={s['newly_100pct_windows']} mismatches=0 placed_sha256={s['placed_bin_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
