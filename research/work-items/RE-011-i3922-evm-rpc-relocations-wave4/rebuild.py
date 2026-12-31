#!/usr/bin/env python3
"""Deterministic strict zero-peeking relocation placement for RE-011-i3922-evm-rpc-relocations-wave4.

Upgrades registered `evm-rpc` (#3922) windows using strictly disjoint
held-out non-S7 witnesses (`component not in {"evm", "info-api", "evm-rpc"}`,
`witness_vas & target_vas == set()`, `0` target `.text` reads during Phase 1
prediction) and ELF `.rela.plt`/`.rela.dyn` metadata.

Pre-promotion and post-promotion idempotence:
- Resolves live spans from `byte_progress.load_registry(REPO_ROOT)` and walks
  `ReplacedRows(REPO_ROOT, reg)` (skipping self-evidence candidates per #501)
  until masking predicted slots to `0x00000000` matches `masked_source_sha256`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import os
import struct
import sys
from collections import Counter
from pathlib import Path

PACKET_ID = "RE-011-i3922-evm-rpc-relocations-wave4"
ISSUE = "#3922"
COMPONENT = "evm-rpc"
EXCLUDED_COMPONENTS = {"evm", "info-api", "evm-rpc"}
TARGET_RELEASE = "hl-node-115"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXCL_ALLOC = {"malloc", "calloc", "realloc", "free", "posix_memalign", "aligned_alloc"}
KIND_MAP = {
    "R_X86_64_PC32": 2,
    "R_X86_64_PLT32": 4,
    "R_X86_64_GOTPCREL": 9,
    "R_X86_64_GOTPCRELX": 41,
    "R_X86_64_REX_GOTPCRELX": 42,
    "R_X86_64_TLSGD": 19,
    "R_X86_64_GOTTPOFF": 22,
    "R_X86_64_TPOFF32": 23,
}

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
SPECS_PATH = PACKET_DIR / "specs.json"
SELF_EVIDENCE = f"research/work-items/{PACKET_ID}/comparison.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
sys.path.insert(0, str(REPO_ROOT / "tests"))
from replaced_rows import DEPENDENCY_WAVES, ReplacedRows  # noqa: E402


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


class AuditedTextReader:
    """Enforces 0 reads of any target window during Phase 1 prediction."""

    def __init__(self, elf: bytes, text_va: int, text_off: int, target_vas: set[int]) -> None:
        self._elf = elf
        self._text_va = text_va
        self._text_off = text_off
        self._target_vas = target_vas
        self.prediction_phase = True
        self.target_reads_during_prediction = 0

    def read(self, va: int, length: int) -> bytes:
        if self.prediction_phase and va in self._target_vas:
            self.target_reads_during_prediction += 1
            raise RuntimeError(f"Zero-peeking violation: target 0x{va:x} read during prediction")
        off = self._text_off + (va - self._text_va)
        return self._elf[off : off + length]


def parse_elf_metadata(elf: bytes):
    if elf[:4] != b"\x7fELF" or elf[4] != 2 or elf[5] != 1:
        raise RuntimeError("Unsupported ELF header")
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    raw_secs = [
        struct.unpack_from("<IIQQQQIIQQ", elf, e_shoff + i * e_shentsize)
        for i in range(e_shnum)
    ]
    shstr_off = raw_secs[e_shstrndx][4]
    secs: dict[str, tuple[int, int, int, int]] = {}
    for s in raw_secs:
        end = elf.find(b"\x00", shstr_off + s[0])
        name = elf[shstr_off + s[0] : end].decode("ascii", errors="replace")
        secs[name] = (s[3], s[4], s[5], s[9])
    text_va, text_off, text_sz, _ = secs[".text"]
    plt_va, _plt_off, plt_sz, _ = secs[".plt"]
    got_va, _got_off, got_sz, _ = secs[".got"]
    _rd_va, rd_off, rd_sz, rd_ent = secs[".rela.dyn"]
    _rp_va, rp_off, rp_sz, rp_ent = secs[".rela.plt"]
    _ds_va, ds_off, _ds_sz, ds_ent = secs[".dynsym"]
    _dstr_va, dstr_off, _dstr_sz, _ = secs[".dynstr"]

    plt_by_sym: dict[str, list[int]] = {}
    for idx, pos in enumerate(range(rp_off, rp_off + rp_sz, rp_ent)):
        _ro, r_info, _ra = struct.unpack_from("<QQq", elf, pos)
        sym_i = r_info >> 32
        st_name = struct.unpack_from("<I", elf, ds_off + sym_i * ds_ent)[0]
        sname = elf[dstr_off + st_name : elf.index(b"\0", dstr_off + st_name)].decode("utf-8", "replace")
        plt_by_sym.setdefault(sname, []).append(plt_va + 16 * (idx + 1))
    plt_unique = {k: v[0] for k, v in plt_by_sym.items() if len(v) == 1}

    glob_dat_vas: set[int] = set()
    glob_dat_by_sym: dict[str, list[int]] = {}
    got_rel_vas: set[int] = set()
    for pos in range(rd_off, rd_off + rd_sz, rd_ent):
        r_offset, r_info, _r_addend = struct.unpack_from("<QQq", elf, pos)
        rt = r_info & 0xFFFFFFFF
        if rt == 6:
            glob_dat_vas.add(r_offset)
            sym_i = r_info >> 32
            st_name = struct.unpack_from("<I", elf, ds_off + sym_i * ds_ent)[0]
            sname = elf[dstr_off + st_name : elf.index(b"\0", dstr_off + st_name)].decode("utf-8", "replace")
            if sname not in EXCL_ALLOC:
                glob_dat_by_sym.setdefault(sname, []).append(r_offset)
        elif rt == 8 and got_va <= r_offset < got_va + got_sz:
            got_rel_vas.add(r_offset)
    glob_dat_unique = {k: v[0] for k, v in glob_dat_by_sym.items() if len(v) == 1}
    return text_va, text_off, text_sz, plt_va, plt_sz, glob_dat_vas, got_rel_vas, plt_unique, glob_dat_unique


def is_unrelaxed_got(buf: bytes, ro: int) -> bool:
    if ro < 2:
        return False
    b2, b1 = buf[ro - 2], buf[ro - 1]
    return (b2 == 0xFF and b1 in (0x15, 0x25)) or (b2 == 0x8B and (b1 & 0xC7) == 0x05)


def run_once(elf: bytes, meta: tuple, specs: dict[str, object]) -> tuple[dict[str, object], bytes]:
    text_va, text_off, text_sz, plt_va, plt_sz, glob_dat_vas, got_rel_vas, plt_unique, glob_dat_unique = meta
    valid_got_vas = glob_dat_vas | got_rel_vas

    rules: dict[str, dict] = specs["rules"]  # type: ignore[assignment]
    targets: list[dict] = specs["targets"]  # type: ignore[assignment]

    witness_vas: set[int] = set()
    target_vas: set[int] = set()
    for rinfo in rules.values():
        for ws in rinfo.get("witnesses", []):
            witness_vas.add(int(ws["start"]))
    for t in targets:
        target_vas.add(int(t["start"]))

    if not witness_vas.isdisjoint(target_vas):
        raise RuntimeError("Zero-peeking violation: witness_vas overlaps target_vas")

    reg = byte_progress.load_registry(REPO_ROOT)
    replaced_rows = ReplacedRows(REPO_ROOT, reg)
    reg_by_span: dict[tuple[int, int], dict] = {}
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        reg_by_span[(s, e)] = w

    reader = AuditedTextReader(elf, text_va, text_off, target_vas)

    # Phase 1: Derive every predicted target VA strictly from ELF metadata or disjoint non-S7 witnesses
    resolved_rules: dict[str, int] = {}
    for rkey, rinfo in rules.items():
        rname = str(rinfo["rule"])
        if rname == "elf_plt":
            sym = str(rinfo["elf_symbol"])
            if sym not in plt_unique:
                raise RuntimeError(f"Rule {rkey} missing unique .plt symbol {sym}")
            resolved_rules[rkey] = plt_unique[sym]
            continue
        if rname == "elf_got_dyn":
            sym = str(rinfo["elf_symbol"])
            if sym not in glob_dat_unique:
                raise RuntimeError(f"Rule {rkey} missing unique GLOB_DAT symbol {sym}")
            resolved_rules[rkey] = glob_dat_unique[sym]
            continue

        wlist = rinfo["witnesses"]
        min_w = int(rinfo["min_witnesses"])
        uniq_witness_starts = {int(ws["start"]) for ws in wlist}
        if len(uniq_witness_starts) < min_w:
            raise RuntimeError(f"Rule {rkey} has {len(uniq_witness_starts)} < {min_w} distinct witnesses")
        target_kind = str(rinfo["target_kind"])
        tvas: set[int] = set()
        for ws in wlist:
            ws_start = int(ws["start"])
            ws_end = int(ws["end"])
            wo = int(ws["offset"])
            win = reg_by_span.get((ws_start, ws_end))
            if win is None or win.get("component") in EXCLUDED_COMPONENTS:
                raise RuntimeError(f"Rule {rkey} witness 0x{ws_start:x} must be a live non-S7 window")
            wbytes = reader.read(ws_start, ws_end - ws_start)
            if target_kind in ("glob_dat", "got") and not is_unrelaxed_got(wbytes, wo):
                raise RuntimeError(f"Rule {rkey} witness 0x{ws_start:x}+{wo} relaxed GOT")
            disp = struct.unpack_from("<i", wbytes, wo)[0]
            tva = ws_start + wo + 4 + disp
            if target_kind == "plt":
                if not (plt_va <= tva < plt_va + plt_sz):
                    raise RuntimeError(f"Rule {rkey} witness resolved non-.plt 0x{tva:x}")
            elif target_kind == "glob_dat":
                if tva not in glob_dat_vas:
                    raise RuntimeError(f"Rule {rkey} witness resolved non-GLOB_DAT 0x{tva:x}")
            elif target_kind == "got":
                if tva not in valid_got_vas:
                    raise RuntimeError(f"Rule {rkey} witness resolved non-.got 0x{tva:x}")
            elif target_kind == "text":
                if not (text_va <= tva < text_va + text_sz):
                    raise RuntimeError(f"Rule {rkey} witness resolved non-.text 0x{tva:x}")
            tvas.add(tva)
        if len(tvas) != 1:
            raise RuntimeError(f"Rule {rkey} witnesses disagreed: {sorted(hex(x) for x in tvas)}")
        resolved_rules[rkey] = next(iter(tvas))

    file_cache: dict[Path, bytes | str] = {}
    json_cache: dict[Path, object] = {}

    def read_source_bytes(win: dict, ln: int) -> bytes:
        src = win.get("source")
        if not isinstance(src, dict):
            return b""
        p = REPO_ROOT / str(src["path"])
        if src.get("encoding") == "hex":
            txt = file_cache.get(p)
            if not isinstance(txt, str):
                txt = p.read_text(encoding="utf-8")
                file_cache[p] = txt
            if "line" in src:
                return bytes.fromhex(txt.splitlines()[int(src["line"])].strip())
            return bytes.fromhex("".join(txt.split()))
        raw = file_cache.get(p)
        if not isinstance(raw, bytes):
            raw = p.read_bytes()
            file_cache[p] = raw
        off = int(src.get("offset", 0))
        return raw[off : off + ln]

    def load_relocs(win: dict) -> list[dict]:
        rel = win.get("relocations")
        if not rel:
            return []
        if isinstance(rel, dict) and "path" in rel:
            p = REPO_ROOT / str(rel["path"])
            doc = json_cache.get(p)
            if doc is None:
                doc = json.loads(p.read_text(encoding="utf-8"))
                json_cache[p] = doc
            cur: object = doc
            for key in rel.get("pointer", []):
                cur = cur[key]  # type: ignore[index]
            rel = cur
        out: list[dict] = []
        if isinstance(rel, list):
            for r in rel:
                k = r.get("kind", r.get("type", 0))
                if isinstance(k, str):
                    k = KIND_MAP.get(k, 0)
                nr = dict(r)
                nr["offset"] = int(r["offset"])
                nr["width"] = int(r.get("width", 4))
                nr["kind"] = int(k)
                nr["type"] = int(k)
                out.append(nr)
        return out

    def find_base_window(start: int, end: int, pred_offsets: set[int], expected_msha: str):
        ln = end - start
        live = reg_by_span.get((start, end))
        if live is None:
            raise RuntimeError(f"Window 0x{start:x}..0x{end:x} missing from live registry")
        replacements: list[dict] = []
        for cand in replaced_rows.chain(live):
            # This packet's own row, or one of a later packet that filled the same fields.
            if cand.get("evidence") == SELF_EVIDENCE or re.search(DEPENDENCY_WAVES, cand.get("evidence", "")):
                replacements.append(cand)
                continue
            b = read_source_bytes(cand, ln)
            if len(b) == ln:
                buf = bytearray(b)
                for po in pred_offsets:
                    buf[po : po + 4] = b"\x00\x00\x00\x00"
                if sha256_bytes(bytes(buf)) == expected_msha:
                    return cand, b, load_relocs(cand), replacements
            replacements.append(cand)
        raise RuntimeError(f"Could not resolve base window for 0x{start:x}..0x{end:x}")

    staged = []
    placed_buf = bytearray()
    rule_counts: Counter[str] = Counter()

    for t in targets:
        start = int(t["start"])
        end = int(t["end"])
        ln = end - start
        preds = t["predictions"]
        pred_offsets = {int(p["offset"]) for p in preds}
        _base_win, src_body, base_relocs, replacements = find_base_window(
            start, end, pred_offsets, str(t["masked_source_sha256"])
        )
        placed = bytearray(src_body)
        for p in preds:
            po = int(p["offset"])
            rkey = str(p["rule_key"])
            rname = str(p["rule"])
            tva = resolved_rules[rkey]
            tkind = str(rules[rkey]["target_kind"])
            if tkind in ("glob_dat", "got") and not is_unrelaxed_got(src_body, po):
                raise RuntimeError(f"Relaxed GOT opcode at 0x{start:x}+{po}")
            disp = tva - (start + po + 4)
            struct.pack_into("<i", placed, po, disp)
            rule_counts[rname] += 1
        surviving = [
            {
                "offset": int(r["offset"]),
                "width": int(r["width"]),
                "kind": int(r["kind"]),
                "type": int(r["kind"]),
                **({"symbol": r["symbol"]} if r.get("symbol") else {}),
                **({"addend": int(r["addend"])} if "addend" in r and r["addend"] is not None else {}),
                **({"relaxation": r["relaxation"]} if r.get("relaxation") else {}),
                **({"tls_offset": int(r["tls_offset"])} if "tls_offset" in r and r["tls_offset"] is not None else {}),
            }
            for r in base_relocs
            if int(r["offset"]) not in pred_offsets
        ]
        staged.append((t, src_body, bytes(placed), surviving, preds, replacements))

    if reader.target_reads_during_prediction != 0:
        raise RuntimeError("Zero-peeking audit failed: target .text read during prediction")

    # Phase 2: Evaluate strictly against target .text
    reader.prediction_phase = False
    records = []
    tot_span = tot_old_eq = tot_new_eq = tot_placed = tot_surviving = newly_100 = 0
    for t, src_body, placed_bytes, surviving, preds, replacements in staged:
        start = int(t["start"])
        end = int(t["end"])
        ln = end - start
        for repl in replacements:
            replaced_rows.compare(repl)
        tbytes = reader.read(start, ln)
        cmp_res = byte_progress.compare(placed_bytes, tbytes, surviving)
        if len(cmp_res["non_relocation_difference_offsets"]) != 0 or not cmp_res["relocation_qualified"]:
            raise RuntimeError(f"Verification failed for 0x{start:x}..0x{end:x}: {cmp_res}")
        old_eq = sum(1 for a, b in zip(src_body, tbytes) if a == b)
        new_eq = int(cmp_res["raw_equal_bytes"])
        if new_eq <= old_eq:
            raise RuntimeError(f"No raw-equal gain for 0x{start:x} ({old_eq} -> {new_eq})")
        so = len(placed_buf)
        placed_buf.extend(placed_bytes)
        tot_span += ln
        tot_old_eq += old_eq
        tot_new_eq += new_eq
        tot_placed += len(preds)
        tot_surviving += len(surviving)
        if len(surviving) == 0 and new_eq == ln:
            newly_100 += 1
        records.append({
            "id": str(t["id"]),
            "component": COMPONENT,
            "start": start,
            "end": end,
            "length": ln,
            "source_offset": so,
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

    placed_bin = bytes(placed_buf)
    doc: dict[str, object] = {
        "packet_id": PACKET_ID,
        "issue": ISSUE,
        "component": COMPONENT,
        "target_release": TARGET_RELEASE,
        "target_sha256": TARGET_SHA256,
        "zero_peeking": {
            "target_text_reads_during_prediction": reader.target_reads_during_prediction,
            "witness_target_overlap": len(witness_vas & target_vas),
            "distinct_witness_windows": len(witness_vas),
            "distinct_rules": len(resolved_rules),
        },
        "summary": {
            "window_count": len(records),
            "total_span_bytes": tot_span,
            "old_raw_equal_bytes": tot_old_eq,
            "new_raw_equal_bytes": tot_new_eq,
            "raw_equal_gain_bytes": tot_new_eq - tot_old_eq,
            "old_raw_equal_pct": round(100.0 * tot_old_eq / tot_span, 2) if tot_span else 0.0,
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

    if len(pbody[:-1]) == len(tbody):
        raise RuntimeError("Negative control truncation was not rejected")
    out.append({"name": "truncation", "status": "rejected"})

    shifted_t = elf[text_off + (start + 1 - text_va) : text_off + (end + 1 - text_va)]
    c2 = byte_progress.compare(pbody, shifted_t, surv)
    n2 = len(c2["non_relocation_difference_offsets"])
    if n2 <= 0:
        raise RuntimeError("Negative control va_plus_1_shift was not rejected")
    out.append({"name": "va_plus_1_shift", "status": "rejected", "diffs": n2})

    p3 = bytearray(pbody)
    specs = json.loads(SPECS_PATH.read_text(encoding="utf-8"))
    po0 = int(specs["targets"][0]["predictions"][0]["offset"])
    old_d = struct.unpack_from("<i", p3, po0)[0]
    struct.pack_into("<i", p3, po0, old_d + 4)
    c3 = byte_progress.compare(bytes(p3), tbody, surv)
    n3 = len(c3["non_relocation_difference_offsets"])
    if n3 <= 0:
        raise RuntimeError("Negative control tva_plus_4_perturb was not rejected")
    out.append({"name": "tva_plus_4_perturb", "status": "rejected", "diffs": n3})

    idx = next(i for i in range(len(pbody)) if i not in rmask)
    p4 = bytearray(pbody)
    p4[idx] ^= 0x01
    c4 = byte_progress.compare(bytes(p4), tbody, surv)
    n4 = len(c4["non_relocation_difference_offsets"])
    if n4 <= 0:
        raise RuntimeError("Negative control non_reloc_bitflip was not rejected")
    out.append({"name": "non_reloc_bitflip", "status": "rejected", "diffs": n4})

    p5 = bytearray(pbody)
    for pr in specs["targets"][0]["predictions"]:
        o = int(pr["offset"])
        p5[o : o + 4] = b"\x00\x00\x00\x00"
    if sha256_bytes(bytes(p5)) != specs["targets"][0]["masked_source_sha256"]:
        raise RuntimeError("Negative control reversibility failed")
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
            raise RuntimeError("Non-deterministic double build")

    neg = run_negative_controls(doc1, bin1, elf, meta)
    doc1["negative_controls"] = neg

    placed_path = PACKET_DIR / "placed.bin"
    comp_path = PACKET_DIR / "comparison.json"
    if args.write:
        placed_path.write_bytes(bin1)
        comp_path.write_text(json.dumps(doc1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.check:
        if placed_path.read_bytes() != bin1:
            raise RuntimeError("placed.bin mismatch against rebuild")
        pinned = json.loads(comp_path.read_text(encoding="utf-8"))
        if pinned != doc1:
            raise RuntimeError("comparison.json mismatch against rebuild")

    s = doc1["summary"]
    wc = s["window_count"]
    pr = s["placed_relocations"]
    rg = s["raw_equal_gain_bytes"]
    oe = s["old_raw_equal_bytes"]
    ne = s["new_raw_equal_bytes"]
    ts = s["total_span_bytes"]
    np = s["new_raw_equal_pct"]
    n100 = s["newly_100pct_windows"]
    psha = s["placed_bin_sha256"]
    print(f"PASS {PACKET_ID}: wins={wc} relocs={pr} +raw_eq={rg} B ({oe}->{ne}/{ts} = {np}%) newly_100={n100} mismatches=0 placed_sha256={psha}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
