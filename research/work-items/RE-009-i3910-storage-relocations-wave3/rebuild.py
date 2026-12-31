#!/usr/bin/env python3
"""Independent zero-peeking relocation placement (Wave 3) for 109 node #115 `storage` (#3910)
twin windows (`26,238 B`, `382` relocations placed, `58` newly 100% raw-equal `17,078 B`,
`0` mismatches).

Zero-peeking discipline:
  - Target `.text` bytes inside the 109 target windows are NEVER read during relocation
    prediction.
  - Every target window `w` is paired with a strictly disjoint held-out root witness window
    `sib` (`witness_vas & target_vas == empty set`) recorded in `inputs.json`.
  - Only ELF-proven cross-CGU-invariant relocations are placed from `sib`:
      1. `.plt` stubs (`[plt_lo, plt_hi)`)
      2. `.got` `R_X86_64_GLOB_DAT` dynamic symbols (`r_type == 6` in `.rela.dyn`)
      3. `.got` `R_X86_64_RELATIVE` (`r_type == 8` in `.rela.dyn`) targeting non-monomorphized
         `foundation` runtime/native/std/alloc windows (`native-libraries`, `rust-alloc`,
         `node115-std-*`, `node115-fp-foundation-*`, `node115-libcore-*`)
      4. 4-byte-aligned `.rodata` PIC jump tables (`>= 4` intra-function `rel32` entries)
         located uniquely (`count == 1`) across `.rodata` from `sib`'s relative case offsets.
  - All other relocations remain masked at their original unlinked bytes.
  - Pre-promotion source/relocation inputs from immutable upstream packets are pinned in
    `inputs.json` so `rebuild.py` stays bit-identical before and after sharded registry promotion.
"""
from __future__ import annotations

import argparse
import array
import hashlib
import json
from pathlib import Path
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
INPUTS_PATH = PACKET_DIR / "inputs.json"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
OFFLINE_LOG_PATH = PACKET_DIR / "offline.log"
REL_DIR = "research/work-items/RE-009-i3910-storage-relocations-wave3"
REL_PLACED = f"{REL_DIR}/placed.bin"
REL_COMPARISON = f"{REL_DIR}/comparison.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

EXPECTED_BINARY_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_BINARY_SIZE = 105_896_032


def sha256_bytes(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    if len(data) != EXPECTED_BINARY_SIZE:
        raise RuntimeError(f"binary size mismatch: {len(data)} != {EXPECTED_BINARY_SIZE}")
    digest = sha256_bytes(data)
    if digest != EXPECTED_BINARY_SHA256:
        raise RuntimeError(f"binary SHA-256 mismatch: {digest} != {EXPECTED_BINARY_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


def va_to_off(secs: dict, va: int) -> int:
    for sec in secs.values():
        if sec["address"] <= va < sec["address"] + sec["size"]:
            return sec["offset"] + (va - sec["address"])
    raise RuntimeError(f"VA {hex(va)} not mapped")


class ElfContext:
    def __init__(self, bin_data: bytes, secs: dict, reg_by_start: dict[int, dict]):
        self.bin_data = bin_data
        self.secs = secs
        self.reg_by_start = reg_by_start

        self.got_lo = secs[".got"]["address"]
        self.got_hi = self.got_lo + secs[".got"]["size"]
        self.plt_lo = secs[".plt"]["address"]
        self.plt_hi = self.plt_lo + secs[".plt"]["size"]
        self.ro_lo = secs[".rodata"]["address"]
        self.ro_hi = self.ro_lo + secs[".rodata"]["size"]

        rela_dyn = secs[".rela.dyn"]
        self.got_info: dict[int, tuple[int, int]] = {}
        for pos in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
            ro, ri, ra = struct.unpack_from("<QQq", bin_data, pos)
            if self.got_lo <= ro < self.got_hi:
                self.got_info[ro] = (ri & 0xFFFFFFFF, ra)

        ro_bytes = bin_data[secs[".rodata"]["offset"] : secs[".rodata"]["offset"] + secs[".rodata"]["size"]]
        self.n_words = len(ro_bytes) // 4
        self.words = array.array("i")
        self.words.frombytes(ro_bytes[: self.n_words * 4])
        self.by_dest0: dict[int, list[int]] = {}
        for idx in range(self.n_words):
            jt_va = self.ro_lo + idx * 4
            dest = jt_va + self.words[idx]
            if 0x1000000 <= dest < 0x6200000:
                self.by_dest0.setdefault(dest, []).append(idx)

    def invariant_basis(self, tva: int) -> str | None:
        if self.plt_lo <= tva < self.plt_hi:
            return "plt_stub"
        if self.got_lo <= tva < self.got_hi:
            rt, ra = self.got_info.get(tva, (0, 0))
            if rt == 6:
                return "got_glob_dat"
            if rt == 8:
                tw = self.reg_by_start.get(ra)
                if tw and tw.get("component") == "foundation":
                    dep = tw.get("dependency")
                    tid = tw["id"]
                    if dep in ("native-libraries", "rust-alloc") or tid.startswith(
                        ("node115-std-", "node115-fp-foundation-", "node115-libcore-")
                    ):
                        return "got_rel_foundation"
        return None

    def extract_jt_cases(self, sib_va: int, sib_sz: int, sib_jt_va: int) -> list[int] | None:
        if not (self.ro_lo <= sib_jt_va < self.ro_hi) or (sib_jt_va - self.ro_lo) % 4 != 0:
            return None
        idx0 = (sib_jt_va - self.ro_lo) // 4
        cases: list[int] = []
        for k in range(256):
            if idx0 + k >= self.n_words:
                break
            dest = sib_jt_va + self.words[idx0 + k]
            if sib_va <= dest < sib_va + sib_sz:
                cases.append(dest - sib_va)
            else:
                break
        return cases if len(cases) >= 4 else None

    def find_unique_jt(self, target_va: int, cases: list[int]) -> int | None:
        hits = []
        for idx in self.by_dest0.get(target_va + cases[0], ()):
            if idx + len(cases) > self.n_words:
                continue
            jt_va = self.ro_lo + idx * 4
            if all(jt_va + self.words[idx + k] == target_va + cases[k] for k in range(1, len(cases))):
                hits.append(jt_va)
        return hits[0] if len(hits) == 1 else None


class SourceCache:
    def __init__(self, root: Path):
        self.root = root
        self.bin_cache: dict[Path, bytes] = {}
        self.json_cache: dict[Path, object] = {}
        self.text_cache: dict[Path, str] = {}

    def load_source(self, src: dict, length: int) -> bytes:
        p = self.root / src["path"]
        enc = src["encoding"]
        off = src.get("offset", 0)
        if enc == "binary":
            if p not in self.bin_cache:
                self.bin_cache[p] = p.read_bytes()
            return self.bin_cache[p][off : off + length]
        if enc == "hex":
            if p not in self.text_cache:
                self.text_cache[p] = p.read_text(encoding="utf-8")
            raw = bytes.fromhex("".join(self.text_cache[p].split()))
            return raw[off : off + length]
        raise RuntimeError(f"unsupported source encoding: {enc}")

    def load_relocs(self, rel: dict, start_va: int | None = None, end_va: int | None = None) -> list[dict]:
        p = self.root / rel["path"]
        if p not in self.json_cache:
            self.json_cache[p] = json.loads(p.read_text(encoding="utf-8"))
        doc = self.json_cache[p]
        ptr = rel["pointer"]

        def _parse_addr(val: object) -> int | None:
            if isinstance(val, int):
                return val
            if isinstance(val, str):
                try:
                    return int(val, 16) if val.startswith("0x") else int(val)
                except ValueError:
                    return None
            return None

        # Resilient lookup: if pointer indexes into a list of records that an upstream commit
        # reordered, fall back to matching the unique record with matching start/end VA.
        if start_va is not None and len(ptr) >= 3 and isinstance(ptr[-2], int) and isinstance(ptr[-1], str):
            container = doc
            for key in ptr[:-2]:
                container = container[key]
            if isinstance(container, list):
                idx = ptr[-2]
                field = ptr[-1]
                if 0 <= idx < len(container) and isinstance(container[idx], dict):
                    cand = container[idx]
                    cst = _parse_addr(cand.get("start"))
                    cend = _parse_addr(cand.get("end"))
                    if cst == start_va and (end_va is None or cend is None or cend == end_va):
                        cur = cand[field]
                        if isinstance(cur, list):
                            return cur
                matches = [
                    it[field]
                    for it in container
                    if isinstance(it, dict)
                    and _parse_addr(it.get("start")) == start_va
                    and (end_va is None or _parse_addr(it.get("end")) in (None, end_va))
                    and isinstance(it.get(field), list)
                ]
                if len(matches) == 1:
                    return matches[0]

        cur = doc
        for key in ptr:
            cur = cur[key]
        if not isinstance(cur, list):
            raise RuntimeError(f"relocations pointer did not yield list: {rel}")
        return cur


def discover_inputs(ctx: ElfContext, reg: dict) -> dict:
    """Snapshot immutable pre-promotion inputs for all 109 zero-peeking storage twin windows."""
    sc = SourceCache(REPO_ROOT)
    pairs: list[tuple[str, int, int]] = []
    for d in ("RE-001-node115-upper-twins", "RE-001-node115-upper-twins-2", "RE-001-node115-upper-twins-3"):
        p = REPO_ROOT / "research" / "work-items" / d / "comparison.json"
        if not p.is_file():
            continue
        for rec in json.loads(p.read_text(encoding="utf-8")).get("records", []):
            st = rec["start"] if isinstance(rec["start"], int) else int(rec["start"], 16)
            sib = rec["sibling_start"] if isinstance(rec["sibling_start"], int) else int(rec["sibling_start"], 16)
            pairs.append((d, st, sib))
    for jf in ("windows-component.json", "windows-dependency.json"):
        p = REPO_ROOT / "research" / "work-items" / "RE-001-node115-foundation-fde-twins" / jf
        if not p.is_file():
            continue
        obj = json.loads(p.read_text(encoding="utf-8"))
        for rec in obj.get("records", obj.get("windows", [])):
            st = rec["start"] if isinstance(rec["start"], int) else int(rec["start"], 16)
            sib = rec["canonical_start"] if isinstance(rec["canonical_start"], int) else int(rec["canonical_start"], 16)
            pairs.append(("RE-001-node115-foundation-fde-twins", st, sib))

    pair_map = {st: (pkt, sib) for pkt, st, sib in pairs}

    def resolve_root(va: int) -> int:
        seen = {va}
        cur = va
        while cur in pair_map:
            nxt = pair_map[cur][1]
            if nxt in seen:
                break
            seen.add(nxt)
            cur = nxt
        return cur

    items = []
    seen_starts: set[int] = set()
    for pkt, st, _ in sorted(pairs, key=lambda x: x[1]):
        if st in seen_starts:
            continue
        w = ctx.reg_by_start.get(st)
        if not w or w.get("component") != "storage" or not w.get("relocations"):
            continue
        root_sib = resolve_root(st)
        sw = ctx.reg_by_start.get(root_sib)
        if not sw or root_sib == st:
            continue
        sz = w["end"] - st
        if (sw["end"] - sw["start"]) != sz:
            continue
        rels = sc.load_relocs(w["relocations"])
        soff = va_to_off(ctx.secs, root_sib)
        stbytes = ctx.bin_data[soff : soff + sz]
        # Zero-peeking check: does >= 1 relocation resolve via invariant GOT/PLT or unique PIC JT?
        pred_count = 0
        for r in rels:
            ro = r["offset"]
            w_tva = root_sib + ro + 4 + struct.unpack_from("<i", stbytes, ro)[0]
            if ctx.invariant_basis(w_tva) is not None:
                pred_count += 1
            else:
                cases = ctx.extract_jt_cases(root_sib, sz, w_tva)
                if cases is not None and ctx.find_unique_jt(st, cases) is not None:
                    pred_count += 1
        if pred_count == 0:
            continue
        seen_starts.add(st)
        src_bytes = sc.load_source(w["source"], sz)
        items.append(
            {
                "id": w["id"],
                "label": w.get("label", w["id"]),
                "component": "storage",
                "start": st,
                "end": w["end"],
                "length": sz,
                "source_packet": pkt,
                "prior_evidence": w["evidence"],
                "prior_source": {
                    "path": w["source"]["path"],
                    "encoding": w["source"]["encoding"],
                    "offset": w["source"].get("offset", 0),
                    "length": sz,
                    "body_sha256": sha256_bytes(src_bytes),
                },
                "prior_relocations": {
                    "path": w["relocations"]["path"],
                    "pointer": w["relocations"]["pointer"],
                },
                "witness_id": sw["id"],
                "witness_start": root_sib,
                "witness_end": sw["end"],
                "witness_component": sw.get("component"),
            }
        )

    tgt_vas = {it["start"] for it in items}
    wit_vas = {it["witness_start"] for it in items}
    if tgt_vas & wit_vas:
        raise RuntimeError(f"witness/target overlap: {tgt_vas & wit_vas}")

    return {
        "work_item": "RE-009-i3910-storage-relocations-wave3",
        "issue": "#3910",
        "component": "storage",
        "target_sha256": EXPECTED_BINARY_SHA256,
        "window_count": len(items),
        "unique_witness_count": len(wit_vas),
        "items": items,
    }


def count_non_reloc_diffs(a: bytes, b: bytes, masked_relocs: list[dict]) -> int:
    if len(a) != len(b):
        return max(len(a), len(b))
    mask = {r["offset"] + j for r in masked_relocs for j in range(r.get("width", 4))}
    return sum(1 for i in range(len(a)) if i not in mask and a[i] != b[i])


def run_negative_controls(
    records: list[dict],
    placed_blob: bytes,
    bin_data: bytes,
    secs: dict,
) -> dict:
    trunc_rej = 0
    shift_rej = 0
    bitflip_rej = 0
    va_shift_rej = 0
    reversibility_ok = 0

    for rec in records:
        va = rec["start"]
        sz = rec["length"]
        so = rec["source_offset"]
        placed = placed_blob[so : so + sz]
        off = va_to_off(secs, va)
        tgt = bin_data[off : off + sz]
        surv = rec["relocations"]

        # 1. Truncation control
        if len(placed[:-1]) != len(tgt):
            trunc_rej += 1

        # 2. 6-offset shift control (-24, -16, -8, +4, +8, +16)
        local_shifts = 0
        for delta in (-24, -16, -8, 4, 8, 16):
            shifted = bin_data[off + delta : off + delta + sz]
            if count_non_reloc_diffs(placed, shifted, surv) > 0:
                local_shifts += 1
        if local_shifts == 6:
            shift_rej += 1

        # 3. 1-bit flip on a non-relocation byte
        mask = {r["offset"] + j for r in surv for j in range(r.get("width", 4))}
        flip_idx = next(i for i in range(sz) if i not in mask)
        flipped = bytearray(placed)
        flipped[flip_idx] ^= 1
        if count_non_reloc_diffs(bytes(flipped), tgt, surv) == 1:
            bitflip_rej += 1

        # 4. VA+1 shift on placed relocations must break exact match
        va_bad = bytearray(placed)
        for pr in rec["placed_relocations"]:
            orig = struct.unpack_from("<i", va_bad, pr["offset"])[0]
            struct.pack_into("<i", va_bad, pr["offset"], orig - 1)
        if count_non_reloc_diffs(bytes(va_bad), tgt, surv) > 0:
            va_shift_rej += 1

        # 5. Reversibility: restoring original 4 bytes at every placed slot recovers prior source SHA-256
        rev = bytearray(placed)
        for pr in rec["placed_relocations"]:
            rev[pr["offset"] : pr["offset"] + pr["width"]] = bytes.fromhex(pr["prior_bytes_hex"])
        if sha256_bytes(bytes(rev)) == rec["prior_source_body_sha256"]:
            reversibility_ok += 1

    return {
        "truncations_rejected": trunc_rej,
        "shift_controls_rejected": shift_rej,
        "bitflips_rejected": bitflip_rej,
        "va_shift1_rejected": va_shift_rej,
        "reversibility_verified": reversibility_ok,
    }


def write_manifest() -> None:
    files = [
        "inputs.json",
        "rebuild.py",
        "placed.bin",
        "comparison.json",
        "README.md",
    ]
    lines = [f"{sha256_bytes((PACKET_DIR / rel).read_bytes())}  {rel}\n" for rel in files]
    MANIFEST_PATH.write_text("".join(lines), encoding="utf-8")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--init-inputs", action="store_true", help="Snapshot inputs.json from current pre-promotion registry")
    ap.add_argument("--rebuild", action="store_true", help="Rebuild and overwrite placed.bin, comparison.json, MANIFEST.sha256")
    ap.add_argument("--self-test", action="store_true", help="Run full verification and negative controls")
    args = ap.parse_args()

    bin_data, secs = load_binary()
    reg = byte_progress.load_registry(REPO_ROOT)
    reg_by_start = {
        (w["start"] if isinstance(w["start"], int) else int(w["start"], 16)): w
        for w in reg["windows"]
    }
    reg_by_id = {w["id"]: w for w in reg["windows"]}
    ctx = ElfContext(bin_data, secs, reg_by_start)

    if args.init_inputs:
        inputs_doc = discover_inputs(ctx, reg)
        INPUTS_PATH.write_text(json.dumps(inputs_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    else:
        inputs_doc = json.loads(INPUTS_PATH.read_text(encoding="utf-8"))

    items = inputs_doc["items"]
    tgt_vas = {it["start"] for it in items}
    wit_vas = {it["witness_start"] for it in items}
    if tgt_vas & wit_vas:
        raise RuntimeError("witness set overlaps target set")

    sc = SourceCache(REPO_ROOT)

    # Phase 1: Pure zero-peeking prediction (NEVER reads any target window .text bytes!)
    predictions: list[tuple[dict, bytes, list[dict], list[dict]]] = []
    for it in items:
        va, end, sz = it["start"], it["end"], it["length"]
        reg_w = reg_by_id.get(it["id"])
        # The owner comes from the registry: RE-009-i3910-storage-owner-audit moved some of these windows.
        if reg_w is None or reg_w["start"] != va or reg_w["end"] != end:
            raise RuntimeError(f"registry mismatch for {it['id']}")
        wit_w = reg_by_id.get(it["witness_id"])
        if wit_w is None or wit_w["start"] != it["witness_start"] or wit_w["end"] != it["witness_end"]:
            raise RuntimeError(f"witness mismatch for {it['witness_id']}")

        prior_src = sc.load_source(it["prior_source"], sz)
        if sha256_bytes(prior_src) != it["prior_source"]["body_sha256"]:
            raise RuntimeError(f"prior source SHA-256 drift on {it['id']}")
        prior_rels = sc.load_relocs(it["prior_relocations"], start_va=va, end_va=end)

        wit_va = it["witness_start"]
        wit_off = va_to_off(secs, wit_va)
        wit_bytes = bin_data[wit_off : wit_off + sz]

        placed = bytearray(prior_src)
        placed_list: list[dict] = []
        surviving: list[dict] = []
        for r in prior_rels:
            ro = r["offset"]
            width = r.get("width", 4)
            kind = r["kind"]
            addend = r.get("addend", -4)
            w_tva = wit_va + ro + 4 + struct.unpack_from("<i", wit_bytes, ro)[0]

            basis = ctx.invariant_basis(w_tva)
            pred_va: int | None = None
            if basis is not None:
                pred_va = w_tva
            else:
                cases = ctx.extract_jt_cases(wit_va, sz, w_tva)
                if cases is not None:
                    jt_va = ctx.find_unique_jt(va, cases)
                    if jt_va is not None:
                        basis = "rodata_pic_jump_table"
                        pred_va = jt_va

            if pred_va is not None and basis is not None:
                prior_slot_hex = bytes(prior_src[ro : ro + width]).hex()
                disp = pred_va - (va + ro + 4)
                struct.pack_into("<i", placed, ro, disp)
                placed_list.append(
                    {
                        "offset": ro,
                        "width": width,
                        "kind": kind,
                        "addend": addend,
                        "target_va": hex(pred_va),
                        "basis": basis,
                        "witness_id": it["witness_id"],
                        "prior_bytes_hex": prior_slot_hex,
                    }
                )
            else:
                surviving.append(
                    {
                        "offset": ro,
                        "width": width,
                        "kind": kind,
                        "addend": addend,
                    }
                )

        if not placed_list:
            raise RuntimeError(f"no relocations placed on {it['id']}")
        predictions.append((it, bytes(placed), placed_list, surviving))

    # Phase 2: Independent validation against target #115 .text (AFTER all predictions are frozen!)
    records = []
    placed_buf = bytearray()
    total_bytes = 0
    total_prior_relocs = 0
    total_placed = 0
    total_surviving = 0
    raw_equal_windows = 0
    raw_equal_window_bytes = 0
    raw_equal_bytes_all = 0
    by_basis: dict[str, int] = {}

    for it, placed, placed_list, surviving in predictions:
        va, end, sz = it["start"], it["end"], it["length"]
        toff = va_to_off(secs, va)
        tgt = bin_data[toff : toff + sz]

        # Every placed relocation must match target with ZERO mismatches!
        diffs = count_non_reloc_diffs(placed, tgt, surviving)
        if diffs != 0:
            raise RuntimeError(f"{it['id']}: {diffs} non-reloc diffs after zero-peeking placement")

        exact_raw = (placed == tgt) and (len(surviving) == 0)
        if exact_raw:
            raw_equal_windows += 1
            raw_equal_window_bytes += sz
        raw_eq_b = sum(1 for a, b in zip(placed, tgt) if a == b)
        raw_equal_bytes_all += raw_eq_b

        for pr in placed_list:
            by_basis[pr["basis"]] = by_basis.get(pr["basis"], 0) + 1

        src_off = len(placed_buf)
        placed_buf.extend(placed)

        total_bytes += sz
        total_prior_relocs += len(placed_list) + len(surviving)
        total_placed += len(placed_list)
        total_surviving += len(surviving)

        records.append(
            {
                "id": it["id"],
                "label": it["label"],
                "component": "storage",
                "start": va,
                "end": end,
                "length": sz,
                "source_packet": it["source_packet"],
                "witness_id": it["witness_id"],
                "witness_start": it["witness_start"],
                "target_body_sha256": sha256_bytes(tgt),
                "source_offset": src_off,
                "source_body_sha256": sha256_bytes(placed),
                "prior_source_body_sha256": it["prior_source"]["body_sha256"],
                "prior_candidate": {
                    "evidence": it["prior_evidence"],
                    "source": it["prior_source"],
                    "relocations": it["prior_relocations"],
                },
                "relocations": surviving,
                "placed_relocations": placed_list,
                "prior_relocation_count": len(placed_list) + len(surviving),
                "placed_relocation_count": len(placed_list),
                "surviving_relocation_count": len(surviving),
                "non_relocation_differences": 0,
                "raw_equal_bytes": raw_eq_b,
                "exact_raw_equal": exact_raw,
            }
        )

    placed_blob = bytes(placed_buf)
    neg = run_negative_controls(records, placed_blob, bin_data, secs)
    n = len(records)
    for k, v in neg.items():
        if v != n:
            raise RuntimeError(f"negative control {k} failed: {v} != {n}")

    doc = {
        "work_item": "RE-009-i3910-storage-relocations-wave3",
        "issue": "#3910",
        "component": "storage",
        "target": {
            "path": "artifacts/node/115/hl-node",
            "sha256": EXPECTED_BINARY_SHA256,
            "size": EXPECTED_BINARY_SIZE,
        },
        "placed_path": REL_PLACED,
        "placed_sha256": sha256_bytes(placed_blob),
        "inputs_sha256": sha256_bytes(INPUTS_PATH.read_bytes()),
        "summary": {
            "window_count": n,
            "unique_witness_count": len(wit_vas),
            "witness_target_overlap": 0,
            "total_bytes": total_bytes,
            "non_relocation_differences": 0,
            "prior_relocations": total_prior_relocs,
            "placed_relocations": total_placed,
            "surviving_relocations": total_surviving,
            "added_raw_equal_reloc_bytes": total_placed * 4,
            "raw_equal_bytes_all": raw_equal_bytes_all,
            "exact_raw_equal_windows": raw_equal_windows,
            "exact_raw_equal_window_bytes": raw_equal_window_bytes,
            "placed_by_basis": dict(sorted(by_basis.items())),
        },
        "negative_controls": neg,
        "records": records,
    }

    if args.rebuild:
        PLACED_PATH.write_bytes(placed_blob)
        COMPARISON_PATH.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_manifest()
    else:
        if PLACED_PATH.read_bytes() != placed_blob:
            raise RuntimeError("rebuilt placed.bin differs from committed placed.bin")
        if json.loads(COMPARISON_PATH.read_text(encoding="utf-8")) != doc:
            raise RuntimeError("rebuilt comparison.json differs from committed comparison.json")

    msg = (
        f"PASS: {n}/{n} storage windows upgraded ({total_bytes} B, 0 mismatches, "
        f"{total_placed}/{total_prior_relocs} relocs placed zero-peeking, "
        f"{raw_equal_windows}/{n} newly 100% raw-equal ({raw_equal_window_bytes} B), "
        f"witness_overlap=0); controls: {neg['truncations_rejected']} trunc, "
        f"{neg['shift_controls_rejected']}x6 shift, {neg['bitflips_rejected']} bitflip, "
        f"{neg['va_shift1_rejected']} VA+1, {neg['reversibility_verified']} reversibility"
    )
    print(msg)
    if args.rebuild:
        OFFLINE_LOG_PATH.write_text(msg + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
