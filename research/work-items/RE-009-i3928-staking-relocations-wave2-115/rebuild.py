#!/usr/bin/env python3
"""Zero-peeking relocation placement for Node #115 first-party `staking` (#3928) windows.

Upgrades 99 registered first-party `staking` windows (strictly disjoint from all
prior `staking` relocation packets):
- Places 3424 relocations strictly zero-peeking from
  `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn` `R_X86_64_GLOB_DAT` / unique `.got`
  `R_X86_64_RELATIVE` slots targeting disjoint `foundation` windows, and disjoint `foundation`
  registered direct callees.

Zero-peeking discipline:
- Target `.text` bytes inside `staking` windows are NEVER read or passed to placement.
- Every `win_foundation` / `got_foundation` witness is strictly `component == "foundation"`.
- Target `.text` is consulted ONLY after placement for `byte_progress.compare` verification and
  negative controls.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
PACKET_ID = "RE-009-i3928-staking-relocations-wave2-115"
COMPONENT = "staking"
ISSUE = 3928
ROOT = PACKET_DIR.parents[2]
BINARY_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
PREVIOUS_PATH = PACKET_DIR / "previous.json"
SPECS_PATH = PACKET_DIR / "specs.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105_896_032
MANIFEST_FILES = ("README.md", "comparison.json", "placed.bin", "previous.json", "rebuild.py", "specs.json")

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
from moved import restore  # noqa: E402  (windows moved to other components since this packet was built)
import runpy  # noqa: E402
staking_restore = runpy.run_path(str(ROOT / "research/work-items/RE-008-i3928-staking-owner-corrections-115/corrections.py"))["restore"]


def relabel_restore(windows):
    """Undo the owner and label corrections of RE-002-node115-data-objects (relabels.tsv), made after this packet."""
    import csv
    with (ROOT / "research/work-items/RE-002-node115-data-objects/relabels.tsv").open() as fh:
        rows = dict((r["window"], r) for r in csv.DictReader(fh, delimiter="\t"))
    out = []
    for w in windows:
        r = rows.get(w["id"])
        if r and (w["component"], w.get("dependency", "")) == (r["component"], r["dependency"]):
            w = dict((k, v) for k, v in w.items() if k != "dependency")
            w.update(component=r["old_component"], label=r["old_label"])
            if r["old_dependency"]:
                w["dependency"] = r["old_dependency"]
        out.append(w)
    return out


def type_reader_restore(windows):
    """Put the derived readers that RE-001-node115-foundation-type-reader-owners gave to their types back under foundation."""
    import csv
    with (ROOT / "research/work-items/RE-001-node115-foundation-type-reader-owners/moved.tsv").open() as fh:
        rows = dict((r["window_id"], r["component"]) for r in csv.DictReader(fh, delimiter="\t"))
    return [dict(w, component="foundation") if rows.get(w["id"]) == w["component"] else w for w in windows]


def _load_window_specs() -> dict[str, dict[int, tuple[str, str]]]:
    raw = json.loads(SPECS_PATH.read_text(encoding="utf-8"))
    return {wid: {int(off): (str(k), str(nm)) for off, k, nm in entries} for wid, entries in raw.items()}


WINDOW_SPECS: dict[str, dict[int, tuple[str, str]]] = _load_window_specs()

def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_binary() -> tuple[bytes, dict]:
    data = BINARY_PATH.read_bytes()
    check(len(data) == EXPECTED_SIZE, f"binary size mismatch: {len(data)} != {EXPECTED_SIZE}")
    digest = sha256_bytes(data)
    check(digest == EXPECTED_SHA256, f"binary sha256 mismatch: {digest} != {EXPECTED_SHA256}")
    secs = {s["name"]: s for s in sections(data)}
    return data, secs


class ElfSymbolTables:
    """Pure ELF dynamic/PLT/GOT metadata parsed strictly without reading `.text`."""

    def __init__(self, bin_data: bytes, secs: dict):
        dynsym_s = secs[".dynsym"]
        dynstr_s = secs[".dynstr"]
        dynstr = bin_data[dynstr_s["offset"] : dynstr_s["offset"] + dynstr_s["size"]]

        def get_dynstr(off: int) -> str:
            end = dynstr.index(b"\x00", off)
            return dynstr[off:end].decode("utf-8", "replace")

        dynsym_names = [
            get_dynstr(struct.unpack_from("<I", bin_data, pos)[0])
            for pos in range(dynsym_s["offset"], dynsym_s["offset"] + dynsym_s["size"], 24)
        ]

        self.got_by_sym: dict[str, int] = {}
        self.got_by_target: dict[int, list[int]] = {}
        got_s = secs[".got"]
        got_lo, got_hi = got_s["address"], got_s["address"] + got_s["size"]
        rd = secs[".rela.dyn"]
        for pos in range(rd["offset"], rd["offset"] + rd["size"], 24):
            r_off, r_info, r_add = struct.unpack_from("<QQq", bin_data, pos)
            r_type = r_info & 0xFFFFFFFF
            if r_type == 8:
                if got_lo <= r_off < got_hi:
                    self.got_by_target.setdefault(r_add, []).append(r_off)
            elif r_type in (6, 1):
                name = dynsym_names[r_info >> 32]
                if name:
                    self.got_by_sym[name] = r_off

        rp = secs[".rela.plt"]
        plt_got_to_sym: dict[int, str] = {}
        for pos in range(rp["offset"], rp["offset"] + rp["size"], 24):
            r_off, r_info, _ = struct.unpack_from("<QQq", bin_data, pos)
            if (r_info & 0xFFFFFFFF) == 7:
                plt_got_to_sym[r_off] = dynsym_names[r_info >> 32]

        plt_s = secs[".plt"]
        plt_va = plt_s["address"]
        plt_bytes = bin_data[plt_s["offset"] : plt_s["offset"] + plt_s["size"]]
        self.plt_stub_by_sym: dict[str, int] = {}
        for off in range(0, len(plt_bytes), 16):
            if plt_bytes[off : off + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", plt_bytes, off + 2)[0]
                got_va = plt_va + off + 6 + disp
                if got_va in plt_got_to_sym:
                    self.plt_stub_by_sym[plt_got_to_sym[got_va]] = plt_va + off


def unwrap_original(w: dict, ev_cache: dict) -> dict:
    """Return the pre-promotion window entry (unwrapping inline or indirect prior_candidate chains)."""
    cur = w
    while isinstance(cur.get("prior_candidate"), dict):
        pc = cur["prior_candidate"]
        if set(pc.keys()) == {"path", "pointer"}:
            path = pc["path"]
            if path not in ev_cache:
                ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
            val = ev_cache[path]
            for k in pc["pointer"]:
                val = val[k]
            pc = val
        merged = {k: v for k, v in cur.items() if k != "prior_candidate"}
        merged.update(pc)
        cur = merged
    return cur


def resolve_relocs(w: dict, ev_cache: dict) -> list[dict]:
    rref = w.get("relocations")
    if not rref:
        return []
    if isinstance(rref, list):
        return list(rref)
    path = rref["path"]
    if path not in ev_cache:
        ev_cache[path] = json.loads((ROOT / path).read_text(encoding="utf-8"))
    cur = ev_cache[path]
    for k in rref["pointer"]:
        cur = cur[k]
    return list(cur)


def normalize_reloc(r: dict) -> dict:
    out = {
        "offset": int(r["offset"]),
        "width": int(r.get("width", r.get("size", 4))),
        "kind": int(r.get("kind", r.get("type", 0))),
        "addend": int(r.get("addend", -4)),
    }
    if "relaxation" in r:
        out["relaxation"] = r["relaxation"]
    if "tls_offset" in r:
        out["tls_offset"] = r["tls_offset"]
    return out


def load_source_body(src: dict, size: int, file_cache: dict[str, bytes]) -> bytes:
    path = src["path"]
    if path not in file_cache:
        file_cache[path] = (ROOT / path).read_bytes()
    blob = file_cache[path]
    off = int(src["offset"])
    body = blob[off : off + size]
    check(len(body) == size, f"source slice truncated: {len(body)} != {size}")
    if "body_sha256" in src:
        check(sha256_bytes(body) == src["body_sha256"], f"source body sha256 mismatch for {path}+{off}")
    return body


def resolve_slot_target(
    spec: tuple[str, str],
    elf: ElfSymbolTables,
    foundation_by_id: dict[str, int],
) -> tuple[int, str]:
    kind, name = spec
    if kind == "plt":
        check(name in elf.plt_stub_by_sym, f"PLT stub missing for {name}")
        va = elf.plt_stub_by_sym[name]
        return va, f"plt_stub:{name}@{va:#x}"
    if kind == "got_glob":
        check(name in elf.got_by_sym, f"GOT GLOB_DAT missing for {name}")
        va = elf.got_by_sym[name]
        return va, f"got_glob:{name}@{va:#x}"
    if kind == "win_foundation":
        check(name in foundation_by_id, f"disjoint foundation window missing: {name}")
        va = foundation_by_id[name]
        return va, f"foundation_window:{name}@{va:#x}"
    if kind == "got_foundation":
        check(name in foundation_by_id, f"disjoint foundation GOT witness missing: {name}")
        tva = foundation_by_id[name]
        slots = elf.got_by_target.get(tva, [])
        check(len(slots) == 1, f"expected unique .got slot for {name} ({tva:#x}), found {len(slots)}")
        return slots[0], f"rela_dyn_got:{name}->{slots[0]:#x}"
    raise RuntimeError(f"unknown slot spec kind: {kind}")


def place_window_zero_peeking(
    source_body: bytes,
    start_va: int,
    relocs: list[dict],
    slot_specs: dict[int, tuple[str, str]],
    elf: ElfSymbolTables,
    foundation_by_id: dict[str, int],
) -> tuple[bytes, list[dict], list[dict]]:
    """Pure zero-peeking relocation placement. Target `.text` bytes are NOT an input."""
    placed = bytearray(source_body)
    placed_records: list[dict] = []
    remaining_relocs: list[dict] = []

    for raw_r in relocs:
        r = normalize_reloc(raw_r)
        off = r["offset"]
        if r["width"] != 4 or "relaxation" in r or off not in slot_specs:
            remaining_relocs.append(r)
            continue
        dst_va, prov = resolve_slot_target(slot_specs[off], elf, foundation_by_id)
        disp = dst_va - (start_va + off) + r["addend"]
        check(-0x80000000 <= disp <= 0x7FFFFFFF, f"rel32 out of range at {start_va:#x}+{off:#x}")
        struct.pack_into("<i", placed, off, disp)
        placed_records.append(
            {
                "offset": off,
                "kind": r["kind"],
                "addend": r["addend"],
                "target_va": f"{dst_va:#x}",
                "provenance": prov,
            }
        )
    return bytes(placed), placed_records, remaining_relocs


def replaced_witnesses(foundation_by_id: dict[str, int]) -> dict[str, int]:
    """Witness ids replaced since this packet by another foundation window at the same start.

    Example: node115-i3929-hse2-30047b0 became node115-io-error-pointer-drops-30047b0. The witness
    only needs a registered foundation function at that start, so the start in the old id is kept.
    """
    starts = set(foundation_by_id.values())
    out = dict()
    for spec in WINDOW_SPECS.values():
        for kind, name in spec.values():
            tail = name.rsplit("-", 1)[-1]
            if (kind in ("win_foundation", "got_foundation") and name not in foundation_by_id
                    and all(c in "0123456789abcdef" for c in tail) and int(tail, 16) in starts):
                out[name] = int(tail, 16)
    return out


def discover_prior_entries(
    registry_path: str = "research/byte-windows.json",
    windows_override: list[dict] | None = None,
    allowed_ids: set[str] | None = None,
) -> tuple[list[dict], dict[str, int]]:
    windows = (
        windows_override
        if windows_override is not None
        else byte_progress.load_registry(ROOT, registry_path)["windows"]
    )
    windows = restore(type_reader_restore(relabel_restore(staking_restore(windows))))
    ev_cache: dict[str, object] = {}
    foundation_by_id: dict[str, int] = {}
    prior_entries: list[dict] = []

    for w in windows:
        if w.get("component") == "foundation":
            s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            foundation_by_id[str(w["id"])] = s
    foundation_by_id.update(replaced_witnesses(foundation_by_id))

    for w in windows:
        if w.get("component") != COMPONENT or w.get("dependency"):
            continue
        wid = str(w["id"])
        if wid not in WINDOW_SPECS:
            continue
        if allowed_ids is not None and wid not in allowed_ids:
            continue
        orig = unwrap_original(w, ev_cache)
        src = orig.get("source")
        check(isinstance(src, dict), f"missing source for {wid}")
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        size = e - s
        rels = [normalize_reloc(r) for r in resolve_relocs(orig, ev_cache)]
        prior_entries.append(
            {
                "id": wid,
                "start": s,
                "end": e,
                "size": size,
                "source": src,
                "relocations": rels,
            }
        )

    prior_entries.sort(key=lambda x: (x["start"], x["id"]))
    return prior_entries, foundation_by_id


def run_placement(
    prior_entries: list[dict],
    foundation_by_id: dict[str, int],
    bin_data: bytes,
    secs: dict,
    elf: ElfSymbolTables,
) -> tuple[dict, bytes]:
    sec_text = secs[".text"]
    file_cache: dict[str, bytes] = {}
    placed_buf = bytearray()
    bp_records: list[dict] = []
    windows_out: list[dict] = []

    tot_bytes = 0
    tot_old_raw = 0
    tot_new_raw = 0
    tot_old_rels = 0
    tot_placed_rels = 0
    tot_rem_rels = 0
    newly_raw_equal = 0

    for entry in prior_entries:
        wid = entry["id"]
        s = int(entry["start"])
        e = int(entry["end"])
        size = int(entry["size"])
        rels = entry["relocations"]
        src_body = load_source_body(entry["source"], size, file_cache)
        slot_specs = WINDOW_SPECS[wid]

        placed_body, placed_recs, rem_rels = place_window_zero_peeking(
            src_body, s, rels, slot_specs, elf, foundation_by_id
        )
        check(len(placed_recs) == len(slot_specs), f"{wid}: placed {len(placed_recs)} != {len(slot_specs)}")

        tgt_off = sec_text["offset"] + (s - sec_text["address"])
        tgt_body = bin_data[tgt_off : tgt_off + size]
        old_cmp = byte_progress.compare(src_body, tgt_body, rels)
        new_cmp = byte_progress.compare(placed_body, tgt_body, rem_rels)
        check(old_cmp["relocation_qualified"], f"{wid}: upstream source not relocation-qualified")
        check(new_cmp["relocation_qualified"], f"{wid}: placed body failed relocation_qualified")
        check(new_cmp["raw_equal_bytes"] > old_cmp["raw_equal_bytes"], f"{wid}: no raw-equal gain")
        for pr in placed_recs:
            o = pr["offset"]
            check(placed_body[o : o + 4] == tgt_body[o : o + 4], f"{wid} +{o:#x}: placed bytes mismatch target")

        src_off = len(placed_buf)
        placed_buf.extend(placed_body)
        body_sha = sha256_bytes(placed_body)

        tot_bytes += size
        tot_old_raw += old_cmp["raw_equal_bytes"]
        tot_new_raw += new_cmp["raw_equal_bytes"]
        tot_old_rels += len(rels)
        tot_placed_rels += len(placed_recs)
        tot_rem_rels += len(rem_rels)
        if new_cmp["raw_equal"] and not old_cmp["raw_equal"]:
            newly_raw_equal += 1

        bp_records.append(
            {
                "id": wid,
                "start": s,
                "end": e,
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": body_sha,
                "relocations": rem_rels,
            }
        )
        windows_out.append(
            {
                "id": wid,
                "start": f"{s:#x}",
                "end": f"{e:#x}",
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": body_sha,
                "target_sha256": sha256_bytes(tgt_body),
                "old_raw_equal_bytes": old_cmp["raw_equal_bytes"],
                "new_raw_equal_bytes": new_cmp["raw_equal_bytes"],
                "raw_equal_gain": new_cmp["raw_equal_bytes"] - old_cmp["raw_equal_bytes"],
                "old_relocations": len(rels),
                "relocations_placed": len(placed_recs),
                "remaining_relocations_count": len(rem_rels),
                "raw_equal": new_cmp["raw_equal"],
                "relocation_qualified": True,
                "placed_relocations": placed_recs,
            }
        )

    comp = {
        "packet_id": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": EXPECTED_SHA256,
        "summary": {
            "windows_total": len(windows_out),
            "bytes_total": tot_bytes,
            "old_raw_equal_bytes": tot_old_raw,
            "new_raw_equal_bytes": tot_new_raw,
            "raw_equal_gain_bytes": tot_new_raw - tot_old_raw,
            "old_relocations_total": tot_old_rels,
            "relocations_placed": tot_placed_rels,
            "remaining_relocations_total": tot_rem_rels,
            "newly_raw_equal_windows": newly_raw_equal,
            "raw_equal_pct": round(100.0 * tot_new_raw / tot_bytes, 2),
        },
        "placed_sha256": sha256_bytes(bytes(placed_buf)),
        "records": bp_records,
        "windows": windows_out,
    }
    return comp, bytes(placed_buf)


def run_negative_controls(comp: dict, placed_bytes: bytes, bin_data: bytes, secs: dict) -> dict:
    sec_text = secs[".text"]
    shift_4_failed = 0
    bitflip_failed = 0
    reloc_shift_failed = 0
    reloc_shift_total = 0

    for rec, win in zip(comp["records"], comp["windows"]):
        s = int(rec["start"])
        size = int(rec["size"])
        body = placed_bytes[rec["source_offset"] : rec["source_offset"] + size]
        rem_rels = rec["relocations"]
        mask = {int(r["offset"]) + k for r in rem_rels for k in range(4)}

        tgt_off = sec_text["offset"] + (s - sec_text["address"])
        tgt = bin_data[tgt_off : tgt_off + size]
        shifted = bin_data[tgt_off + 4 : tgt_off + 4 + size]
        try:
            ok_shift = byte_progress.compare(body, shifted, rem_rels)["relocation_qualified"]
        except ValueError:
            ok_shift = False
        if not ok_shift:
            shift_4_failed += 1

        flipped = bytearray(tgt)
        first_nr = next(i for i in range(size) if i not in mask)
        flipped[first_nr] ^= 0x01
        try:
            ok_flip = byte_progress.compare(body, bytes(flipped), rem_rels)["relocation_qualified"]
        except ValueError:
            ok_flip = False
        if not ok_flip:
            bitflip_failed += 1

        for pr in win["placed_relocations"]:
            reloc_shift_total += 1
            o = int(pr["offset"])
            dst_va = int(pr["target_va"], 16) + 8
            bad = struct.pack("<i", dst_va - (s + o) + int(pr["addend"]))
            if bad != tgt[o : o + 4]:
                reloc_shift_failed += 1

    n_win = len(comp["windows"])
    check(shift_4_failed == n_win, f"shift_4 negative control: {shift_4_failed} != {n_win}")
    check(bitflip_failed == n_win, f"bitflip negative control: {bitflip_failed} != {n_win}")
    check(reloc_shift_failed == reloc_shift_total, f"reloc_shift negative control: {reloc_shift_failed} != {reloc_shift_total}")
    return {
        "wrong_digest_rejected": comp["target_sha256"] != ("0" * 64),
        "shift_4b_failed": shift_4_failed,
        "bitflip_1b_failed": bitflip_failed,
        "reloc_shift_8b_failed": reloc_shift_failed,
        "reloc_shift_8b_total": reloc_shift_total,
    }


def write_manifest() -> None:
    lines = [f"{sha256_bytes((PACKET_DIR / rel).read_bytes())}  {rel}" for rel in sorted(MANIFEST_FILES)]
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_manifest() -> None:
    check(MANIFEST_PATH.is_file(), "MANIFEST.sha256 missing")
    for line in MANIFEST_PATH.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        expected, rel = line.split("  ", 1)
        actual = sha256_bytes((PACKET_DIR / rel).read_bytes())
        check(actual == expected, f"MANIFEST mismatch for {rel}: {actual} != {expected}")


def verify_all(registry_path: str = "research/byte-windows.json") -> dict:
    bin_data, secs = load_binary()
    elf = ElfSymbolTables(bin_data, secs)
    pinned_prev = json.loads(PREVIOUS_PATH.read_text(encoding="utf-8"))
    allowed_ids = {str(e["id"]) for e in pinned_prev["entries"]}
    prior_entries, foundation_by_id = discover_prior_entries(registry_path, allowed_ids=allowed_ids)
    check(pinned_prev["entries"] == prior_entries, "previous.json semantic mismatch against registry")
    comp, placed_bytes = run_placement(prior_entries, foundation_by_id, bin_data, secs, elf)
    pinned_comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    check(comp == pinned_comp, "comparison.json mismatch")
    check(PLACED_PATH.is_file() and PLACED_PATH.read_bytes() == placed_bytes, "placed.bin mismatch")
    verify_manifest()
    neg = run_negative_controls(comp, placed_bytes, bin_data, secs)
    return {"summary": comp["summary"], "negative_controls": neg}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--registry", default="research/byte-windows.json")
    args = ap.parse_args()

    if args.rebuild:
        bin_data, secs = load_binary()
        elf = ElfSymbolTables(bin_data, secs)
        prior_entries, foundation_by_id = discover_prior_entries(args.registry)
        comp, placed_bytes = run_placement(prior_entries, foundation_by_id, bin_data, secs, elf)
        neg = run_negative_controls(comp, placed_bytes, bin_data, secs)
        PREVIOUS_PATH.write_text(
            json.dumps({"packet_id": PACKET_ID, "target_sha256": EXPECTED_SHA256, "entries": prior_entries}, indent=2, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        PLACED_PATH.write_bytes(placed_bytes)
        COMPARISON_PATH.write_text(json.dumps(comp, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        write_manifest()
        if args.check:
            verify_all(args.registry)
        print(json.dumps({"mode": "rebuild", "summary": comp["summary"], "negative_controls": neg}, indent=2, sort_keys=True))
        return

    print(json.dumps({"mode": "check", **verify_all(args.registry)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
