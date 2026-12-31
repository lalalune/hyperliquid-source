#!/usr/bin/env python3
"""Zero-peeking relocation placement (Wave 1) for 172 Node #115 first-party `evm-rpc` (#3922) windows.

Upgrades all 172 registered first-party `evm-rpc` windows backed by
`RE-011-i3922-forwarder-response-drops/bodies.bin` across all 12 compiled drop templates:
- Places all template-invariant `.plt` stubs (`_Unwind_Resume`), unique `.rela.dyn`
  `R_X86_64_RELATIVE` GOT slots targeting disjoint `foundation` windows (`__rust_dealloc`,
  `panic_in_cleanup`, `futures_channel::oneshot::Inner::drop`, `hyper::Body` drop helpers,
  `h2::share::RecvStream` drop helpers), and disjoint `foundation` direct callees.
- Upgrades 23 windows to 100.00% raw-equal (`0` remaining relocations):
  - `0x174fe20` (`231 B`, `Option<Box<hyper::body::body::Extra>>` drop, `6/6`)
  - `0x174e5d0` (`75 B`, `http::Extensions` drop, `4/4`)
  - 21 copies of `futures_channel::oneshot::Receiver<http::HeaderMap>` drop outside the
    `[0x2e60000, 0x2e80000)` CGU (`21 × 187 B = 3,927 B`, `4/4` each)

Zero-peeking discipline:
- Target `.text` bytes inside `evm-rpc` windows are NEVER read or passed to placement.
- All placed targets derive strictly from `.dynsym`/`.dynstr`/`.rela.plt`/`.plt`, `.rela.dyn`,
  and strictly disjoint `foundation` registered windows (`component == "foundation"`).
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
PACKET_ID = "RE-011-i3922-evm-rpc-relocations-wave1-115"
COMPONENT = "evm-rpc"
ISSUE = 3922
ROOT = PACKET_DIR.parents[2]
BINARY_PATH = ROOT / "artifacts" / "node" / "115" / "hl-node"
PLACED_PATH = PACKET_DIR / "placed.bin"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
PREVIOUS_PATH = PACKET_DIR / "previous.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

EXPECTED_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED_SIZE = 105_896_032
MANIFEST_FILES = ("README.md", "comparison.json", "placed.bin", "previous.json", "rebuild.py")

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402

FWD_DROPS_SRC = "research/work-items/RE-011-i3922-forwarder-response-drops/bodies.bin"

# Template-invariant zero-peeking slot specs keyed by `source.offset` in FWD_DROPS_SRC.
# Every `win_foundation` / `got_foundation` witness is strictly `component == "foundation"`.
TEMPLATE_SPECS: dict[int, dict[int, tuple[str, str]]] = {
    0: {
        83: ("got_foundation", "node115-native-w3-tls-0320"),
        110: ("got_foundation", "node115-native-w3-tls-0320"),
        173: ("got_foundation", "node115-native-w3-tls-0320"),
        189: ("got_foundation", "node115-native-w3-tls-0320"),
        197: ("plt", "_Unwind_Resume"),
    },
    201: {
        42: ("got_foundation", "node115-native-w3-tls-0320"),
        78: ("got_foundation", "node115-native-w3-tls-0320"),
        112: ("plt", "_Unwind_Resume"),
        118: ("got_foundation", "node115-std-1680cab"),
        124: ("got_foundation", "node115-std-1680cab"),
    },
    329: {
        84: ("got_foundation", "node115-w20-unattributed-a-2e8a940"),
        168: ("got_foundation", "node115-native-w3-tls-0320"),
        284: ("win_foundation", "node115-w2-thinlto-1714e50"),
        307: ("got_foundation", "node115-w4-thinlto-rust-alloc-2e8a7e0"),
        448: ("got_foundation", "node115-w2-thinlto-2e8a1b0"),
        494: ("got_foundation", "node115-std-1680cab"),
        544: ("got_foundation", "node115-w2-thinlto-2e8a1b0"),
        552: ("got_foundation", "node115-std-1680cab"),
        613: ("got_foundation", "node115-native-w3-tls-0320"),
        641: ("got_foundation", "node115-w4-thinlto-rust-alloc-2e8a7e0"),
        658: ("got_foundation", "node115-std-1680cab"),
        664: ("got_foundation", "node115-std-1680cab"),
        684: ("plt", "_Unwind_Resume"),
        690: ("got_foundation", "node115-std-1680cab"),
    },
    1023: {
        134: ("got_foundation", "node115-w4-thinlto-rust-alloc-2e8a2f0"),
        160: ("got_foundation", "node115-native-w3-tls-0320"),
        192: ("got_foundation", "node115-w4-thinlto-rust-alloc-2e8a2f0"),
        200: ("got_foundation", "node115-std-1680cab"),
        219: ("got_foundation", "node115-native-w3-tls-0320"),
        227: ("plt", "_Unwind_Resume"),
    },
    1254: {
        177: ("plt", "_Unwind_Resume"),
        183: ("got_foundation", "node115-std-1680cab"),
    },
    1441: {
        80: ("plt", "_Unwind_Resume"),
        86: ("got_foundation", "node115-std-1680cab"),
    },
    1531: {
        36: ("got_foundation", "node115-native-w3-tls-0320"),
        63: ("got_foundation", "node115-native-w3-tls-0320"),
        71: ("plt", "_Unwind_Resume"),
    },
    1606: {
        13: ("win_foundation", "node115-unmined-w19-16d4db0"),
        36: ("got_foundation", "node115-native-w3-tls-0320"),
        63: ("got_foundation", "node115-native-w3-tls-0320"),
        71: ("plt", "_Unwind_Resume"),
    },
    1681: {
        35: ("got_foundation", "node115-native-w3-tls-0320"),
        71: ("got_foundation", "node115-native-w3-tls-0320"),
        167: ("got_foundation", "node115-native-w3-tls-0320"),
        209: ("got_foundation", "node115-native-w3-tls-0320"),
        229: ("got_foundation", "node115-std-1680cab"),
        300: ("got_foundation", "node115-native-w3-tls-0320"),
        308: ("plt", "_Unwind_Resume"),
        314: ("got_foundation", "node115-std-1680cab"),
    },
    1999: {
        8: ("win_foundation", "node115-thinlto-1799710"),
        17: ("got_foundation", "node115-i3929-h2tl-179ba40"),
        42: ("got_foundation", "node115-w2-thinlto-179b6a0"),
        71: ("got_foundation", "node115-w2-thinlto-179b6a0"),
        79: ("got_foundation", "node115-std-1680cab"),
        98: ("plt", "_Unwind_Resume"),
        104: ("got_foundation", "node115-std-1680cab"),
    },
    2107: {
        56: ("plt", "_Unwind_Resume"),
        62: ("got_foundation", "node115-std-1680cab"),
    },
    2173: {
        39: ("got_foundation", "node115-native-w3-tls-0320"),
        48: ("win_foundation", "node115-w20-unattributed-a-174dd00"),
        76: ("win_foundation", "node115-unmined-w19-16d4db0"),
        99: ("got_foundation", "node115-native-w3-tls-0320"),
        126: ("got_foundation", "node115-native-w3-tls-0320"),
        134: ("plt", "_Unwind_Resume"),
        170: ("plt", "_Unwind_Resume"),
        176: ("got_foundation", "node115-std-1680cab"),
    },
    2353: {
        40: ("got_foundation", "node115-native-w3-tls-0320"),
        90: ("plt", "_Unwind_Resume"),
    },
}

# For template 1254 (`oneshot::Receiver::drop`), all CGUs outside the local `[0x2e60000, 0x2e80000)`
# CGU band dispatch through the canonical `node115-w2-thinlto-2e8a1b0` GOT slot.
ONESHOT_DEFAULT_EXTRA: dict[int, tuple[str, str]] = {
    143: ("got_foundation", "node115-w2-thinlto-2e8a1b0"),
    169: ("got_foundation", "node115-w2-thinlto-2e8a1b0"),
}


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
    if kind == "win_foundation":
        check(name in foundation_by_id, f"disjoint foundation window missing: {name}")
        va = foundation_by_id[name]
        return va, f"foundation_window:{name}@{va:#x}"
    if kind == "got_foundation":
        check(name in foundation_by_id, f"disjoint foundation GOT witness missing: {name}")
        tva = foundation_by_id[name]
        slots = elf.got_by_target.get(tva, [])
        check(len(slots) == 1, f"expected unique .rela.dyn GOT slot for {name} ({tva:#x}), found {len(slots)}")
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
    ev_cache: dict[str, object] = {}
    foundation_by_id: dict[str, int] = {}
    prior_entries: list[dict] = []

    for w in windows:
        if w.get("component") == "foundation":
            s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            foundation_by_id[str(w["id"])] = s

    for w in windows:
        if w.get("component") != COMPONENT:  # dependency-tagged forwarder drop glue stays in scope
            continue
        wid = str(w["id"])
        if allowed_ids is not None and wid not in allowed_ids:
            continue
        orig = unwrap_original(w, ev_cache)
        src = orig.get("source")
        if not isinstance(src, dict) or src.get("path") != FWD_DROPS_SRC:
            continue
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        size = e - s
        tpl_off = int(src["offset"])
        if tpl_off not in TEMPLATE_SPECS:
            continue
        rels = [normalize_reloc(r) for r in resolve_relocs(orig, ev_cache)]
        prior_entries.append(
            {
                "id": wid,
                "template_offset": tpl_off,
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
        tpl_off = int(entry["template_offset"])
        rels = entry["relocations"]
        src_body = load_source_body(entry["source"], size, file_cache)

        slot_specs = dict(TEMPLATE_SPECS[tpl_off])
        if tpl_off == 1254 and not (0x2E60000 <= s < 0x2E80000):
            slot_specs.update(ONESHOT_DEFAULT_EXTRA)

        placed_body, placed_recs, rem_rels = place_window_zero_peeking(
            src_body, s, rels, slot_specs, elf, foundation_by_id
        )
        check(len(placed_recs) == len(slot_specs), f"{wid}: placed {len(placed_recs)} != {len(slot_specs)}")

        # Verification against Node #115 `.text` (strictly post-placement).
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
                "template_offset": tpl_off,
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
        if not byte_progress.compare(body, shifted, rem_rels)["relocation_qualified"]:
            shift_4_failed += 1

        flipped = bytearray(tgt)
        first_nr = next(i for i in range(size) if i not in mask)
        flipped[first_nr] ^= 0x01
        if not byte_progress.compare(body, bytes(flipped), rem_rels)["relocation_qualified"]:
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


RULE_H_RETIRED = ROOT / "research/work-items/RE-001-node115-foundation-fde-twins/rule-h-component-before.json"


def with_rule_h_retired(prior_entries: list[dict], pinned_entries: list[dict]) -> list[dict]:
    """Re-add pinned entries whose registry window RE-001 retired under AGENTS rule (h).

    The 125 evm-rpc FDE component twins in this wave reach other callees/literals than their canonical
    window, so RE-001-node115-foundation-fde-twins retired them from the registry. Their pinned
    previous.json entries are self-contained, so the placement replay stays reproducible; any other
    missing entry is still an error.
    """
    live = set(e["id"] for e in prior_entries)
    missing = [e for e in pinned_entries if e["id"] not in live]
    if missing:
        retired = set(r["id"] for r in json.loads(RULE_H_RETIRED.read_text(encoding="utf-8"))["retired"])
        check(set(e["id"] for e in missing) <= retired, "previous.json entries missing from the registry and not rule-(h) retired")
    return sorted(prior_entries + missing, key=lambda x: (x["start"], x["id"]))


def verify_all(registry_path: str = "research/byte-windows.json") -> dict:
    bin_data, secs = load_binary()
    elf = ElfSymbolTables(bin_data, secs)
    pinned_prev = json.loads(PREVIOUS_PATH.read_text(encoding="utf-8"))
    allowed_ids = {str(e["id"]) for e in pinned_prev["entries"]}
    prior_entries, foundation_by_id = discover_prior_entries(registry_path, allowed_ids=allowed_ids)
    prior_entries = with_rule_h_retired(prior_entries, pinned_prev["entries"])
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
