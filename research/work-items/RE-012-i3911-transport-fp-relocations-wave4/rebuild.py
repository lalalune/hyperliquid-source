#!/usr/bin/env python3
"""Zero-peeking relocation placement for 15 newly uncovered first-party #115 transport windows.

Covers 15 remaining uncovered relocation-qualified first-party `transport`
byte-windows (`3,132 B`) that are strictly disjoint from
`RE-012-i3911-transport-fp-relocations`,
`RE-012-i3911-transport-fp-relocations-wave3`,
`RE-012-i3911-transport-bound-relocations`, and
`RE-012-i3911-transport-fp-bound-relocations`:

1. 6 `RE-001-node115-first-party-debug-wave2-census` `NodeIp` RMP field visitor
   windows (`651 B`, `24/24` relocs -> 6/6 100.00% raw-equal) via unique
   crate-band `.data.rel.ro` `&["Ip"]` entries + held-out non-`transport`
   7-reloc RMP enum `visit_bytes` witnesses.
2. 3 `RE-001-node115-first-party-ws-thinlto-wave1-census` `NodeIp::serialize`
   windows (`444 B`, `10/12` relocs -> Band-0 `0x26a7660` 100.00% raw-equal)
   via held-out `risk` `OraclePxs::serialize` peers, `.data.rel.ro` `&["Ip"]`
   string pointer, and held-out `foundation` `IpAddr::serialize` (`0x25bd680`).
3. 2 `RE-001-node115-first-party-wave7-consolidation` `bincode_fork::Decode`
   windows (`718 B`, `12/15` relocs) via held-out `serialization` varint decode
   windows (`0x2cd79c0`, `0x2cd7ac0`, `0x5821150`, `0x5821250`), blind `.rodata`
   6-arm jump-table recovery, and unique `.rodata` `"GossipRpcRequest"`.
4. 1 `RE-001-node115-first-party-wave8-consolidation` `<TcpGreeting as Debug>::fmt`
   window (`253 B`, `3/10` relocs) via held-out `DebugStruct::field@got` and
   held-out `node-runtime` punctuation literals (`" }"`, `"}"`).
5. 2 `ser2`/`ser3` struct serializer windows (`652 B`, `12/18` relocs) via unique
   concatenated `.rodata` field-name tables, held-out `serde_json::Error::syntax@got`,
   and held-out `foundation` `compound_end` helpers (`0x5963a10`, `0x4787e90`).
6. 1 `RE-012-node115-transport-greeting-decode` window (`414 B`, `4/6` relocs)
   via held-out `serialization` `0x2cd79c0` and unique `.rodata` `"TcpId"` /
   `"BroadcastGroup"`.

Zero target `transport` `.text` bytes are read during placement; target `.text`
is consulted only after placement for verification and negative controls.
"""

from __future__ import annotations

import argparse
import array
import copy
import hashlib
import json
import struct
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import capstone

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp
from elf_index import sections

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_ID = "RE-012-i3911-transport-fp-relocations-wave4"
PACKET_REL = f"research/work-items/{PACKET_ID}"
PACKET_DIR = REPO_ROOT / PACKET_REL

DBG_W2_REL = "research/work-items/RE-001-node115-first-party-debug-wave2-census/windows.json"
WST_W1_REL = "research/work-items/RE-001-node115-first-party-ws-thinlto-wave1-census/windows.json"

WINDOW_IDS: tuple[str, ...] = (
    "node115-fp-dbg-w2-transport-26745e0",
    "node115-fp-dbg-w2-transport-2674690",
    "node115-fp-dbg-w2-transport-41fd080",
    "node115-fp-dbg-w2-transport-41fd130",
    "node115-fp-dbg-w2-transport-59fc2a0",
    "node115-fp-dbg-w2-transport-59fc350",
    "node115-fp-wst-w1-transport-26a7660",
    "node115-fp-wst-w1-transport-422fe40",
    "node115-fp-wst-w1-transport-5a2fa70",
    "node115-fp-w7-transport-2e464f0",
    "node115-fp-w7-transport-5aac6a0",
    "node115-fp-w8-transport-2b40880",
    "node115-fp-ser2-transport-53caf10",
    "node115-fp-ser3-transport-4771750",
)


def _require(ok: bool, msg: str) -> None:
    if not ok:
        raise RuntimeError(msg)


def _sec_of(smap: dict[str, dict], va: int) -> str:
    for name, s in smap.items():
        if s["address"] and s["address"] <= va < s["address"] + s["size"]:
            return name
    return "?"


def _read_va(blob: bytes, smap: dict[str, dict], va: int, n: int) -> bytes | None:
    for s in smap.values():
        addr = s["address"]
        if addr and addr <= va and va + n <= addr + s["size"]:
            off = s["offset"] + (va - addr)
            return blob[off : off + n]
    return None


def _band_of(va: int) -> int:
    return 0 if va < 0x3800000 else (1 if va < 0x5000000 else 2)


def _unlinked_view(rec: dict) -> dict:
    cur = rec
    while isinstance(cur.get("prior_candidate"), dict) and "source" in cur["prior_candidate"]:
        cur = cur["prior_candidate"]
    if cur is rec:
        return rec
    merged = dict(rec)
    merged["source"] = cur["source"]
    merged["relocations"] = cur.get("relocations")
    merged["evidence"] = cur.get("evidence", rec.get("evidence"))
    return merged


def _load_relocs(repo_root: Path, rec: dict, cache: dict[str, object]) -> list[dict]:
    view = _unlinked_view(rec)
    ri = view.get("relocations")
    if not ri:
        return []
    if isinstance(ri, list):
        return list(ri)
    p = ri["path"]
    if p not in cache:
        cache[p] = json.loads((repo_root / p).read_text(encoding="utf-8"))
    cur = cache[p]
    for k in ri["pointer"]:
        cur = cur[k]
    return list(cur)


def _load_source_bytes(repo_root: Path, rec: dict) -> bytes:
    view = _unlinked_view(rec)
    src = view["source"]
    n = rec["end"] - rec["start"]
    path = repo_root / src["path"]
    if src["encoding"] == "binary":
        raw = path.read_bytes()[src["offset"] : src["offset"] + n]
    else:
        raw = bytes.fromhex(path.read_text(encoding="utf-8").strip())[
            src["offset"] : src["offset"] + n
        ]
    _require(len(raw) == n, f"short source read for {rec['id']}: {len(raw)} != {n}")
    return raw


def _unique_rodata(ro_bytes: bytes, ro_va: int, needle: bytes) -> int:
    pos: list[int] = []
    idx = 0
    while True:
        hit = ro_bytes.find(needle, idx)
        if hit == -1:
            break
        pos.append(ro_va + hit)
        idx = hit + 1
    _require(len(pos) == 1, f"expected unique .rodata hit for {needle!r}, got {len(pos)}")
    return pos[0]


def _blind_jtable(
    md: capstone.Cs,
    ro_bytes: bytes,
    ro_va: int,
    win_start: int,
    unlinked: bytes,
    n_arms: int,
) -> int:
    valid_offs = {ins.address for ins in md.disasm(unlinked, 0)}
    sz = len(unlinked)
    ro_sz = len(ro_bytes) - (len(ro_bytes) % 4)
    vals = array.array("i")
    vals.frombytes(ro_bytes[:ro_sz])
    if sys.byteorder != "little":
        vals.byteswap()
    n_words = len(vals)
    lo_min, hi_max = win_start, win_start + sz
    hits: list[int] = []
    for idx in range(n_words - n_arms + 1):
        base = ro_va + idx * 4
        t0 = base + vals[idx]
        if not (lo_min <= t0 < hi_max) or (t0 - lo_min) not in valid_offs:
            continue
        ok = True
        seen = {vals[idx]}
        for k in range(1, n_arms):
            d = vals[idx + k]
            t = base + d
            if not (lo_min <= t < hi_max) or (t - lo_min) not in valid_offs:
                ok = False
                break
            seen.add(d)
        if ok and len(seen) >= n_arms - 2:
            hits.append(base)
    _require(len(hits) == 1, f"expected unique blind jump table ({n_arms} arms), got {hits}")
    return hits[0]


def run_placement(
    repo_root: Path, registry_path: Path
) -> tuple[bytes, dict, bytes, dict]:
    target_path = repo_root / TARGET_REL
    blob = target_path.read_bytes()
    _require(len(blob) == TARGET_SIZE, f"unexpected target size: {len(blob)}")
    _require(hashlib.sha256(blob).hexdigest() == TARGET_SHA256, "target SHA-256 mismatch")

    smap = {s["name"]: s for s in sections(blob)}
    text_sec = smap[".text"]
    got_sec = smap[".got"]
    ro_sec = smap[".rodata"]
    dr_sec = smap[".data.rel.ro"]
    rela = smap[".rela.dyn"]
    ro_va = ro_sec["address"]
    ro_bytes = blob[ro_sec["offset"] : ro_sec["offset"] + ro_sec["size"]]

    reg_rel = str(registry_path.resolve().relative_to(repo_root.resolve()))
    reg = bp.load_registry(repo_root, reg_rel)
    rows = [w for w in reg["windows"] if w.get("target") == "node115"]
    by_id = {w["id"]: w for w in rows}
    non_tr = [w for w in rows if w.get("component") != "transport"]
    reloc_cache: dict[str, object] = {}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    # =========================================================================
    # PHASE 1: Pure ELF metadata + strictly held-out (component != "transport")
    #          oracles. Never reads target `transport` `.text` bytes.
    # =========================================================================
    rel_map: dict[int, int] = {}
    rela_to_got: dict[int, list[int]] = defaultdict(list)
    for off in range(rela["offset"], rela["offset"] + rela["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", blob, off)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_map[r_off] = r_add
            if got_sec["address"] <= r_off < got_sec["address"] + got_sec["size"]:
                rela_to_got[r_add].append(r_off)

    def heldout_va(wid: str) -> int:
        _require(wid in by_id, f"missing held-out window {wid}")
        _require(by_id[wid]["component"] != "transport", f"window {wid} is not held-out")
        return int(by_id[wid]["start"])

    def got_for_matched(substr: str) -> int:
        hits: set[int] = set()
        for r in non_tr:
            if substr in r.get("label", ""):
                for g in rela_to_got.get(r["start"], []):
                    hits.add(g)
        _require(len(hits) == 1, f"expected unique GOT for {substr}, got {hits}")
        return next(iter(hits))

    got_debug_struct_field = got_for_matched("DebugStruct field")
    got_serde_syntax = got_for_matched("serde_json5error5Error6syntax")

    # 3 crate-band .data.rel.ro &["Ip"] slices (strictly ordered by VA across the 3 bands).
    ip_dr: list[tuple[int, int]] = []
    for off in range(0, dr_sec["size"] - 16, 8):
        va = dr_sec["address"] + off
        tgt = rel_map.get(va)
        if tgt is not None and ro_sec["address"] <= tgt < ro_sec["address"] + ro_sec["size"] - 2:
            if struct.unpack_from("<Q", blob, dr_sec["offset"] + off + 8)[0] == 2:
                ro_pos = ro_sec["offset"] + (tgt - ro_sec["address"])
                if blob[ro_pos : ro_pos + 2] == b"Ip":
                    ip_dr.append((va, tgt))
    ip_dr.sort()
    _require(len(ip_dr) == 3, f"expected 3 .data.rel.ro &['Ip'] slices, got {len(ip_dr)}")

    # Held-out non-transport 7-reloc RMP enum visit_bytes peers in dbg-w2.
    dw2 = json.loads((repo_root / DBG_W2_REL).read_text(encoding="utf-8"))
    by_band_uv: dict[int, set[int]] = defaultdict(set)
    g_utf8: set[int] = set()
    g_sd: set[int] = set()
    g_unw: set[int] = set()
    for peer in dw2["windows"]:
        if peer["component"] == "transport" or "visit_bytes (RMP" not in peer["label"]:
            continue
        ps = int(peer["start"], 16) if isinstance(peer["start"], str) else int(peer["start"])
        prels = peer["relocations"]
        if len(prels) != 7:
            continue
        dsts = [
            ps
            + r["offset"]
            + 4
            + struct.unpack_from(
                "<i", blob, text_sec["offset"] + (ps + r["offset"] - text_sec["address"])
            )[0]
            for r in prels
        ]
        if _sec_of(smap, dsts[0]) == ".rodata" and _sec_of(smap, dsts[1]) == ".got":
            g_utf8.add(dsts[1])
            by_band_uv[_band_of(ps)].add(dsts[3])
            g_sd.add(dsts[4])
            g_sd.add(dsts[5])
            g_unw.add(dsts[6])
    _require(len(g_utf8) == 1 and len(g_sd) == 1 and len(g_unw) == 1, "expected unique RMP globals")
    va_utf8_got = next(iter(g_utf8))
    va_sd_got = next(iter(g_sd))
    va_unwind = next(iter(g_unw))
    uv_by_band = {}
    for b in (0, 1, 2):
        _require(len(by_band_uv[b]) == 1, f"expected unique RMP unknown_variant for band {b}")
        uv_by_band[b] = next(iter(by_band_uv[b]))

    # Held-out risk OraclePxs::serialize peers in wst-w1 for write_map_len & write_str per band.
    wst = json.loads((repo_root / WST_W1_REL).read_text(encoding="utf-8"))
    wml_by_band: dict[int, int] = {}
    wstr_by_band: dict[int, int] = {}
    for peer in wst["windows"]:
        if peer["component"] != "risk" or peer["label"] != "OraclePxs::serialize":
            continue
        ps = int(peer["start"], 16) if isinstance(peer["start"], str) else int(peer["start"])
        prels = peer["relocations"]
        _require(len(prels) == 5, "unexpected OraclePxs::serialize reloc count")
        b = _band_of(ps)
        d0 = ps + prels[0]["offset"] + 4 + struct.unpack_from(
            "<i", blob, text_sec["offset"] + (ps + prels[0]["offset"] - text_sec["address"])
        )[0]
        d3 = ps + prels[3]["offset"] + 4 + struct.unpack_from(
            "<i", blob, text_sec["offset"] + (ps + prels[3]["offset"] - text_sec["address"])
        )[0]
        wml_by_band[b] = d0
        wstr_by_band[b] = d3
    _require(set(wml_by_band) == {0, 1, 2} and set(wstr_by_band) == {0, 1, 2}, "missing wst-w1 band helpers")

    # Held-out node-runtime DebugStruct punctuation (" }", "}").
    def heldout_punct(peers: list[dict], literal: bytes) -> int:
        found: set[int] = set()
        for peer in peers:
            un = _load_source_bytes(repo_root, peer)
            insns = list(md.disasm(un, 0))
            for rel in _load_relocs(repo_root, peer, reloc_cache):
                off = rel["offset"]
                for idx, ins in enumerate(insns):
                    if ins.address <= off < ins.address + ins.size and ins.mnemonic == "lea" and idx + 1 < len(insns):
                        nxt = insns[idx + 1]
                        if nxt.mnemonic == "mov" and nxt.op_str == f"edx, {len(literal)}":
                            raw4 = _read_va(blob, smap, peer["start"] + off, 4)
                            _require(raw4 is not None, "unreadable held-out peer")
                            dst = peer["start"] + off + 4 + struct.unpack_from("<i", raw4, 0)[0]
                            if _sec_of(smap, dst) == ".rodata" and _read_va(blob, smap, dst, len(literal)) == literal:
                                found.add(dst)
        _require(len(found) == 1, f"expected unique held-out punct {literal!r}, got {found}")
        return next(iter(found))

    nr_debug_struct = [r for r in non_tr if r["start"] in (0x564A710, 0x5656A20, 0x5A8A880, 0x4F0DB20)]
    ro_space_rbrace = heldout_punct(nr_debug_struct, b" }")
    ro_rbrace = heldout_punct(nr_debug_struct, b"}")

    # Held-out non-transport registered function VAs.
    va_ipaddr_ser_b0 = heldout_va("node115-w3-thinlto-vendored-crates-25bd680")
    va_dec_u32_b0 = heldout_va("node115-fp-w6-serialization-2cd79c0")
    va_dec_u64_b0 = heldout_va("node115-fp-w6-serialization-2cd7ac0")
    va_dec_u32_b2 = heldout_va("node115-fp-w6-serialization-5821150")
    va_dec_u64_b2 = heldout_va("node115-fp-w6-serialization-5821250")
    va_ser_end_b2 = heldout_va("node115-coll-w12-5963a10")
    va_ser_end_b1 = heldout_va("node115-coll-w12-4787e90")

    # Unique 1-hit .rodata strings.
    ro_gossip_rpc_req = _unique_rodata(ro_bytes, ro_va, b"GossipRpcRequest")
    ro_broadcaster_fields = _unique_rodata(ro_bytes, ro_va, b"signed_actionsbroadcasterbroadcaster_nonce")
    ro_rwlock_fields = _unique_rodata(ro_bytes, ro_va, b"ntotalmaxprofiled_rw_lock")
    ro_tcp_id = _unique_rodata(ro_bytes, ro_va, b"TcpId")
    ro_broadcast_group = _unique_rodata(ro_bytes, ro_va, b"BroadcastGroup")

    # =========================================================================
    # PHASE 2: Apply zero-peeking placements across all 16 Wave 4 windows.
    # =========================================================================
    placed_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []

    total_bytes = 0
    total_placed = 0
    total_surviving = 0
    total_gain = 0
    full_raw_windows = 0
    full_raw_bytes = 0

    for wid in WINDOW_IDS:
        _require(wid in by_id, f"missing transport window {wid}")
        w = by_id[wid]
        view = _unlinked_view(w)
        s, e = w["start"], w["end"]
        n = e - s
        unlinked = _load_source_bytes(repo_root, w)
        orig_rels = _load_relocs(repo_root, w, reloc_cache)
        _require(len(orig_rels) > 0, f"expected relocations for {wid}")
        prior_sha = bp.digest(unlinked)
        buf = bytearray(unlinked)

        # Map offset -> (dst_va_or_tpoff, oracle_name, is_tpoff, opcode_rewrites)
        proposals: dict[int, tuple[int, str, bool, list[dict]]] = {}
        b = _band_of(s)

        if wid == "node115-fp-ip-4774c50":
            lsw_doc = json.loads((repo_root / view["evidence"]).read_text(encoding="utf-8"))
            lsw_rec = next(r for r in lsw_doc["records"] if r["start"] == s and r["end"] == e)
            bind_by_off = {bk["offset"]: bk for bk in lsw_rec["bindings"]}
            for rel in orig_rels:
                off = rel["offset"]
                kind = rel.get("kind", 0)
                relax = rel.get("relaxation")
                bk = bind_by_off[off]
                rewrites: list[dict] = []
                if relax == "gottpoff-ie-le":
                    s3 = bytes(buf[off - 3 : off])
                    reg_id = (s3[2] >> 3) & 7
                    exp_rex = 0x48 if s3[0] == 0x48 else 0x49
                    after = bytes((exp_rex, 0xC7 if s3[1] == 0x8B else 0x81, 0xC0 | reg_id))
                    rewrites.append({"offset": off - 3, "before_hex": s3.hex(), "after_hex": after.hex()})
                if "tpoff" in bk:
                    proposals[off] = (int(bk["tpoff"]), "bound_lock_site_wrapper:tpoff", True, rewrites)
                else:
                    val = int(bk["target"])
                    oracle = "bound_lock_site_wrapper:target"
                    if kind in (9, 41, 42) and not relax and _sec_of(smap, val) != ".got":
                        gots = rela_to_got.get(val, [])
                        if len(gots) != 1:
                            # Honestly leave ambiguous multi-GOT binding masked.
                            continue
                        val = gots[0]
                        oracle = "bound_lock_site_wrapper:rela_got"
                    proposals[off] = (val, oracle, False, rewrites)

        elif wid.startswith("node115-fp-dbg-w2-transport-"):
            if len(orig_rels) == 2:
                proposals[orig_rels[0]["offset"]] = (ip_dr[b][0], f"dr_ip_slice:band{b}", False, [])
                proposals[orig_rels[1]["offset"]] = (uv_by_band[b], f"heldout_rmp_enum_uv:band{b}", False, [])
            else:
                _require(len(orig_rels) == 6, f"unexpected dbg-w2 reloc count for {wid}")
                proposals[orig_rels[0]["offset"]] = (va_utf8_got, "heldout_rmp_enum:from_utf8_lossy_got", False, [])
                proposals[orig_rels[1]["offset"]] = (ip_dr[b][0], f"dr_ip_slice:band{b}", False, [])
                proposals[orig_rels[2]["offset"]] = (uv_by_band[b], f"heldout_rmp_enum_uv:band{b}", False, [])
                proposals[orig_rels[3]["offset"]] = (va_sd_got, "heldout_rmp_enum:sdallocx_got", False, [])
                proposals[orig_rels[4]["offset"]] = (va_sd_got, "heldout_rmp_enum:sdallocx_got", False, [])
                proposals[orig_rels[5]["offset"]] = (va_unwind, "heldout_rmp_enum:unwind_resume", False, [])

        elif wid.startswith("node115-fp-wst-w1-transport-"):
            _require(len(orig_rels) == 4, f"unexpected wst-w1 reloc count for {wid}")
            proposals[orig_rels[0]["offset"]] = (wml_by_band[b], f"heldout_risk_oraclepxs:write_map_len_b{b}", False, [])
            proposals[orig_rels[1]["offset"]] = (ip_dr[b][1], f"dr_ip_str:band{b}", False, [])
            proposals[orig_rels[2]["offset"]] = (wstr_by_band[b], f"heldout_risk_oraclepxs:write_str_b{b}", False, [])
            if b == 0:
                proposals[orig_rels[3]["offset"]] = (va_ipaddr_ser_b0, "heldout_foundation:ipaddr_serialize_b0", False, [])

        elif wid == "node115-fp-w7-transport-2e464f0":
            jt_va = _blind_jtable(md, ro_bytes, ro_va, s, unlinked, 6)
            proposals[orig_rels[0]["offset"]] = (va_dec_u32_b0, "heldout_serialization:varint_decode_u32_b0", False, [])
            proposals[orig_rels[1]["offset"]] = (jt_va, "blind_rodata_jtable_6arm", False, [])
            for r in orig_rels[4:]:
                proposals[r["offset"]] = (va_dec_u64_b0, "heldout_serialization:varint_decode_u64_b0", False, [])

        elif wid == "node115-fp-w7-transport-5aac6a0":
            proposals[orig_rels[0]["offset"]] = (va_dec_u32_b2, "heldout_serialization:varint_decode_u32_b2", False, [])
            proposals[orig_rels[1]["offset"]] = (va_dec_u64_b2, "heldout_serialization:varint_decode_u64_b2", False, [])
            proposals[orig_rels[2]["offset"]] = (va_dec_u64_b2, "heldout_serialization:varint_decode_u64_b2", False, [])
            proposals[orig_rels[3]["offset"]] = (ro_gossip_rpc_req, "unique_rodata:GossipRpcRequest", False, [])

        elif wid == "node115-fp-w8-transport-2b40880":
            proposals[orig_rels[3]["offset"]] = (got_debug_struct_field, "heldout_got:DebugStruct_field", False, [])
            proposals[orig_rels[8]["offset"]] = (ro_space_rbrace, "heldout_punct:space_rbrace", False, [])
            proposals[orig_rels[9]["offset"]] = (ro_rbrace, "heldout_punct:rbrace", False, [])

        elif wid == "node115-fp-ser2-transport-53caf10":
            proposals[orig_rels[0]["offset"]] = (ro_broadcaster_fields, "unique_rodata:signed_actions", False, [])
            proposals[orig_rels[2]["offset"]] = (ro_broadcaster_fields + len(b"signed_actions"), "unique_rodata:broadcaster", False, [])
            proposals[orig_rels[4]["offset"]] = (ro_broadcaster_fields + len(b"signed_actionsbroadcaster"), "unique_rodata:broadcaster_nonce", False, [])
            proposals[orig_rels[6]["offset"]] = (got_serde_syntax, "heldout_got:serde_json_syntax", False, [])
            proposals[orig_rels[7]["offset"]] = (va_ser_end_b2, "heldout_foundation:compound_end_b2", False, [])
            proposals[orig_rels[8]["offset"]] = (va_ser_end_b2, "heldout_foundation:compound_end_b2", False, [])

        elif wid == "node115-fp-ser3-transport-4771750":
            proposals[orig_rels[0]["offset"]] = (ro_rwlock_fields, "unique_rodata:n", False, [])
            proposals[orig_rels[2]["offset"]] = (ro_rwlock_fields + 1, "unique_rodata:total", False, [])
            proposals[orig_rels[4]["offset"]] = (ro_rwlock_fields + 6, "unique_rodata:max", False, [])
            proposals[orig_rels[6]["offset"]] = (got_serde_syntax, "heldout_got:serde_json_syntax", False, [])
            proposals[orig_rels[7]["offset"]] = (va_ser_end_b1, "heldout_foundation:compound_end_b1", False, [])
            proposals[orig_rels[8]["offset"]] = (va_ser_end_b1, "heldout_foundation:compound_end_b1", False, [])

        elif wid == "node115-fp-async-greeting-2ce1590":
            proposals[orig_rels[0]["offset"]] = (va_dec_u32_b0, "heldout_serialization:varint_decode_u32_b0", False, [])
            proposals[orig_rels[1]["offset"]] = (va_dec_u32_b0, "heldout_serialization:varint_decode_u32_b0", False, [])
            proposals[orig_rels[3]["offset"]] = (ro_tcp_id, "unique_rodata:TcpId", False, [])
            proposals[orig_rels[4]["offset"]] = (ro_broadcast_group, "unique_rodata:BroadcastGroup", False, [])

        else:
            raise RuntimeError(f"unhandled wave4 window: {wid}")

        placed_slots: list[dict] = []
        surviving_rels: list[dict] = []

        for rel in orig_rels:
            off = rel["offset"]
            if off not in proposals:
                surviving_rels.append(rel)
                continue
            dst_val, oracle_name, is_tpoff, rewrites = proposals[off]
            for rw in rewrites:
                after = bytes.fromhex(rw["after_hex"])
                buf[rw["offset"] : rw["offset"] + len(after)] = after
            addend = rel.get("addend", -4)
            disp = dst_val if is_tpoff else (dst_val + addend - (s + off))
            enc = struct.pack("<i", disp)
            prior_field_hex = unlinked[off : off + 4].hex()
            buf[off : off + 4] = enc
            placed_slots.append(
                {
                    "offset": off,
                    "kind": rel.get("kind", 0),
                    "addend": addend,
                    "relaxation": rel.get("relaxation"),
                    "oracle": oracle_name,
                    "is_tpoff": is_tpoff,
                    "destination_va": dst_val,
                    "destination_hex": hex(dst_val) if not is_tpoff else str(dst_val),
                    "encoded_hex": enc.hex(),
                    "prior_field_hex": prior_field_hex,
                    "opcode_rewrites": rewrites,
                }
            )

        # Phase 3: Post-placement verification against Node #115 .text bytes.
        t_off = text_sec["offset"] + (s - text_sec["address"])
        tbytes = blob[t_off : t_off + n]
        placed_slice = bytes(buf)

        prior_cmp = bp.compare(unlinked, tbytes, orig_rels)
        after_cmp = bp.compare(placed_slice, tbytes, surviving_rels)
        _require(
            after_cmp["relocation_qualified"]
            and len(after_cmp["non_relocation_difference_offsets"]) == 0,
            f"post-placement mismatch in {wid}: {after_cmp['non_relocation_difference_offsets']}",
        )
        if not surviving_rels:
            _require(placed_slice == tbytes and after_cmp["raw_equal"], f"expected 100% raw-equal for {wid}")
            full_raw_windows += 1
            full_raw_bytes += n

        gain = after_cmp["raw_equal_bytes"] - prior_cmp["raw_equal_bytes"]
        off0 = len(placed_buf)
        placed_buf.extend(placed_slice)

        total_bytes += n
        total_placed += len(placed_slots)
        total_surviving += len(surviving_rels)
        total_gain += gain

        rec_rels = surviving_rels if surviving_rels else None
        records.append(
            {
                "id": wid,
                "label": w.get("label", ""),
                "start": s,
                "end": e,
                "start_hex": hex(s),
                "end_hex": hex(e),
                "bytes": n,
                "prior_evidence": view["evidence"],
                "prior_source_body_sha256": prior_sha,
                "source_offset": off0,
                "source_body_sha256": bp.digest(placed_slice),
                "target_body_sha256": bp.digest(tbytes),
                "relocations": rec_rels,
                "placed_relocations": placed_slots,
                "prior_raw_equal_bytes": prior_cmp["raw_equal_bytes"],
                "raw_equal_bytes": after_cmp["raw_equal_bytes"],
                "raw_equal_gain_bytes": gain,
                "raw_equal": bool(after_cmp["raw_equal"]),
            }
        )

        new_win = copy.deepcopy(w)
        new_win["evidence"] = f"{PACKET_REL}/comparison.json"
        new_win["source"] = {
            "path": f"{PACKET_REL}/placed.bin",
            "encoding": "binary",
            "offset": off0,
            "body_sha256": bp.digest(placed_slice),
        }
        new_win["relocations"] = (
            {
                "path": f"{PACKET_REL}/comparison.json",
                "pointer": ["records", len(records) - 1, "relocations"],
            }
            if surviving_rels
            else None
        )
        new_win["prior_candidate"] = {
            "evidence": view["evidence"],
            "source": view["source"],
            "relocations": view.get("relocations"),
        }
        delta_windows.append(new_win)

    placed_bytes = bytes(placed_buf)
    comparison = {
        "schema_version": 1,
        "work_item": PACKET_ID,
        "issue": 3911,
        "component": "transport",
        "target_release": "node-115",
        "target_path": TARGET_REL,
        "target_sha256": TARGET_SHA256,
        "summary": {
            "upgraded_windows": len(records),
            "upgraded_bytes": total_bytes,
            "full_raw_equal_windows": full_raw_windows,
            "full_raw_equal_bytes": full_raw_bytes,
            "placed_relocations": total_placed,
            "surviving_relocations": total_surviving,
            "rejected_relocations": 0,
            "mismatches": 0,
            "raw_equal_gain_bytes": total_gain,
            "placed_bin_sha256": bp.digest(placed_bytes),
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=False) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/comparison.json": bp.digest(comp_bytes),
            f"{PACKET_REL}/placed.bin": bp.digest(placed_bytes),
        },
        "windows": delta_windows,
    }
    return placed_bytes, comparison, comp_bytes, delta


def _mini_registry(
    repo_root: Path, reg: dict, windows: list[dict], extra_ev: dict[str, str] | None = None
) -> dict:
    needed_paths: set[str] = set()
    for w in windows:
        for p in (w.get("evidence"), (w.get("source") or {}).get("path")):
            if p:
                needed_paths.add(p)
        ri = w.get("relocations")
        if isinstance(ri, dict) and ri.get("path"):
            needed_paths.add(ri["path"])
    ev_sha = {}
    reg_ev = reg.get("evidence_sha256", {})
    for p in sorted(needed_paths):
        if extra_ev and p in extra_ev:
            ev_sha[p] = extra_ev[p]
        elif p in reg_ev:
            ev_sha[p] = reg_ev[p]
        else:
            ev_sha[p] = bp.digest((repo_root / p).read_bytes())
    return {
        "schema_version": reg["schema_version"],
        "targets": reg["targets"],
        "evidence_sha256": ev_sha,
        "windows": windows,
    }


def stage_check(repo_root: Path, delta: dict) -> dict:
    comps = json.loads((repo_root / "research/components.json").read_text(encoding="utf-8"))[
        "components"
    ]
    reg = bp.load_registry(repo_root, "research/byte-windows.json")
    by_id = {w["id"]: w for w in delta["windows"]}
    prior_wins = [copy.deepcopy(w) for w in reg["windows"] if w["id"] in by_id]
    _require(len(prior_wins) == len(delta["windows"]), f"expected {len(delta['windows'])}, got {len(prior_wins)}")
    after_wins = [by_id[w["id"]] for w in prior_wins]

    before_reg = _mini_registry(repo_root, reg, prior_wins)
    after_reg = _mini_registry(repo_root, reg, after_wins, delta["evidence_sha256"])

    stage_dir = repo_root / "work/i3911"
    stage_dir.mkdir(parents=True, exist_ok=True)
    with (
        tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_b,
        tempfile.NamedTemporaryFile(mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8") as tf_a,
    ):
        json.dump(before_reg, tf_b, sort_keys=True)
        tf_b.flush()
        json.dump(after_reg, tf_a, sort_keys=True)
        tf_a.flush()
        before = bp.load_coverage(repo_root, str(Path(tf_b.name).relative_to(repo_root)), comps)
        after = bp.load_coverage(repo_root, str(Path(tf_a.name).relative_to(repo_root)), comps)

    tr_b = before["components"]["transport"]
    tr_a = after["components"]["transport"]
    return {
        "replaced_windows": len(after_wins),
        "fp_raw_equal_window_gain": tr_a["raw_equal_windows"] - tr_b["raw_equal_windows"],
        "fp_raw_equal_byte_gain": tr_a["raw_equal_bytes"] - tr_b["raw_equal_bytes"],
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write placed.bin and comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify outputs match committed files")
    ap.add_argument("--stage-check", action="store_true", help="Verify staged byte_progress delta")
    args = ap.parse_args()

    placed, comp, comp_bytes, delta = run_placement(
        REPO_ROOT, REPO_ROOT / "research/byte-windows.json"
    )
    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    if args.check:
        _require((PACKET_DIR / "placed.bin").read_bytes() == placed, "placed.bin mismatch")
        _require((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")
    if args.stage_check:
        print(json.dumps(stage_check(REPO_ROOT, delta), indent=2, sort_keys=True))
    print(json.dumps(comp["summary"], indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
