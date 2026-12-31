#!/usr/bin/env python3
"""Zero-peeking relocation placement for the 10 remaining masked first-party bridge (#3917)
serializer windows (6,995 B) in Linux x86-64 Node #115.

Strictly disjoint from RE-001-i3917-bridge-serialize-and-seq-raw-equal (11 windows).
Never reads target window .text bytes to predict relocation destinations:
- GOT slots: unique .rela.dyn R_X86_64_RELATIVE entries matching registered foundation VAs.
- .rodata field/struct labels: 1-hit unique scans or CGU-band-indexed 3-hit anchor scans.
- Panic-path .rodata / .data.rel.ro locations: recovered from held-out non-bridge ser3
  witnesses (node115-fp-ser3-dex-registry-29012e0 for Band 0, node115-fp-ser3-assets-44a5f70
  for Band 1).
- Registered callee VAs: looked up by registered window ID in byte_progress.load_registry(ROOT).
Unregistered callee sites remain honestly masked in comparison.json.

Cross-host deterministic (no runtime Python/library versions embedded), shard-safe
(uses byte_progress.load_registry(ROOT)), post-promotion safe (reads pinned inputs.json),
and `-O`-safe (all invariants raise RuntimeError).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKET_DIR = Path(__file__).resolve().parent
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def check(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(elf: bytes) -> dict[str, tuple[int, int, int]]:
    e_shoff = struct.unpack_from("<Q", elf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 58)
    shstr_off = struct.unpack_from("<Q", elf, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    out: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        o = e_shoff + i * e_shentsize
        nm_i, _st, _sf, va, off, sz = struct.unpack_from("<IIQQQQ", elf, o)
        end = elf.index(b"\0", shstr_off + nm_i)
        out[elf[shstr_off + nm_i : end].decode("utf-8")] = (va, off, sz)
    return out


def find_all(buf: bytes, needle: bytes) -> list[int]:
    out, pos = [], 0
    while True:
        idx = buf.find(needle, pos)
        if idx < 0:
            break
        out.append(idx)
        pos = idx + 1
    return out


def build_symbol_table(elf: bytes, secs: dict[str, tuple[int, int, int]], windows: list[dict]) -> dict[str, int]:
    tva, toff, _ = secs[".text"]
    rva, roff, rsz = secs[".rodata"]
    rodata = elf[roff : roff + rsz]
    by_id = {w["id"]: w for w in windows if w.get("target") == "node115"}

    def reg_va(wid: str) -> int:
        check(wid in by_id, f"Missing registered window {wid}")
        return int(by_id[wid]["start"])

    # 1. Unique .rela.dyn R_X86_64_RELATIVE GOT slots for foundation witnesses
    _, rel_off, rel_sz = secs[".rela.dyn"]
    rel_by_addend: dict[int, list[int]] = {}
    for p in range(0, rel_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", elf, rel_off + p)
        if (r_info & 0xFFFFFFFF) == 8:
            rel_by_addend.setdefault(r_add, []).append(r_off)

    def unique_got(wid: str) -> int:
        va = reg_va(wid)
        slots = rel_by_addend.get(va, [])
        check(len(slots) == 1, f"Expected unique GOT slot for {wid} ({va:#x}), got {slots}")
        return slots[0]

    sym: dict[str, int] = {
        "got:serde_err_5c54800": unique_got("node115-thinlto-5c54800"),
        "got:panic_1680e60": unique_got("node115-std-1680e60"),
        "got:panic_1681da0": unique_got("node115-std-1681da0"),
    }

    # 2. Unique 1-hit .rodata scans
    unique_needles = {
        "ro:last_pruned": b"last_pruned_deposit_block_number",
        "ro:dvpdznfn": b"dvpdznfn",
        "ro:userstar": b"userstarPathSomeU128",
        "ro:usd_nonce_close": b"usdnoncesignature}false",
        "ro:ethid_b0": b"ethIdpctpxfromSubAccount",
        "ro:usd_b2": b"usdexpected i8 and bytes",
        "ro:ethid_b2": b"ethIdstruct ValidatorHardPolicy",
        "ro:bteh_b0": b"btehcspot_infostoken_infos",
        "ro:bteh_b1": b"btehstruct FinishedDeposit",
        "ro:ia_b0": b"iaeth_id_to_deposit_votes",
        "ro:baloaw_b0": b"baloawrVaultRelationship",
        "ro:baloaw_b1": b"baloawrstruct UserAndNonce",
        "ro:baloaw_b2": b"baloawDepositInvalidated",
    }
    for k, needle in unique_needles.items():
        hs = find_all(rodata, needle)
        check(len(hs) == 1, f"Expected 1-hit .rodata for {k}, got {len(hs)}")
        sym[k] = rva + hs[0]

    # Derived offsets within contiguous 1-hit blocks
    sym["ro:close_brace_b0"] = sym["ro:usd_nonce_close"] + len(b"usdnoncesignature")
    for b in ("b0", "b1"):
        base = sym[f"ro:bteh_{b}"]
        sym[f"ro:b_{b}"] = base
        sym[f"ro:t_{b}"] = base + 1
        sym[f"ro:e_{b}"] = base + 2
        sym[f"ro:h_{b}"] = base + 3
    for b in ("b0", "b1", "b2"):
        sym[f"ro:oaw_{b}"] = sym[f"ro:baloaw_{b}"] + 3

    # 3. CGU-band 2-hit / 3-hit .rodata anchors
    ia_hits = find_all(rodata, b"iamaxFeePerGasmaxPriorityFeePerGas")
    check(len(ia_hits) == 2, f"Expected 2 hits for iamaxFeePerGas..., got {len(ia_hits)}")
    sym["ro:ia_b1"] = rva + ia_hits[0]

    dep_inv = find_all(rodata, b"DepositInvalidated")
    check(len(dep_inv) == 3, f"Expected 3 CGU hits for DepositInvalidated, got {len(dep_inv)}")
    eth_hits = find_all(rodata, b"eth_id_to_deposit_votesfinished_deposits_data")
    for band_idx, anchor in enumerate(dep_inv):
        local = [h for h in eth_hits if anchor - 0x200 <= h < anchor]
        check(len(local) == 1, f"Expected 1 eth_id_to_deposit_votes hit before band {band_idx} anchor")
        base = rva + local[0]
        sym[f"ro:eth_votes_b{band_idx}"] = base
        sym[f"ro:fin_dep_b{band_idx}"] = base + len(b"eth_id_to_deposit_votes")
        sym[f"ro:dvp_b{band_idx}"] = base + len(b"eth_id_to_deposit_votesfinished_deposits_data")
        sym[f"ro:dvs_b{band_idx}"] = sym[f"ro:dvp_b{band_idx}"] + 3
        sym[f"ro:lfd_b{band_idx}"] = sym[f"ro:dvp_b{band_idx}"] + 6

    # 4. Held-out non-bridge ser3 witnesses for CGU panic-path .rodata and .data.rel.ro locations
    drr_va, _, drr_sz = secs[".data.rel.ro"]
    for band_idx, witness_id in ((0, "node115-fp-ser3-dex-registry-29012e0"), (1, "node115-fp-ser3-assets-44a5f70")):
        w = by_id[witness_id]
        check(w.get("component") != "bridge", f"Panic witness {witness_id} must be non-bridge")
        w0 = w.get("prior_candidate", w)
        ref = w0["relocations"]
        doc = json.loads((ROOT / ref["path"]).read_text(encoding="utf-8"))
        cur = doc
        for k in ref["pointer"]:
            cur = cur[k]
        wrels = cur if isinstance(cur, list) else [cur]
        unreach_va = None
        drr_dests = []
        for r in wrels:
            disp = struct.unpack_from("<i", elf, toff + (w["start"] - tva) + r["offset"])[0]
            dest = w["start"] + r["offset"] + 4 + disp
            if rva <= dest < rva + rsz and rodata[dest - rva : dest - rva + 40] == b"internal error: entered unreachable code":
                unreach_va = dest
            elif drr_va <= dest < drr_va + drr_sz:
                drr_dests.append(dest)
        check(unreach_va is not None and len(drr_dests) == 2, f"Failed panic recovery from {witness_id}")
        sym[f"ro:unreachable_b{band_idx}"] = unreach_va
        sym[f"drr:panic1_b{band_idx}"] = drr_dests[0]
        sym[f"drr:panic2_b{band_idx}"] = drr_dests[1]

    # 5. Registered window start VAs (non-peeking registry lookup)
    for w in windows:
        if w.get("target") == "node115":
            sym[f"win:{w['id']}"] = int(w["start"])

    return sym


# Explicit zero-peeking relocation map per window: offset -> symbol key in symbol table
WINDOW_PLANS: dict[str, dict[int, str]] = {
    "node115-fp-ser2-bridge-290c9f0": {
        62: "ro:userstar",
        77: "win:node115-re008-hex-259da10",
        100: "ro:usd_nonce_close",
        118: "win:node115-w20-serde-json-b-2599a10",
        141: "ro:ethid_b0",
        159: "win:node115-w20-serde-json-a-25b1170",
        240: "got:serde_err_5c54800",
        280: "win:node115-coll-w12-231e050",
        316: "win:node115-coll-w12-231e050",
    },
    "node115-fp-ser2-bridge-5925a60": {
        62: "ro:userstar",
        77: "win:node115-re008-bundle-506d150",
        100: "ro:usd_b2",
        118: "win:node115-w20-serde-json-b-508c8e0",
        141: "ro:ethid_b2",
        159: "win:node115-w20-serde-json-b-50860d0",
        240: "got:serde_err_5c54800",
        280: "win:node115-coll-w12-5963a10",
        316: "win:node115-coll-w12-5963a10",
    },
    "node115-fp-ser3-bridge-291f650": {
        84: "ro:b_b0",
        100: "win:node115-w20-serde-json-b-2590810",
        130: "ro:t_b0",
        143: "win:node115-w20-serde-json-b-2590810",
        169: "ro:e_b0",
        182: "win:node115-w5-thinlto-vendored-crates-26077c0",
        250: "win:node115-fp-ser-bridge-291ee60",
        271: "ro:ia_b0",
        284: "win:node115-w20-serde-json-b-2590810",
        306: "ro:h_b0",
        # 322: unregistered callee honestly kept masked
        335: "win:node115-rmp-json-w13-293bcc0",
        363: "got:serde_err_5c54800",
        405: "win:node115-coll-w12-231e050",
        424: "ro:unreachable_b0",
        431: "drr:panic1_b0",
        442: "got:panic_1680e60",
        469: "win:node115-coll-w12-231e050",
        488: "drr:panic2_b0",
        494: "got:panic_1681da0",
    },
    "node115-fp-ser3-bridge-291fcb0": {
        58: "ro:b_b0",
        76: "win:node115-w20-serde-json-b-25a0120",
        107: "ro:t_b0",
        122: "win:node115-w20-serde-json-b-25a0120",
        153: "ro:e_b0",
        168: "win:node115-w20-serde-json-a-25afee0",
        195: "ro:ia_b0",
        210: "win:node115-w20-serde-json-b-25a0120",
        233: "ro:h_b0",
        # 251: unregistered callee honestly kept masked
        287: "ro:close_brace_b0",
        297: "win:node115-revm-w18-2317660",
        325: "got:serde_err_5c54800",
        365: "win:node115-coll-w12-231e050",
    },
    "node115-fp-ser3-bridge-44d3100": {
        84: "ro:b_b1",
        100: "win:node115-w20-serde-json-b-4648c20",
        130: "ro:t_b1",
        143: "win:node115-w20-serde-json-b-4648c20",
        169: "ro:e_b1",
        182: "win:node115-w5-thinlto-vendored-crates-4713ba0",
        250: "win:node115-fp-ser-bridge-44d2b50",
        271: "ro:ia_b1",
        284: "win:node115-w20-serde-json-b-4648c20",
        306: "ro:h_b1",
        # 322: unregistered callee honestly kept masked
        335: "win:node115-rmp-json-w13-44f4f10",
        363: "got:serde_err_5c54800",
        405: "win:node115-coll-w12-43bd910",
        424: "ro:unreachable_b1",
        431: "drr:panic1_b1",
        442: "got:panic_1680e60",
        469: "win:node115-coll-w12-43bd910",
        488: "drr:panic2_b1",
        494: "got:panic_1681da0",
    },
    "node115-fp-ser5-bridge-291ea40": {
        84: "ro:eth_votes_b0",
        97: "win:node115-w5-thinlto-vendored-crates-26077c0",
        165: "win:node115-fp-ser3-consensus-28a7090",
        193: "ro:fin_dep_b0",
        206: "win:node115-fde-twin-25a8f90",
        236: "ro:dvp_b0",
        275: "ro:dvpdznfn",
        288: "win:node115-w5-thinlto-vendored-crates-26077c0",
        388: "win:node115-w20-serde-json-b-293b5a0",
        421: "ro:lfd_b0",
        458: "win:node115-w20-serde-json-b-293b660",
        482: "win:node115-w20-serde-json-b-293b240",
        506: "win:node115-w20-serde-json-b-293af20",
        530: "win:node115-w20-serde-json-b-293bb30",
        554: "win:node115-w20-serde-json-b-293af60",
        587: "ro:baloaw_b0",
        629: "ro:last_pruned",
        642: "win:node115-w20-serde-json-b-2590810",
        667: "ro:oaw_b0",
        680: "win:node115-w20-serde-json-a-25a2440",
        696: "win:node115-w20-serde-json-b-293b8d0",
        720: "win:node115-rmp-json-w13-293bcc0",
        748: "got:serde_err_5c54800",
        767: "ro:unreachable_b0",
        774: "drr:panic1_b0",
        785: "got:panic_1680e60",
        815: "win:node115-coll-w12-231e050",
        854: "win:node115-coll-w12-231e050",
        893: "win:node115-coll-w12-231e050",
        912: "drr:panic2_b0",
        918: "got:panic_1681da0",
    },
    "node115-i3917-bridge-state-ser-44d27a0": {
        84: "ro:eth_votes_b1",
        97: "win:node115-w5-thinlto-vendored-crates-4713ba0",
        165: "win:node115-fp-ser3-consensus-3684bd0",
        193: "ro:fin_dep_b1",
        206: "win:node115-fde-twin-466a3f0",
        236: "ro:dvp_b1",
        282: "ro:dvpdznfn",
        295: "win:node115-w20-serde-json-b-4643ed0",
        319: "win:node115-w20-serde-json-b-44f4590",
        352: "ro:lfd_b1",
        389: "win:node115-w20-serde-json-b-44f4a00",
        413: "win:node115-w20-serde-json-b-44f4830",
        437: "win:node115-w20-serde-json-b-44f4d80",
        461: "win:node115-w20-serde-json-b-44f42e0",
        485: "win:node115-w20-serde-json-b-44f41d0",
        518: "ro:baloaw_b1",
        560: "ro:last_pruned",
        573: "win:node115-w20-serde-json-b-4648c20",
        598: "ro:oaw_b1",
        611: "win:node115-w20-serde-json-b-4649840",
        627: "win:node115-w20-serde-json-b-44f4100",
        651: "win:node115-rmp-json-w13-44f4f10",
        679: "got:serde_err_5c54800",
        721: "win:node115-coll-w12-43bd910",
        740: "ro:unreachable_b1",
        747: "drr:panic1_b1",
        758: "got:panic_1680e60",
        785: "win:node115-coll-w12-43bd910",
        804: "drr:panic2_b1",
        810: "got:panic_1681da0",
    },
    "node115-i3917-bridge-state-serializer-291e600": {
        50: "win:node115-w20-rmp-serde-a-25e7670",
        101: "win:node115-w20-rmp-serde-a-25e7940",
        125: "ro:eth_votes_b0",
        138: "win:node115-w20-rmp-serde-a-25e8750",
        179: "ro:fin_dep_b0",
        192: "win:node115-w20-rmp-serde-a-25e8750",
        519: "ro:dvp_b0",
        532: "win:node115-w20-rmp-serde-a-25e8750",
        581: "ro:dvpdznfn",
        594: "win:node115-w20-rmp-serde-a-25e8750",
        621: "win:node115-w20-rmp-serde-a-25e85a0",
        645: "ro:dvs_b0",
        658: "win:node115-w20-rmp-serde-a-25e8750",
        742: "win:node115-i3917-bridge-tracker-field-293e660",
        770: "win:node115-i3917-bridge-tracker-field-2940ff0",
        798: "win:node115-i3917-bridge-finished-field-293ece0",
        826: "win:node115-i3917-bridge-tracker-field-293e600",
        854: "win:node115-i3917-bridge-tracker-field-293d430",
        878: "ro:baloaw_b0",
        894: "win:node115-rmp-json-w13-2941050",
        918: "ro:last_pruned",
        934: "win:node115-rmp-json-w13-2940900",
        954: "ro:oaw_b0",
        970: "win:node115-ser-w14-293fa60",
    },
    "node115-i3917-bridge-state-serializer-44d2370": {
        50: "win:node115-w20-rmp-serde-a-3d4f6d0",
        101: "win:node115-w20-rmp-serde-a-3d50270",
        125: "ro:eth_votes_b1",
        138: "win:node115-rmp-encode-41c6110",
        179: "ro:fin_dep_b1",
        192: "win:node115-rmp-encode-41c6110",
        519: "ro:dvp_b1",
        532: "win:node115-rmp-encode-41c6110",
        581: "ro:dvpdznfn",
        594: "win:node115-rmp-encode-41c6110",
        648: "ro:dvs_b1",
        661: "win:node115-rmp-encode-41c6110",
        745: "win:node115-i3917-bridge-tracker-field-44fb690",
        773: "win:node115-i3917-bridge-tracker-field-44f7b50",
        801: "win:node115-i3917-bridge-finished-field-44f7d10",
        829: "win:node115-i3917-bridge-tracker-field-44f78f0",
        857: "win:node115-i3917-bridge-tracker-field-44f85b0",
        881: "ro:baloaw_b1",
        897: "win:node115-rmp-json-w13-44fb970",
        925: "win:node115-i3917-bridge-pruned-field-44f6710",
        945: "ro:oaw_b1",
        961: "win:node115-ser-w14-44fb6f0",
    },
    "node115-i3917-bridge-state-serializer-5afb950": {
        50: "win:node115-rmp-encode-57ce100",
        101: "win:node115-rmp-encode-57ceba0",
        125: "ro:eth_votes_b2",
        138: "win:node115-rmp-encode-57cf860",
        179: "ro:fin_dep_b2",
        192: "win:node115-rmp-encode-57cf860",
        519: "ro:dvp_b2",
        532: "win:node115-rmp-encode-57cf860",
        581: "ro:dvpdznfn",
        594: "win:node115-rmp-encode-57cf860",
        621: "win:node115-w5-thinlto-vendored-crates-4e380c0",
        645: "ro:dvs_b2",
        658: "win:node115-rmp-encode-57cf860",
        742: "win:node115-i3917-bridge-tracker-field-5b6b190",
        770: "win:node115-i3917-bridge-tracker-field-5b68d80",
        798: "win:node115-i3917-bridge-finished-field-5b684f0",
        826: "win:node115-i3917-bridge-tracker-field-5b68ec0",
        854: "win:node115-i3917-bridge-tracker-field-5b69340",
        878: "ro:baloaw_b2",
        894: "win:node115-rmp-json-w13-5b692b0",
        922: "win:node115-i3917-bridge-pruned-field-5b6b0f0",
        942: "ro:oaw_b2",
        958: "win:node115-ser-w14-5b6bdb0",
    },
}


def run_rebuild(write: bool = False) -> dict:
    elf = (ROOT / TARGET_REL).read_bytes()
    check(sha256_bytes(elf) == TARGET_SHA, "Target Node #115 SHA-256 mismatch")
    secs = parse_elf_sections(elf)
    tva, toff, _ = secs[".text"]

    registry = byte_progress.load_registry(ROOT)
    windows = registry["windows"]
    sym = build_symbol_table(elf, secs, windows)

    inputs = json.loads((PACKET_DIR / "inputs.json").read_text(encoding="utf-8"))
    check(inputs["target_sha256"] == TARGET_SHA, "inputs.json target SHA mismatch")
    check(len(inputs["windows"]) == len(WINDOW_PLANS), "Window count mismatch vs WINDOW_PLANS")

    placed_chunks: list[bytes] = []
    records: list[dict] = []
    placed_off = 0
    total_bytes = 0
    total_before_raw = 0
    total_after_raw = 0
    total_placed_rels = 0
    total_remaining_rels = 0

    for item in inputs["windows"]:
        wid = item["id"]
        va = int(item["start"])
        end = int(item["end"])
        sz = end - va
        tbody = elf[toff + va - tva : toff + end - tva]
        check(sha256_bytes(tbody) == item["target_body_sha256"], f"Target body SHA mismatch for {wid}")

        src_raw = (ROOT / item["source"]["path"]).read_bytes()
        if item["source"]["encoding"] == "hex":
            src_raw = bytes.fromhex(src_raw.decode("ascii"))
        src_off = int(item["source"]["offset"])
        body = src_raw[src_off : src_off + sz]
        check(sha256_bytes(body) == item["source"]["body_sha256"], f"Pinned source SHA mismatch for {wid}")

        plan = WINDOW_PLANS[wid]
        placed = bytearray(body)
        placements = []
        remaining = []
        for r in item["relocations"]:
            off = int(r["offset"])
            if off in plan:
                skey = plan[off]
                check(skey in sym, f"Missing symbol {skey} for {wid}@{off}")
                dest_va = sym[skey]
                disp = dest_va + int(r["addend"]) - (va + off)
                packed = struct.pack("<i", disp)
                # Strict verification: zero-peeking prediction must equal target bytes
                check(packed == tbody[off : off + 4], f"Zero-peeking prediction mismatch on {wid}@{off} ({skey})")
                # Negative control: +8B shift must NOT equal target bytes
                check(struct.pack("<i", disp + 8) != tbody[off : off + 4], f"+8B shift failed on {wid}@{off}")
                placed[off : off + 4] = packed
                placements.append(
                    {
                        "offset": off,
                        "kind": r["kind"],
                        "width": r["width"],
                        "addend": r["addend"],
                        "witness": skey,
                        "target_va": dest_va,
                    }
                )
            else:
                remaining.append(r)

        placed_bytes = bytes(placed)
        # Verify 0 non-relocation diffs after placement
        rem_mask = {r["offset"] + k for r in remaining for k in range(r["width"])}
        diffs = [i for i in range(sz) if i not in rem_mask and placed_bytes[i] != tbody[i]]
        check(len(diffs) == 0, f"{wid} has {len(diffs)} post-placement diffs: {diffs[:10]}")

        # Negative controls: 1-bit flip and reversal must fail
        flipped = bytearray(placed_bytes)
        flipped[0] ^= 1
        check(bytes(flipped) != tbody, f"1-bit flip control failed on {wid}")
        check(placed_bytes[::-1] != tbody, f"Reversal control failed on {wid}")

        before_raw = sum(1 for i in range(sz) if body[i] == tbody[i])
        after_raw = sum(1 for i in range(sz) if placed_bytes[i] == tbody[i])
        check(after_raw > before_raw, f"Expected raw-equal gain on {wid}")

        placed_chunks.append(placed_bytes)
        total_bytes += sz
        total_before_raw += before_raw
        total_after_raw += after_raw
        total_placed_rels += len(placements)
        total_remaining_rels += len(remaining)

        records.append(
            {
                "id": wid,
                "start": va,
                "end": end,
                "size": sz,
                "target_body_sha256": item["target_body_sha256"],
                "source_offset": placed_off,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "before_raw_equal_bytes": before_raw,
                "after_raw_equal_bytes": after_raw,
                "raw_equal_gain_bytes": after_raw - before_raw,
                "relocations_placed": len(placements),
                "relocations_remaining": len(remaining),
                "placements": placements,
                "relocations": remaining,
            }
        )
        placed_off += sz

    placed_blob = b"".join(placed_chunks)
    comparison = {
        "schema_version": 1,
        "packet": "RE-011-i3917-bridge-remaining-serializer-relocations",
        "component": "bridge",
        "issue": 3917,
        "target": TARGET_REL,
        "target_sha256": TARGET_SHA,
        "summary": {
            "window_count": len(records),
            "total_bytes": total_bytes,
            "before_raw_equal_bytes": total_before_raw,
            "after_raw_equal_bytes": total_after_raw,
            "raw_equal_gain_bytes": total_after_raw - total_before_raw,
            "newly_raw_equal_windows": sum(1 for r in records if r["relocations_remaining"] == 0),
            "relocations_placed": total_placed_rels,
            "relocations_remaining": total_remaining_rels,
            "relocations_rejected": 0,
            "non_reloc_diffs": 0,
            "placed_bin_sha256": sha256_bytes(placed_blob),
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")

    if write:
        (PACKET_DIR / "placed.bin").write_bytes(placed_blob)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    else:
        check((PACKET_DIR / "placed.bin").read_bytes() == placed_blob, "placed.bin mismatch")
        check((PACKET_DIR / "comparison.json").read_bytes() == comp_bytes, "comparison.json mismatch")

    # Staged component-scoped byte_progress.load_coverage verification
    work_dir = ROOT / "work"
    work_dir.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work_dir, prefix="bridge-w3-cov-") as td:
        staged_wins = []
        for idx, rec in enumerate(records):
            win = {
                "id": rec["id"],
                "target": "node115",
                "component": "bridge",
                "evidence": f"{PACKET_REL}/comparison.json",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["source_body_sha256"],
                },
            }
            if rec["relocations"]:
                win["relocations"] = {
                    "path": f"{PACKET_REL}/comparison.json",
                    "pointer": ["records", idx, "relocations"],
                }
            staged_wins.append(win)
        staged = {
            "schema_version": 1,
            "targets": {"node115": registry["targets"]["node115"]},
            "evidence_sha256": {
                f"{PACKET_REL}/placed.bin": sha256_bytes(placed_blob),
                f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
            },
            "windows": staged_wins,
        }
        reg_path = Path(td) / "staged-byte-windows.json"
        reg_path.write_text(json.dumps(staged, sort_keys=True), encoding="utf-8")
        cov = byte_progress.load_coverage(
            ROOT,
            str(reg_path.relative_to(ROOT)),
            json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"],
        )
        bcov = cov["components"]["bridge"]
        check(bcov["windows"] == len(records), f"Expected {len(records)} staged windows")
        check(bcov["bytes"] == total_bytes, f"Expected {total_bytes} staged B")
        check(bcov["raw_equal_bytes"] == total_after_raw, f"Expected {total_after_raw} raw-equal B")
        check(bcov["raw_equal_windows"] == comparison["summary"]["newly_raw_equal_windows"], "raw_equal_windows mismatch")
        check(bcov["relocation_qualified_windows"] == len(records), "Expected all relocation-qualified")

    return comparison


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    comp = run_rebuild(write=args.write)
    s = comp["summary"]
    print(
        f"VERIFIED RE-011-i3917-bridge-remaining-serializer-relocations: {s['window_count']} windows, "
        f"{s['relocations_placed']}/{s['relocations_placed'] + s['relocations_remaining']} relocs placed "
        f"(+{s['raw_equal_gain_bytes']} raw-equal B -> {s['after_raw_equal_bytes']}/{s['total_bytes']} B, "
        f"{s['newly_raw_equal_windows']} newly 100% raw-equal), 0 diffs"
    )


if __name__ == "__main__":
    main()
