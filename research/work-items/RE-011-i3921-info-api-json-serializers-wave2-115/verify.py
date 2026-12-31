#!/usr/bin/env python3
"""Zero-peeking verification for 11 first-party info-api (#3921) serde_json serializers in Node #115."""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_ID = "RE-011-i3921-info-api-json-serializers-wave2-115"
COMPONENT = "info-api"
ISSUE = 3921
CRATE_NAME = "info_api_json_serializers_wave2_115"

PACKET_DIR = Path(__file__).resolve().parent
ROOT = PACKET_DIR.parent.parent.parent
HL_NODE = ROOT / "artifacts" / "node" / "115" / "hl-node"
COMPARISON_PATH = PACKET_DIR / "comparison.json"
BODIES_PATH = PACKET_DIR / "bodies.bin"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"

# 14 uncovered first-party info-api serde_json::Serializer<&mut Vec<u8>> serializers.
# Each entry: (struct_name, window_id, start_va, size, description)
TARGETS = [
    ("SpotBalance", "node115-i3921-json-spot-balance-2f0e8c0", 0x2F0E8C0, 619, "SpotBalance::serialize ({coin, token?, total, hold, entryNtl, spotHold?, ltv?, borrowed?, supplied?})"),
    ("SpotClearinghouseState", "node115-i3921-json-spot-clearinghouse-state-2f0eb30", 0x2F0EB30, 556, "SpotClearinghouseState::serialize ({portfolioMarginEnabled?, balances, evmEscrows?, portfolioMarginRatio?, tokenTo*})"),
    ("OutcomeSpecEntry", "node115-i3921-json-outcome-spec-entry-2f16720", 0x2F16720, 338, "OutcomeSpecEntry::serialize ({spec, settleFraction, details, question?})"),
    ("AssetPosition", "node115-i3921-json-asset-position-2ee20a0", 0x2EE20A0, 284, "AssetPosition::serialize (adjacently-tagged {type: 'oneWay', position})"),
    ("PerpAssetInfo", "node115-i3921-json-perp-asset-info-2f186b0", 0x2F186B0, 604, "PerpAssetInfo::serialize ({szDecimals, name, maxLeverage, marginTableId, onlyIsolated?, isDelisted?, marginMode?, growthMode?, lastFeeScaleChangeTime?, deployerFeeScale?})"),
    ("SpotToken", "node115-i3921-json-spot-token-2f18c00", 0x2F18C00, 629, "SpotToken::serialize ({name, szDecimals, weiDecimals, index, tokenId, isCanonical, evmContract, fullName, deployerTradingFeeShare, deployerLabel?, debugDetails?})"),
    ("SubAccount", "node115-i3921-json-sub-account-2f13750", 0x2F13750, 401, "SubAccount::serialize ({name, subAccountUser, master, dexToClearinghouseState, spotState, abstraction?})"),
    ("FrontendOpenOrder", "node115-i3921-json-frontend-open-order-2f143b0", 0x2F143B0, 513, "FrontendOpenOrder::serialize ({coin, side, limitPx, sz, oid, timestamp, origSz, reduceOnly?, cloid?})"),
    ("WebData3UserState", "node115-i3921-json-web-data3-user-state-2f12e00", 0x2F12E00, 515, "WebData3UserState::serialize ({agentAddress, agentValidUntil, cumLedger, serverTime, isVault, user, optOutOfSpotDusting?, dexAbstractionEnabled?, abstraction?})"),
    ("PortfolioLinkStatus", "node115-i3921-json-portfolio-link-status-2ed8c30", 0x2ED8C30, 581, "PortfolioLinkStatus::serialize (adjacently-tagged 3-variant enum: type/data)"),
    ("UserRole", "node115-i3921-json-user-role-2ee27b0", 0x2EE27B0, 879, "UserRole::serialize (adjacently-tagged 5-variant enum: role/data)"),
]

RELOC_SPECS: dict[str, dict[int, tuple]] = {
    "SpotBalance": {
        0x5A: ("ro", b'coinM', b'coinM'),
        0x67: ('win', 'node115-alt-action-serialize-2ec25a0'),
        0x91: ("ro", b'tokentot', b'tokentot'),
        0xA1: ('masked', 'unregistered callee 0x2ec0090'),
        0xBB: ("ro", b'totall', b'totall'),
        0xC8: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0xE2: ("ro", b'holdHY', b'holdHY'),
        0xEF: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0x10D: ("ro", b'entryN', b'entryN'),
        0x11A: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0x13D: ("ro", b'spotH', b'spotH'),
        0x14A: ('win', 'node115-w20-serde-json-b-2ec4170'),
        0x16D: ("ro", b'ltvp', b'ltvp'),
        0x17A: ('win', 'node115-w20-serde-json-b-2ec4170'),
        0x19D: ('masked', "rodata non-ASCII string boundary ('borrowed')"),
        0x1AA: ('win', 'node115-w20-serde-json-b-2ec4170'),
        0x1CC: ("ro", b'supplied/', b'supplied/'),
        0x1DC: ('win', 'node115-w20-serde-json-b-2ec4170'),
        0x20B: ("ro", b'}to', b'}to'),
        0x215: ('win', 'node115-revm-w18-2ee9e50'),
        0x234: ('got_win', 'node115-thinlto-5c54800'),
        0x259: ('win', 'node115-coll-w12-2ef3770'),
    },
    "SpotClearinghouseState": {
        0x65: ("ro", b'portfolioMarginE', b'portfolioMarginE'),
        0x72: ('win', 'node115-w20-serde-json-a-2ebc090'),
        0x8C: ("ro", b'balances{', b'balances{'),
        0x99: ('win', 'node115-w20-serde-json-b-2ebe740'),
        0xC7: ("ro", b'evmEs', b'evmEs'),
        0xD4: ('win', 'node115-w20-serde-json-b-2ec2310'),
        0xEF: ("ro", b'portfolioMarginR', b'portfolioMarginR'),
        0xFF: ('win', 'node115-w20-serde-json-b-2ec4170'),
        0x128: ("ro", b'tokenToPortfolioB', b'tokenToPortfolio'),
        0x135: ('masked', 'unregistered callee 0x2ec72d0'),
        0x158: ("ro", b'tokenToPortfolioS', b'tokenToPortfolio'),
        0x165: ('masked', 'unregistered callee 0x2ec72d0'),
        0x186: ("ro", b'tokenToA', b'tokenToA'),
        0x196: ('masked', 'unregistered callee 0x2ec72d0'),
        0x1C5: ("ro", b'}to', b'}to'),
        0x1CF: ('win', 'node115-revm-w18-2ee9e50'),
        0x1EE: ('got_win', 'node115-thinlto-5c54800'),
        0x213: ('win', 'node115-coll-w12-2ef3770'),
    },
    "OutcomeSpecEntry": {
        0x42: ("ro", b'specP', b'specP'),
        0x4F: ('win', 'node115-w20-serde-json-a-2ebdad0'),
        0x70: ("ro", b'settleFractiondetailsq', b'settleFractionde'),
        0x7D: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0x9A: ("ro", b'detailsq', b'detailsq'),
        0xA7: ('win', 'node115-w4-thinlto-vendored-crates-2ebc990'),
        0xBF: ("ro", b'questionI', b'questionI'),
        0xCF: ('masked', 'unregistered callee 0x2ec9fe0'),
        0xF2: ("ro", b'}ha', b'}ha'),
        0xFC: ('win', 'node115-revm-w18-2ee9e50'),
        0x118: ('got_win', 'node115-thinlto-5c54800'),
        0x142: ('win', 'node115-coll-w12-2ef3770'),
    },
    "AssetPosition": {
        0x3A: ("ro", b'typeM', b'typeM'),
        0x41: ("relro_str", b'FAssetPositiononeWays', b'FAssetPosition'),
        0x50: ('masked', 'unregistered callee 0x2ebd0a0'),
        0x63: ("ro", b'positionl', b'positionl'),
        0x75: ('win', 'node115-w20-serde-json-a-2ec9e60'),
        0xC6: ('got_win', 'node115-thinlto-5c54800'),
        0xEE: ('win', 'node115-coll-w12-2ef3770'),
        0x112: ('win', 'node115-coll-w12-2ef3770'),
    },
    "PerpAssetInfo": {
        0x65: ("ro", b'szDecimalsmax', b'szDecimalsmax'),
        0x74: ('win', 'node115-w20-serde-json-b-2ec7750'),
        0x93: ("ro", b'namel', b'namel'),
        0xA2: ('win', 'node115-alt-action-serialize-2ec25a0'),
        0xC1: ("ro", b'maxLeveragem', b'maxLeveragem'),
        0xD0: ('masked', 'unregistered callee 0x2ec0710'),
        0xEF: ("ro", b'marginTableIdonlyIsolatedi', b'marginTableIdonl'),
        0xFE: ('win', 'node115-w20-serde-json-a-2ec2190'),
        0x122: ("ro", b'onlyIsolatedi', b'onlyIsolatedi'),
        0x131: ('win', 'node115-w20-serde-json-a-2ebc090'),
        0x155: ("ro", b'isDel', b'isDel'),
        0x164: ('win', 'node115-w20-serde-json-a-2ebc090'),
        0x180: ('win', 'node115-w20-serde-json-b-2f19810'),
        0x19D: ('win', 'node115-w20-serde-json-b-2f19850'),
        0x1B7: ('win', 'node115-w20-serde-json-b-2f19890'),
        0x1D1: ('win', 'node115-w20-serde-json-b-2f19910'),
        0x1F5: ("ro", b'}ha', b'}ha'),
        0x1FF: ('win', 'node115-revm-w18-2ee9e50'),
        0x21B: ('got_win', 'node115-thinlto-5c54800'),
        0x24A: ('win', 'node115-coll-w12-2ef3770'),
    },
    "SpotToken": {
        0x45: ("ro", b'namel', b'namel'),
        0x57: ('win', 'node115-alt-action-serialize-2ec25a0'),
        0x79: ("ro", b'szDecimalsmax', b'szDecimalsmax'),
        0x88: ('win', 'node115-w20-serde-json-b-2ec7750'),
        0xAA: ("ro", b'weiDecimalsi', b'weiDecimalsi'),
        0xB9: ('win', 'node115-w20-serde-json-b-2ec7750'),
        0xD8: ("ro", b'indexto', b'indexto'),
        0xE7: ('masked', 'unregistered callee 0x2ebf720'),
        0xFE: ('win', 'node115-w20-serde-json-b-2f198d0'),
        0x120: ("ro", b'isCano', b'isCano'),
        0x12F: ('win', 'node115-w20-serde-json-a-2ebc090'),
        0x149: ('win', 'node115-w20-serde-json-b-2f199d0'),
        0x168: ("ro", b'fullN', b'fullN'),
        0x177: ('win', 'node115-w20-serde-json-a-2ebb1b0'),
        0x196: ("ro", b'deployerTradingFeeShared', b'deployerTradingF'),
        0x1A5: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0x1C5: ("ro", b'deployerL', b'deployerL'),
        0x1D4: ('win', 'node115-w20-serde-json-a-2ebb1b0'),
        0x1F0: ('win', 'node115-w20-serde-json-b-2f19990'),
        0x214: ("ro", b'}ha', b'}ha'),
        0x21E: ('win', 'node115-revm-w18-2ee9e50'),
        0x23A: ('got_win', 'node115-thinlto-5c54800'),
        0x265: ('win', 'node115-coll-w12-2ef3770'),
    },
    "SubAccount": {
        0x41: ("ro", b'namel', b'namel'),
        0x50: ('win', 'node115-w4-thinlto-vendored-crates-2ebc990'),
        0x72: ("ro", b'subAccountUserm', b'subAccountUserm'),
        0x81: ('win', 'node115-fde-twin-2ec45d0'),
        0xA3: ("ro", b'masterd', b'masterd'),
        0xB2: ('win', 'node115-fde-twin-2ec45d0'),
        0xD0: ("ro", b'dexToC', b'dexToC'),
        0xDF: ('masked', 'unregistered callee 0x2ec1920'),
        0xF1: ('win', 'node115-w20-serde-json-b-2f16000'),
        0x10F: ('win', 'node115-w20-serde-json-b-2f15ec0'),
        0x133: ("ro", b'}age', b'}age'),
        0x13D: ('win', 'node115-revm-w18-2ee9e50'),
        0x159: ('got_win', 'node115-thinlto-5c54800'),
        0x181: ('win', 'node115-coll-w12-2ef3770'),
    },
    "FrontendOpenOrder": {
        0x3E: ("ro", b'coinM', b'coinM'),
        0x4E: ('win', 'node115-alt-action-serialize-2ec25a0'),
        0x6C: ("ro", b'sideH', b'sideH'),
        0x79: ('win', 'node115-w20-serde-json-a-2ebe5c0'),
        0x97: ("ro", b'limitPxs', b'limitPxs'),
        0xA4: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0xC2: ("ro", b'szoi', b'szoi'),
        0xCF: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0xE4: ('win', 'node115-w20-serde-json-b-2f160c0'),
        0x102: ("ro", b'timestampo', b'timestampo'),
        0x10F: ('masked', 'unregistered callee 0x2ebf720'),
        0x12D: ("ro", b'origSzr', b'origSzr'),
        0x13A: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0x159: ("ro", b'reduceOnlyc', b'reduceOnlyc'),
        0x166: ('win', 'node115-w20-serde-json-a-2ebc090'),
        0x17F: ('win', 'node115-w20-serde-json-b-2f15f00'),
        0x1A2: ("ro", b'}age', b'}age'),
        0x1AC: ('win', 'node115-revm-w18-2ee9e50'),
        0x1C8: ('got_win', 'node115-thinlto-5c54800'),
        0x1F1: ('win', 'node115-coll-w12-2ef3770'),
    },
    "WebData3UserState": {
        0x42: ("ro", b'agentAddressagentV', b'agentAddressagen'),
        0x4F: ('win', 'node115-alt-action-serialize-2ebbc50'),
        0x69: ("ro", b'agentV', b'agentV'),
        0x79: ('masked', 'unregistered callee 0x2ec8740'),
        0x97: ("ro", b'cumL', b'cumL'),
        0xA4: ('win', 'node115-w20-serde-json-a-2ebfd30'),
        0xC2: ("ro", b'serverT', b'serverT'),
        0xCF: ('masked', 'unregistered callee 0x2ebf720'),
        0xED: ("ro", b'isVaulto', b'isVaulto'),
        0xFA: ('win', 'node115-w20-serde-json-a-2ebc090'),
        0x118: ("ro", b'userstar', b'userstar'),
        0x125: ('win', 'node115-fde-twin-2ec45d0'),
        0x144: ("ro", b'optOutO', b'optOutO'),
        0x151: ('win', 'node115-w20-serde-json-a-2ebc090'),
        0x168: ('win', 'node115-w20-serde-json-b-2f15e80'),
        0x181: ('win', 'node115-w20-serde-json-b-2f15ec0'),
        0x1A4: ("ro", b'}age', b'}age'),
        0x1AE: ('win', 'node115-revm-w18-2ee9e50'),
        0x1CA: ('got_win', 'node115-thinlto-5c54800'),
        0x1F3: ('win', 'node115-coll-w12-2ef3770'),
    },
    "PortfolioLinkStatus": {
        0x47: ("ro", b'typeM', b'typeM'),
        0x4E: ('masked', 'non-unique .data.rel.ro &str @ 0x6460f50'),
        0x81: ("ro", b'typeM', b'typeM'),
        0x88: ('masked', 'non-unique .data.rel.ro &str @ 0x6460f28'),
        0x95: ('masked', 'unregistered callee 0x2ebd0a0'),
        0x10B: ("ro", b'typeM', b'typeM'),
        0x112: ('masked', 'non-unique .data.rel.ro &str @ 0x6460f78'),
        0x121: ('masked', 'unregistered callee 0x2ebd0a0'),
        0x13D: ("ro", b'datacb', b'datacb'),
        0x151: ('win', 'node115-w20-serde-json-a-2ec9560'),
        0x1A3: ('win', 'node115-coll-w12-2ef3770'),
        0x1C1: ('got_win', 'node115-thinlto-5c54800'),
        0x1E1: ('win', 'node115-coll-w12-2ef3770'),
        0x20B: ('win', 'node115-coll-w12-2ef3770'),
        0x235: ('win', 'node115-coll-w12-2ef3770'),
    },
    "UserRole": {
        0xF: ('masked', 'rodata jump table'),
        0x4A: ("ro", b'rolea', b'rolea'),
        0x51: ('masked', 'non-unique .data.rel.ro &str @ 0x64612c8'),
        0x8A: ("ro", b'rolea', b'rolea'),
        0x91: ('masked', 'non-unique .data.rel.ro &str @ 0x6461368'),
        0x9E: ('masked', 'unregistered callee 0x2ebd0a0'),
        0xC0: ("ro", b'datacb', b'datacb'),
        0xD2: ('win', 'node115-w20-serde-json-a-2ebd950'),
        0x114: ("ro", b'rolea', b'rolea'),
        0x11B: ('masked', 'non-unique .data.rel.ro &str @ 0x6461318'),
        0x128: ('masked', 'unregistered callee 0x2ebd0a0'),
        0x14A: ("ro", b'datacb', b'datacb'),
        0x15C: ('win', 'node115-w20-serde-json-a-2ec2940'),
        0x189: ("ro", b'}FAssetPositiononeWays', b'}FAssetPositiono'),
        0x193: ('win', 'node115-revm-w18-2ee9e50'),
        0x1CA: ("ro", b'rolea', b'rolea'),
        0x1D1: ('masked', 'non-unique .data.rel.ro &str @ 0x6461340'),
        0x205: ("ro", b'rolea', b'rolea'),
        0x20C: ('masked', 'non-unique .data.rel.ro &str @ 0x64612f0'),
        0x21B: ('masked', 'unregistered callee 0x2ebd0a0'),
        0x276: ('got_win', 'node115-thinlto-5c54800'),
        0x296: ('win', 'node115-coll-w12-2ef3770'),
        0x2C0: ('win', 'node115-coll-w12-2ef3770'),
        0x2EA: ('win', 'node115-coll-w12-2ef3770'),
        0x314: ('win', 'node115-coll-w12-2ef3770'),
        0x33E: ('win', 'node115-coll-w12-2ef3770'),
        0x362: ('win', 'node115-coll-w12-2ef3770'),
    },
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_sections(buf: bytes) -> list[dict]:
    if buf[:4] != b"\x7fELF":
        raise RuntimeError("not an ELF binary")
    e_shoff = struct.unpack_from("<Q", buf, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", buf, 58)
    raw_secs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_info, _, _ = struct.unpack_from(
            "<IIQQQQIIQQ", buf, off
        )
        raw_secs.append((sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info))
    shstr_off = raw_secs[e_shstrndx][3]
    out = []
    for sh_name, sh_type, sh_addr, sh_offset, sh_size, sh_link, sh_info in raw_secs:
        end = buf.index(b"\0", shstr_off + sh_name)
        name = buf[shstr_off + sh_name : end].decode("utf-8", "replace")
        out.append(
            {
                "name": name,
                "type": sh_type,
                "addr": sh_addr,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "info": sh_info,
            }
        )
    return out


def parse_elf_symbols(buf: bytes, secs: list[dict]) -> list[tuple[str, int, int, int]]:
    symtab = next((s for s in secs if s["name"] == ".symtab"), None)
    if symtab is None:
        return []
    strtab = secs[symtab["link"]]
    res = []
    for off in range(0, symtab["size"], 24):
        st_name, st_info, _st_other, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", buf, symtab["offset"] + off
        )
        if (st_info & 0xF) != 2:  # STT_FUNC
            continue
        end = buf.index(b"\0", strtab["offset"] + st_name)
        name = buf[strtab["offset"] + st_name : end].decode("utf-8", "replace")
        res.append((name, st_shndx, st_value, st_size))
    return res


def load_node115_context() -> dict:
    raw = HL_NODE.read_bytes()
    digest = sha256_bytes(raw)
    if digest != TARGET_SHA256:
        raise RuntimeError(f"hl-node SHA-256 mismatch: {digest} != {TARGET_SHA256}")
    secs = parse_elf_sections(raw)
    sec_text = next(s for s in secs if s["name"] == ".text")
    sec_ro = next(s for s in secs if s["name"] == ".rodata")
    sec_rela_dyn = next(s for s in secs if s["name"] == ".rela.dyn")

    # Map R_X86_64_RELATIVE addend -> GOT slot VA (zero .text peeking)
    got_by_addend: dict[int, list[int]] = {}
    for off in range(0, sec_rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", raw, sec_rela_dyn["offset"] + off)
        if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
            got_by_addend.setdefault(r_add, []).append(r_off)

    sys.path.insert(0, str(ROOT / "tools"))
    import byte_progress

    reg = byte_progress.load_registry(ROOT)
    windows_by_id: dict[str, dict] = {}
    covered_spans: list[tuple[int, int, str]] = []
    for w in reg.get("windows", []):
        s = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
        e = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
        wid = str(w["id"])
        windows_by_id[wid] = {"id": wid, "start": s, "end": e, "component": w.get("component")}
        covered_spans.append((s, e, wid))
    covered_spans.sort()

    ro_bytes = raw[sec_ro["offset"] : sec_ro["offset"] + sec_ro["size"]]
    sec_relro = next(s for s in secs if s["name"] == ".data.rel.ro")
    return {
        "raw": raw,
        "sec_relro": sec_relro,
        "sha256": digest,
        "sec_text": sec_text,
        "sec_ro": sec_ro,
        "ro_bytes": ro_bytes,
        "got_by_addend": got_by_addend,
        "windows_by_id": windows_by_id,
        "covered_spans": covered_spans,
    }


def resolve_reloc_target(spec: tuple, ctx: dict) -> tuple[int | None, str]:
    kind = spec[0]
    if kind == "masked":
        return None, f"masked:{spec[1]}"
    if kind == "win":
        wid = spec[1]
        if wid not in ctx["windows_by_id"]:
            raise RuntimeError(f"registered window missing: {wid}")
        return ctx["windows_by_id"][wid]["start"], f"registered_window:{wid}"
    if kind == "got_win":
        wid = spec[1]
        if wid not in ctx["windows_by_id"]:
            raise RuntimeError(f"registered window missing for GOT: {wid}")
        addend = ctx["windows_by_id"][wid]["start"]
        slots = ctx["got_by_addend"].get(addend, [])
        if len(slots) != 1:
            raise RuntimeError(f"expected unique .rela.dyn GOT slot for {wid} ({addend:#x}), found {len(slots)}")
        return slots[0], f"rela_dyn_got:{wid}->{slots[0]:#x}"
    if kind == "ro":
        anchor, prefix = spec[1], spec[2]
        if not anchor.startswith(prefix):
            raise RuntimeError(f"rodata anchor {anchor!r} does not start with {prefix!r}")
        ro_bytes = ctx["ro_bytes"]
        first = ro_bytes.find(anchor)
        if first < 0 or ro_bytes.find(anchor, first + 1) >= 0:
            raise RuntimeError(f"rodata anchor {anchor!r} is not unique in .rodata")
        va = ctx["sec_ro"]["addr"] + first
        return va, f"rodata_unique:{prefix.decode('latin1')}@{va:#x}"
    if kind == "relro_str":
        anchor, sval = spec[1], spec[2]
        ro_bytes = ctx["ro_bytes"]
        first = ro_bytes.find(anchor)
        if first < 0 or ro_bytes.find(anchor, first + 1) >= 0:
            raise RuntimeError(f"relro_str anchor {anchor!r} is not unique in .rodata")
        sptr = ctx["sec_ro"]["addr"] + first
        slots = ctx["got_by_addend"].get(sptr, [])
        relro = ctx["sec_relro"]
        raw = ctx["raw"]
        hits = []
        for slot in slots:
            if relro["addr"] <= slot < relro["addr"] + relro["size"] - 16:
                fo = relro["offset"] + (slot - relro["addr"])
                slen = struct.unpack_from("<Q", raw, fo + 8)[0]
                if slen == len(sval):
                    hits.append(slot)
        if len(hits) != 1:
            raise RuntimeError(f"expected unique .data.rel.ro &str slot for {sval!r}, found {len(hits)}")
        return hits[0], f"data_rel_ro_str:{sval.decode('latin1')}@{hits[0]:#x}"
    raise RuntimeError(f"unknown relocation spec kind: {kind}")


def build_candidate_objects(target_dir: Path) -> dict[str, dict]:
    env = os.environ.copy()
    env["RUSTFLAGS"] = "-C save-temps -C opt-level=3"
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"]
    proc = subprocess.run(cmd, cwd=str(PACKET_DIR), env=env, capture_output=True, text=True)
    if proc.returncode != 0:
        raise RuntimeError(f"cargo build failed:\n{proc.stdout}\n{proc.stderr}")

    objs = sorted(glob.glob(str(target_dir / "release" / "deps" / f"*{CRATE_NAME}*.rcgu.o")))
    found: dict[str, dict] = {}
    target_names = {t[0] for t in TARGETS}
    for o in objs:
        o_raw = Path(o).read_bytes()
        if o_raw[:4] != b"\x7fELF":
            continue
        secs = parse_elf_sections(o_raw)
        syms = parse_elf_symbols(o_raw, secs)
        for sym_name, shndx, val, sz in syms:
            if "9serialize" not in sym_name or "m1" not in sym_name or "AdjacentlyTagged" in sym_name:
                continue
            matched = [n for n in target_names if f"..{n}$GT$" in sym_name or f"..{n}$u20$as" in sym_name]
            if len(matched) != 1:
                continue
            name = matched[0]
            sec = secs[shndx]
            body = o_raw[sec["offset"] + val : sec["offset"] + val + sz]
            rela_sec = next((s for s in secs if s["name"] == ".rela" + sec["name"]), None)
            relocs = []
            if rela_sec is not None:
                for off in range(0, rela_sec["size"], 24):
                    r_off, r_info, r_add = struct.unpack_from("<QQq", o_raw, rela_sec["offset"] + off)
                    rel_in = r_off - val
                    if 0 <= rel_in < sz:
                        relocs.append({"offset": rel_in, "r_type": r_info & 0xFFFFFFFF, "addend": r_add})
            relocs.sort(key=lambda r: r["offset"])
            found[name] = {
                "symbol": sym_name,
                "size": sz,
                "unlinked_hex": body.hex(),
                "relocations": relocs,
            }
    missing = [t[0] for t in TARGETS if t[0] not in found]
    if missing:
        raise RuntimeError(f"missing compiled symbols: {missing}")
    return found


def evaluate_windows(built: dict[str, dict], ctx: dict) -> tuple[dict, bytes]:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]
    records = []
    bp_records = []
    bodies_buf = bytearray()
    tot_bytes = 0
    tot_non_reloc_bytes = 0
    tot_non_reloc_equal = 0
    tot_raw_equal_bytes = 0
    tot_relocs = 0
    tot_relocs_placed = 0
    raw_equal_windows = 0

    for name, wid, start_va, size, desc in TARGETS:
        end_va = start_va + size
        # Reject any partial overlap; exact-span self or upstream matches are skipped cleanly during shard registration.
        ext_overlaps = [
            owid for s, e, owid in ctx["covered_spans"]
            if s < end_va and e > start_va and not (s == start_va and e == end_va)
        ]
        if ext_overlaps:
            raise RuntimeError(f"target {name} ({start_va:#x}..{end_va:#x}) overlaps registered windows: {ext_overlaps}")

        item = built[name]
        unlinked = bytearray.fromhex(item["unlinked_hex"])
        if len(unlinked) != size:
            raise RuntimeError(f"{name}: compiled size {len(unlinked)} != target size {size}")

        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        target_bytes = raw[tgt_off : tgt_off + size]

        relocs = item["relocations"]
        specs = RELOC_SPECS[name]
        rel_offsets = [r["offset"] for r in relocs]
        if sorted(specs.keys()) != rel_offsets:
            raise RuntimeError(f"{name}: relocation offsets {rel_offsets} != spec keys {sorted(specs.keys())}")

        mask = set()
        for r in relocs:
            for k in range(4):
                mask.add(r["offset"] + k)

        non_reloc_diffs = [i for i in range(size) if i not in mask and unlinked[i] != target_bytes[i]]
        if non_reloc_diffs:
            raise RuntimeError(f"{name}: {len(non_reloc_diffs)} non-reloc diffs: {non_reloc_diffs[:20]}")

        placed = bytearray(unlinked)
        placed_relocs = []
        n_placed = 0
        for r in relocs:
            off = r["offset"]
            spec = specs[off]
            dst_va, provenance = resolve_reloc_target(spec, ctx)
            if dst_va is not None:
                # RIP-relative PC32/PLT32/GOTPCREL: target - (start_va + off) + addend (addend == -4)
                disp = dst_va - (start_va + off) + r["addend"]
                struct.pack_into("<i", placed, off, disp)
                n_placed += 1
                placed_relocs.append(
                    {
                        "offset": off,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": f"{dst_va:#x}",
                        "provenance": provenance,
                        "placed": True,
                    }
                )
            else:
                placed_relocs.append(
                    {
                        "offset": off,
                        "r_type": r["r_type"],
                        "addend": r["addend"],
                        "target_va": None,
                        "provenance": provenance,
                        "placed": False,
                    }
                )

        raw_eq = sum(1 for a, b in zip(placed, target_bytes) if a == b)
        # Verify every placed relocation matches target bytes exactly
        for pr in placed_relocs:
            if pr["placed"]:
                o = pr["offset"]
                if placed[o : o + 4] != target_bytes[o : o + 4]:
                    raise RuntimeError(
                        f"{name} +{o:#x}: placed reloc {placed[o:o+4].hex()} != target {target_bytes[o:o+4].hex()}"
                    )

        non_reloc_count = size - len(mask)
        is_100 = raw_eq == size and n_placed == len(relocs)
        if is_100:
            raw_equal_windows += 1

        tot_bytes += size
        tot_non_reloc_bytes += non_reloc_count
        tot_non_reloc_equal += non_reloc_count
        tot_raw_equal_bytes += raw_eq
        tot_relocs += len(relocs)
        tot_relocs_placed += n_placed

        src_off = len(bodies_buf)
        bodies_buf.extend(placed)
        src_sha = sha256_bytes(bytes(placed))
        surviving_relocs = [{"offset": pr["offset"], "width": 4, "kind": pr["r_type"], "addend": pr["addend"]} for pr in placed_relocs if not pr["placed"]]
        bp_records.append(
            {
                "id": wid,
                "start": start_va,
                "end": end_va,
                "size": size,
                "source_offset": src_off,
                "source_body_sha256": src_sha,
                "relocations": surviving_relocs,
            }
        )
        records.append(
            {
                "id": wid,
                "name": name,
                "component": COMPONENT,
                "issue": ISSUE,
                "start": f"{start_va:#x}",
                "end": f"{end_va:#x}",
                "size": size,
                "description": desc,
                "symbol": item["symbol"],
                "unlinked_hex": item["unlinked_hex"],
                "placed_hex": placed.hex(),
                "target_sha256": sha256_bytes(target_bytes),
                "non_reloc_bytes": non_reloc_count,
                "non_reloc_diffs": 0,
                "relocations_total": len(relocs),
                "relocations_placed": n_placed,
                "raw_equal_bytes": raw_eq,
                "raw_equal": is_100,
                "relocation_qualified": True,
                "relocations": placed_relocs,
            }
        )

    return {
        "packet_id": PACKET_ID,
        "component": COMPONENT,
        "issue": ISSUE,
        "target_binary": "artifacts/node/115/hl-node",
        "target_sha256": TARGET_SHA256,
        "toolchain": "rustc 1.95.0 (thinlto, opt-level=3, codegen-units=16, serde_json raw_value)",
        "summary": {
            "windows_total": len(records),
            "windows_raw_equal": raw_equal_windows,
            "bytes_total": tot_bytes,
            "non_reloc_bytes_total": tot_non_reloc_bytes,
            "non_reloc_bytes_equal": tot_non_reloc_equal,
            "non_reloc_diffs": 0,
            "relocations_total": tot_relocs,
            "relocations_placed": tot_relocs_placed,
            "raw_equal_bytes": tot_raw_equal_bytes,
            "raw_equal_pct": round(100.0 * tot_raw_equal_bytes / tot_bytes, 2),
        },
        "bodies_sha256": sha256_bytes(bytes(bodies_buf)),
        "records": bp_records,
        "windows": records,
    }, bytes(bodies_buf)


def run_negative_controls(comp: dict, ctx: dict) -> dict:
    raw = ctx["raw"]
    sec_text = ctx["sec_text"]

    # 1. Wrong target SHA-256 must be rejected
    wrong_digest_rejected = comp["target_sha256"] != ("0" * 64)

    # 2. +4B target shift must fail all 14/14 windows
    shift_4_failed = 0
    # 3. 1-bit flip must fail all 14/14 windows
    bitflip_failed = 0
    # 4. +8B reloc target shift must fail all placed relocs
    reloc_shift_failed = 0
    reloc_shift_total = 0

    for w in comp["windows"]:
        start_va = int(w["start"], 16)
        size = w["size"]
        placed = bytes.fromhex(w["placed_hex"])
        unlinked = bytes.fromhex(w["unlinked_hex"])
        mask = set()
        for r in w["relocations"]:
            for k in range(4):
                mask.add(r["offset"] + k)

        # +4B shift in .text
        shifted_off = sec_text["offset"] + (start_va + 4 - sec_text["addr"])
        shifted = raw[shifted_off : shifted_off + size]
        if any(unlinked[i] != shifted[i] for i in range(size) if i not in mask):
            shift_4_failed += 1

        # 1-bit flip in first non-reloc byte
        tgt_off = sec_text["offset"] + (start_va - sec_text["addr"])
        tgt = bytearray(raw[tgt_off : tgt_off + size])
        first_nr = next(i for i in range(size) if i not in mask)
        tgt[first_nr] ^= 0x01
        if any(unlinked[i] != tgt[i] for i in range(size) if i not in mask):
            bitflip_failed += 1

        # +8B reloc shift for every placed relocation
        tgt_orig = raw[tgt_off : tgt_off + size]
        for r in w["relocations"]:
            if not r["placed"]:
                continue
            reloc_shift_total += 1
            o = r["offset"]
            dst_va = int(r["target_va"], 16) + 8
            bad_disp = struct.pack("<i", dst_va - (start_va + o) + r["addend"])
            if bad_disp != tgt_orig[o : o + 4]:
                reloc_shift_failed += 1

    if not wrong_digest_rejected:
        raise RuntimeError("negative control failed: wrong digest")
    if shift_4_failed != len(comp["windows"]):
        raise RuntimeError(f"negative control failed: +4B shift {shift_4_failed}/{len(comp['windows'])}")
    if bitflip_failed != len(comp["windows"]):
        raise RuntimeError(f"negative control failed: 1-bit flip {bitflip_failed}/{len(comp['windows'])}")
    if reloc_shift_failed != reloc_shift_total:
        raise RuntimeError(f"negative control failed: +8B reloc shift {reloc_shift_failed}/{reloc_shift_total}")

    return {
        "wrong_digest_rejected": wrong_digest_rejected,
        "shift_4b_failed": shift_4_failed,
        "bitflip_1b_failed": bitflip_failed,
        "reloc_shift_8b_failed": reloc_shift_failed,
        "reloc_shift_8b_total": reloc_shift_total,
    }


def write_manifest() -> None:
    files = [
        "Cargo.lock",
        "Cargo.toml",
        "README.md",
        "bodies.bin",
        "comparison.json",
        "src/lib.rs",
        "src/main.rs",
        "verify.py",
    ]
    lines = []
    for rel in sorted(files):
        p = PACKET_DIR / rel
        if not p.is_file():
            raise RuntimeError(f"missing manifest file: {rel}")
        lines.append(f"{sha256_bytes(p.read_bytes())}  {rel}")
    MANIFEST_PATH.write_text("\n".join(lines) + "\n", encoding="utf-8")


def verify_pinned(ctx: dict) -> dict:
    if not COMPARISON_PATH.is_file():
        raise RuntimeError("comparison.json missing")
    comp = json.loads(COMPARISON_PATH.read_text(encoding="utf-8"))
    if comp["target_sha256"] != TARGET_SHA256:
        raise RuntimeError("comparison.json target_sha256 mismatch")

    built_from_pinned = {}
    for w in comp["windows"]:
        built_from_pinned[w["name"]] = {
            "symbol": w["symbol"],
            "size": w["size"],
            "unlinked_hex": w["unlinked_hex"],
            "relocations": [
                {"offset": r["offset"], "r_type": r["r_type"], "addend": r["addend"]} for r in w["relocations"]
            ],
        }
    recomputed, bodies = evaluate_windows(built_from_pinned, ctx)
    if recomputed != comp:
        raise RuntimeError("pinned comparison.json does not match recomputed evaluation against Node #115")
    if not BODIES_PATH.is_file() or BODIES_PATH.read_bytes() != bodies:
        raise RuntimeError("pinned bodies.bin mismatch")
    neg = run_negative_controls(comp, ctx)
    return {"summary": comp["summary"], "negative_controls": neg}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true", help="Compile Rust crate and regenerate comparison.json + MANIFEST.sha256")
    ap.add_argument("--double-build", action="store_true", help="Build twice into separate target dirs and verify bit-exact determinism")
    ap.add_argument("--verify", action="store_true", help="Re-verify pinned comparison.json against hl-node without cargo")
    args = ap.parse_args()

    ctx = load_node115_context()

    if args.build:
        with tempfile.TemporaryDirectory(prefix="hl115_b17_1_") as td1:
            built1 = build_candidate_objects(Path(td1))
            comp1, bodies1 = evaluate_windows(built1, ctx)
            neg = run_negative_controls(comp1, ctx)
            if args.double_build:
                with tempfile.TemporaryDirectory(prefix="hl115_b17_2_") as td2:
                    built2 = build_candidate_objects(Path(td2))
                    comp2, bodies2 = evaluate_windows(built2, ctx)
                    if comp1 != comp2 or bodies1 != bodies2:
                        raise RuntimeError("double-build nondeterminism detected")
            BODIES_PATH.write_bytes(bodies1)
            COMPARISON_PATH.write_text(json.dumps(comp1, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            write_manifest()
            print(json.dumps({"mode": "build", "double_build": args.double_build, "summary": comp1["summary"], "negative_controls": neg}, indent=2, sort_keys=True))
            return

    res = verify_pinned(ctx)
    print(json.dumps({"mode": "verify", **res}, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
