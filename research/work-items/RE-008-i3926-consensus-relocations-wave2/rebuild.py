#!/usr/bin/env python3
"""Zero-peeking relocation placement for node #115 `consensus` first-party windows (Refs #3926).

Independently resolves PC32, PLT32, and GOTPCREL displacements across existing first-party
`staking` byte-windows using strictly independent ELF metadata and held-out `component != "consensus"`
witnesses (never reading target `consensus` `.text` displacements during prediction):

  1. Whole-description `.rodata` literal matching for `Visitor::expecting` FDEs
     (`wave4-consolidation`), gated by exact unlinked `mov edx, <len>` length match;
     multi-copy strings are honestly skipped.
  2. Blind `.rodata` 4-byte-aligned PC-relative jump-table scanning using only unlinked
     Capstone instruction boundaries and switch-bound immediates (`rodata_jtable`).
  3. `.data.rel.ro` `&[&str]` slice-table lookup via `.rela.dyn` `R_X86_64_RELATIVE` entries
     from each visitor's published variant/field string list (`dr_slice_table`).
  4. Pure ELF `.dynsym`/`.rela.dyn` GOT inversions (`elf_glob_dat_bcmp`, `elf_got_*`) for
     `bcmp` and matched `rust-core` panic helpers.
  5. Strictly held-out non-`staking` witness windows (`component != "consensus"`) for shared
     runtime/serde helpers (`sdallocx`, `from_utf8_lossy`, `_Unwind_Resume@PLT`, and
     `(fmt, field|variant, region)` Serde error helpers).
  6. Unlinked Capstone match-arm decoding (`rodata_cst16_arm`, `tab_str_ptr_arm`,
     `rodata_unique_key_arm`) for `first-party-byte-census`, `RE-008-node115-staking-state-field-visitors`,
     and `serde-{thinlto,wave2,wave3}` visitors: extracts field/variant index `k` strictly from
     unlinked return stores and SIMD/bcmp load shapes, resolving unique 16-byte-aligned
     `.rodata.cst16` chunks (`0x44f000..0x458000`), `FIELDS[k]` pointers (`rela[tab_va + 16*k]`),
     and unique `.rodata` key literals for ignore-slot field visitors.

Every predicted destination vector is frozen before reading target `consensus` `.text` bytes.
"""
from __future__ import annotations

import argparse
import array
from collections import Counter
import copy
import hashlib
import json
from pathlib import Path
import platform
import re
import struct
import sys

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

import capstone  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-008-node115-consensus-owner-corrections"))
import corrections as owner_corrections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
PACKET_REL = "research/work-items/RE-008-i3926-consensus-relocations-wave2"

# The windows this packet was built on, pinned by id. Owner moves elsewhere in the
# registry (for example action visitors re-owned to action-wire) must not change the
# eligible set, the held-out witness set or placed.bin.
PINNED_ELIGIBLE_IDS = frozenset(
    json.loads((Path(__file__).resolve().parent / "eligible-ids.json").read_text(encoding="utf-8"))["ids"]
)

ELIGIBLE_CENSUSES = {
    "RE-001-node115-first-party-wave4-consolidation",
    "RE-001-node115-first-party-debug-wave1-census",
    "RE-001-node115-first-party-byte-census",
    "RE-001-node115-first-party-serde-thinlto-census",
    "RE-001-node115-first-party-serde-wave2-census",
    "RE-001-node115-first-party-serde-wave3-census",
    "RE-001-node115-first-party-wave6-consolidation",
    "RE-001-node115-first-party-ws-thinlto-wave1-census",
}

# Strictly exclude the 116 window IDs covered by RE-008-i3926-consensus-peer-relocations
PEER_RELOC_EXCLUDED_IDS = set([
    "node115-fp-dbg-w1-consensus-41c6990",
    "node115-fp-dbg-w1-consensus-4464ab0",
    "node115-fp-dbg-w1-consensus-46de310",
    "node115-fp-dbg-w1-consensus-53d6950",
    "node115-fp-dbg-w1-consensus-57d1b90",
    "node115-fp-dbg-w1-consensus-5942170",
    "node115-fp-ser2-consensus-274cc00",
    "node115-fp-ser2-consensus-289cc90",
    "node115-fp-ser2-consensus-289d4d0",
    "node115-fp-ser2-consensus-289d710",
    "node115-fp-ser2-consensus-289e4a0",
    "node115-fp-ser2-consensus-289eda0",
    "node115-fp-ser2-consensus-289fbb0",
    "node115-fp-ser2-consensus-28a6e60",
    "node115-fp-ser2-consensus-28a7340",
    "node115-fp-ser2-consensus-28a8430",
    "node115-fp-ser2-consensus-28a89f0",
    "node115-fp-ser2-consensus-28a98b0",
    "node115-fp-ser2-consensus-3663f60",
    "node115-fp-ser2-consensus-3679eb0",
    "node115-fp-ser2-consensus-367a7b0",
    "node115-fp-ser2-consensus-367afe0",
    "node115-fp-ser2-consensus-367b810",
    "node115-fp-ser2-consensus-367c8f0",
    "node115-fp-ser2-consensus-367cdd0",
    "node115-fp-ser2-consensus-3684520",
    "node115-fp-ser2-consensus-36849a0",
    "node115-fp-ser2-consensus-36853b0",
    "node115-fp-ser2-consensus-3685c00",
    "node115-fp-ser2-consensus-3686310",
    "node115-fp-ser2-consensus-4d6dbf0",
    "node115-fp-ser2-consensus-4d6de30",
    "node115-fp-ser2-consensus-534c020",
    "node115-fp-ser2-consensus-534c140",
    "node115-fp-ser2-consensus-5367320",
    "node115-fp-ser2-consensus-5367560",
    "node115-fp-ser2-consensus-53683b0",
    "node115-fp-ser2-consensus-5368880",
    "node115-fp-ser2-consensus-53690c0",
    "node115-fp-ser2-consensus-5369300",
    "node115-fp-ser2-consensus-5371df0",
    "node115-fp-ser2-consensus-53722d0",
    "node115-fp-ser2-consensus-5372760",
    "node115-fp-ser2-consensus-5372ec0",
    "node115-fp-ser2-consensus-5373380",
    "node115-fp-ser3-consensus-28a0d90",
    "node115-fp-ser3-consensus-28a22d0",
    "node115-fp-ser3-consensus-28a2580",
    "node115-fp-ser3-consensus-28a31e0",
    "node115-fp-ser3-consensus-28a4290",
    "node115-fp-ser3-consensus-28a47f0",
    "node115-fp-ser3-consensus-28a5ab0",
    "node115-fp-ser3-consensus-28a77d0",
    "node115-fp-ser3-consensus-28a7f20",
    "node115-fp-ser3-consensus-28a9600",
    "node115-fp-ser3-consensus-367e1f0",
    "node115-fp-ser3-consensus-367e4a0",
    "node115-fp-ser3-consensus-3680090",
    "node115-fp-ser3-consensus-3680c90",
    "node115-fp-ser3-consensus-3680f40",
    "node115-fp-ser3-consensus-3682290",
    "node115-fp-ser3-consensus-3682540",
    "node115-fp-ser3-consensus-36827f0",
    "node115-fp-ser3-consensus-3684e80",
    "node115-fp-ser3-consensus-36867a0",
    "node115-fp-ser3-consensus-3686a50",
    "node115-fp-ser3-consensus-420d130",
    "node115-fp-ser3-consensus-536c1e0",
    "node115-fp-ser3-consensus-536ce40",
    "node115-fp-ser3-consensus-536d370",
    "node115-fp-ser3-consensus-536e130",
    "node115-fp-ser3-consensus-536ed50",
    "node115-fp-ser3-consensus-536f710",
    "node115-fp-ser3-consensus-536f9c0",
    "node115-fp-ser3-consensus-536fc70",
    "node115-fp-ser3-consensus-5371410",
    "node115-fp-ser3-consensus-5372020",
    "node115-fp-ser3-consensus-5372c10",
    "node115-fp-ser3-consensus-58dc9d0",
    "node115-fp-ser5-consensus-275f360",
    "node115-fp-ser5-consensus-42148b0",
    "node115-fp-serde2-consensus-4455a50",
    "node115-fp-serde2-consensus-4461b00",
    "node115-fp-serde2-consensus-535bc60",
    "node115-fp-serde2-consensus-58d8c20",
    "node115-fp-serde3-consensus-4455bb0",
    "node115-fp-serde3-consensus-4461c20",
    "node115-fp-w4-27876b0",
    "node115-fp-w4-2e2ff10",
    "node115-fp-w4-2e336d0",
    "node115-fp-w4-2e39420",
    "node115-fp-w4-3bdd8d0",
    "node115-fp-w4-4229500",
    "node115-fp-w4-42296d0",
    "node115-fp-w4-43512c0",
    "node115-fp-w4-452a0a0",
    "node115-fp-w4-452a1c0",
    "node115-fp-w4-4d99280",
    "node115-fp-w4-51ad920",
    "node115-fp-w4-53d4fc0",
    "node115-fp-w4-53d61b0",
    "node115-fp-w4-53d64d0",
    "node115-fp-w4-5616930",
    "node115-fp-w4-59408a0",
    "node115-fp-w4-5942150",
    "node115-fp-w4-5942370",
    "node115-fp-w4-5966390",
    "node115-fp-w4-5aa78c0",
    "node115-fp-w4-5aa9320",
    "node115-fp-w4-5aaa380",
    "node115-fp-w4-5aaaf60",
    "node115-fp-w6-consensus-292c660",
    "node115-fp-w6-consensus-57d15e0",
    "node115-fp-w9-consensus-4e05180",
    "node115-fp-wst-w1-consensus-2fbd7e0",
    "node115-fp-wst-w1-consensus-480fc60"
])

# Published variant/field lists from `src/node115-first-party-byte-census/src/{enums_wave3,fields_wave3}.rs`.
KNOWN_BC_STRINGS: dict[str, list[str]] = {
    "node115-fp-vote-choice-": ["yes", "no", "abstain"],
    "node115-fp-proposal-cat-": ["accelerated", "constitutional", "ecosystem", "electoral"],
    "node115-fp-w3-enum-staking-link-kind-": ["Requested", "TradingUser", "StakingUser"],
    "node115-fp-w3-enum-c-validator-action-": ["register", "changeProfile", "unregister"],
    "node115-fp-w3-enum-staker-role-kind-": ["technical", "treasury"],
    "node115-fp-w3-field-validator-change-profile-": [
        "node_ip",
        "name",
        "description",
        "unjailed",
        "disable_delegations",
        "commission_bps",
        "signer",
    ],
    "node115-fp-w3-field-treasury-staker-cfg-": [
        "token",
        "technicalStaker",
        "treasuryStaker",
        "treasuryEvmAddress",
        "evmRebalanceContract",
    ],
    "node115-fp-w3-field-token-delegate-action-": [
        "signatureChainId",
        "hyperliquidChain",
        "validator",
        "wei",
        "isUndelegate",
        "nonce",
    ],
    "node115-fp-w3-field-gov-propose-action-": [
        "signatureChainId",
        "hyperliquidChain",
        "title",
        "description",
        "category",
        "nonce",
    ],
    "node115-fp-w3-field-validator-cold-user-": [
        "validator",
        "signature",
        "coldUser",
        "coldUserSignature",
        "nonce",
    ],
    "node115-fp-w3-field-link-staking-user-": [
        "signatureChainId",
        "hyperliquidChain",
        "user",
        "isFinalize",
        "nonce",
    ],
    "node115-fp-w3-field-c-deposit-action-": [
        "signatureChainId",
        "hyperliquidChain",
        "wei",
        "nonce",
    ],
    "node115-fp-w3-field-gov-vote-action-": [
        "signatureChainId",
        "hyperliquidChain",
        "id",
        "choice",
        "nonce",
    ],
    "node115-fp-w3-field-long-term-staking-action-": [
        "signatureChainId",
        "hyperliquidChain",
        "extendLongTermStaking",
        "nonce",
    ],
    "node115-fp-w3-field-link-trading-user-": [
        "signatureChainId",
        "hyperliquidChain",
        "tradingUser",
        "nonce",
    ],
    "node115-fp-w3-field-c-validator-register-": [
        "profile",
        "unjailed",
        "initial_wei",
    ],
}

# Published key lists from `research/work-items/RE-008-node115-staking-state-field-visitors/README.md`
# and `src/node115-staking-field-visitors/src/lib.rs` (index -> list of accepted aliases).
KNOWN_FV_STRINGS: dict[str, list[list[str]]] = {
    "CStaking": [
        ["stakes"],
        ["allowed_validators"],
        ["allow_all_validators"],
        ["broadcasters"],
        ["validator_to_profile"],
        ["delegations"],
        ["proposals"],
        ["stakes_decay_bucket_guard"],
        ["jailed_signers"],
        ["jvt"],
        ["jail_until"],
        ["signer_to_last_manual_unjail_time"],
        ["retired_signers"],
        ["native_token_reserve"],
        ["stage_reward_bucket_guard"],
        ["validator_to_staged_rewards"],
        ["distribute_reward_bucket_guard"],
        ["user_states"],
        ["pending_withdrawals"],
        ["self_delegation_requirement"],
        ["disabled_validators"],
        ["disabled_node_ips"],
        ["validator_to_state"],
        ["lsc"],
        ["gms"],
        ["vms"],
    ],
    "Staking": [
        ["epoch_states"],
        ["active_epoch"],
        ["cur_epoch_state"],
        ["cur_epoch"],
        ["epoch_duration_seconds"],
        ["allowed_validators"],
    ],
    "Proposal": [
        ["title"],
        ["description"],
        ["end"],
        ["votes"],
        ["proposer"],
        ["quorum"],
        ["category"],
    ],
    "CValidatorProfile": [
        ["node_ip"],
        ["name"],
        ["description"],
        ["delegations_disabled"],
        ["commission_bps"],
        ["signer"],
    ],
    "EpochTracker": [
        ["epoch_values"],
        ["current"],
        ["period"],
        ["n_keep"],
        ["current_round"],
    ],
    "CValidatorState": [
        ["register_time"],
        ["last_signer_change_time"],
        ["delegations_blocked"],
    ],
    "EpochState": [
        ["validator_states"],
        ["start_time"],
    ],
    "ValidatorState (2 fields)": [
        ["total_delegated"],
        ["delegator_to_epoch_delegation"],
    ],
    "ValidatorState (3 fields)": [
        ["delegations"],
        ["hot_user"],
        ["cold_user"],
    ],
    "EpochDelegation": [
        ["c", "current"],
        ["m", "lazy_min"],
        ["e", "lazy_epoch_round"],
    ],
    "CValidatorStakes": [
        ["max_n_validators"],
        ["validator_to_stake"],
        ["hv"],
    ],
    "PendingWithdrawals": [
        ["queue"],
        ["user_to_total_withdrawal"],
    ],
    "RetiredSigner": [
        ["validator"],
        ["last_epoch_round"],
    ],
    "Delegations": [
        ["user_to_delegations"],
        ["validator_to_state"],
    ],
}


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def region_idx(va: int) -> int:
    if va < 0x3500000:
        return 0
    if va < 0x4B00000:
        return 1
    return 2


def parse_target(root: Path) -> tuple[bytes, dict[str, dict], dict[int, int], dict[str, list[int]]]:
    blob = (root / TARGET_REL).read_bytes()
    if len(blob) != TARGET_SIZE or sha256_bytes(blob) != TARGET_SHA256:
        raise ValueError("Target node #115 binary size/digest mismatch")
    secs = {s["name"]: s for s in sections(blob)}
    rela: dict[int, int] = {}
    glob_dat: dict[str, list[int]] = {}
    dynsym, dynstr, rsec = secs[".dynsym"], secs[".dynstr"], secs[".rela.dyn"]
    for o in range(rsec["offset"], rsec["offset"] + rsec["size"], 24):
        ro, ri, ra = struct.unpack_from("<QQq", blob, o)
        rtype = ri & 0xFFFFFFFF
        if rtype == 8:
            rela[ro] = ra
        elif rtype == 6:  # R_X86_64_GLOB_DAT
            sym_idx = ri >> 32
            st_name = struct.unpack_from("<I", blob, dynsym["offset"] + sym_idx * 24)[0]
            end = blob.find(b"\x00", dynstr["offset"] + st_name)
            name = blob[dynstr["offset"] + st_name : end].decode("ascii", "replace")
            glob_dat.setdefault(name, []).append(ro)
    return blob, secs, rela, glob_dat


def build_dr_indices(
    blob: bytes, rodata: dict, dr: dict, rela: dict[int, int]
) -> dict[int, tuple[int, bytes]]:
    ro_va0, ro_sz, ro_off = rodata["address"], rodata["size"], rodata["offset"]
    dr_start, dr_end, dr_off = dr["address"], dr["address"] + dr["size"], dr["offset"]
    str_entries: dict[int, tuple[int, bytes]] = {}
    for va in range(dr_start, dr_end - 8, 8):
        if va in rela:
            ptr = rela[va]
            ln = struct.unpack_from("<Q", blob, dr_off + (va - dr_start) + 8)[0]
            if ro_va0 <= ptr and ptr + ln <= ro_va0 + ro_sz and 0 < ln <= 120:
                s = blob[ro_off + ptr - ro_va0 : ro_off + ptr - ro_va0 + ln]
                str_entries[va] = (ptr, s)
    return str_entries


def find_slice_tables(str_entries: dict[int, tuple[int, bytes]], str_list: list[str]) -> list[int]:
    want = [s.encode("utf-8") for s in str_list]
    k = len(want)
    hits: list[int] = []
    for va, (_ptr, b) in str_entries.items():
        if b != want[0]:
            continue
        if all(str_entries.get(va + 16 * j, (None, None))[1] == want[j] for j in range(1, k)):
            hits.append(va)
    return sorted(hits)


def find_expecting_literal(ro_bytes: bytes, ro_va0: int, inner: str) -> list[int]:
    needle = inner.encode("ascii")
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        pos = idx + 1
        if idx >= 6 and ro_bytes[idx - 6 : idx] == b"tuple ":
            continue
        after = ro_bytes[idx + len(needle) : idx + len(needle) + 24]
        if after.startswith(b" with ") or after.startswith(b"::"):
            continue
        if after and (
            (len(after) >= 2 and 65 <= after[0] <= 90 and 97 <= after[1] <= 122)
            or 48 <= after[0] <= 57
            or after[0] == 95
        ):
            continue
        hits.append(ro_va0 + idx)
    return hits


def find_unique_rodata_exact(ro_bytes: bytes, ro_va0: int, needle: bytes) -> int | None:
    if len(needle) < 4:
        return None
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(needle, pos)
        if idx == -1:
            break
        hits.append(ro_va0 + idx)
        pos = idx + 1
        if len(hits) > 1:
            return None
    return hits[0] if len(hits) == 1 else None


def find_unique_cst16(ro_bytes: bytes, ro_va0: int, chunk16: bytes) -> int | None:
    if len(chunk16) != 16:
        return None
    hits: list[int] = []
    pos = 0
    while True:
        idx = ro_bytes.find(chunk16, pos)
        if idx == -1:
            break
        va = ro_va0 + idx
        if va % 16 == 0 and 0x44F000 <= va < 0x458000:
            hits.append(va)
        pos = idx + 1
    return hits[0] if len(hits) == 1 else None


def find_jump_table(
    md: capstone.Cs,
    ro_arr: array.array,
    ro_va0: int,
    src_bytes: bytes,
    func_start: int,
    rel_off: int,
) -> list[int]:
    insns = list(md.disasm(src_bytes, func_start))
    valid_targets = {ins.address for ins in insns if ins.address > func_start + rel_off + 4}
    table_len = None
    for ins in insns:
        if ins.address < func_start + rel_off:
            if ins.mnemonic == "cmp" and "," in ins.op_str:
                rhs = ins.op_str.split(",")[1].strip()
                if rhs.startswith("0x") or rhs.isdigit():
                    v = int(rhs, 16) if rhs.startswith("0x") else int(rhs)
                    if 2 <= v <= 64:
                        table_len = v + 1
    if not table_len:
        return []
    f_lo = func_start + rel_off + 4
    f_hi = func_start + len(src_bytes)
    n_arr = len(ro_arr)
    hits: list[int] = []
    for i in range(n_arr - table_len + 1):
        jva = ro_va0 + i * 4
        t0 = jva + ro_arr[i]
        if f_lo <= t0 < f_hi and t0 in valid_targets:
            ok = True
            for k in range(1, table_len):
                tk = jva + ro_arr[i + k]
                if not (f_lo <= tk < f_hi and tk in valid_targets):
                    ok = False
                    break
            if ok:
                tgts = {jva + ro_arr[i + k] for k in range(table_len)}
                if len(tgts) >= 2:
                    hits.append(jva)
    return hits


def detect_serde_fmt_from_unlinked(src: bytes, rels: list[dict], call_idx: int) -> str | None:
    if call_idx < 1:
        return None
    prev_off = rels[call_idx - 1]["offset"]
    if prev_off < 3:
        return None
    b0, b1, b2 = src[prev_off - 3], src[prev_off - 2], src[prev_off - 1]
    if b0 == 0x48 and b1 == 0x8D:
        reg = (b2 >> 3) & 7
        if reg == 1:  # lea rcx, [rip+0] -> RMP sret
            return "rmp"
        if reg in (0, 2):  # lea rax/rdx, [rip+0] -> JSON pointer return
            return "json"
    if b0 == 0x4C and b1 == 0x8D and ((b2 >> 3) & 7) == 0:  # lea r8, [rip+0] -> JSON visit_str
        return "json"
    return None


def classify_unlinked_slot(src: bytes, rels: list[dict], idx: int) -> str:
    r = rels[idx]
    off = r["offset"]
    k = r.get("kind", r.get("type"))
    if k == 9:
        if off >= 4 and src[off - 4 : off] == b"\x31\xd2\xff\x15":
            return "got_sdallocx"
        if off >= 2 and src[off - 2 : off] == b"\xff\x15":
            if b"\x31\xd2" in src[max(0, off - 14) : off - 2] and (
                off + 4 == len(src)
                or b"\x48\x83\xc4" in src[off + 4 : off + 16]
                or b"\xe8\x00\x00\x00\x00" in src[off + 4 : off + 16]
            ):
                return "got_sdallocx"
            if off + 6 <= len(src) and (
                b"\x85\xc0" in src[off + 4 : off + 18] or b"\x85\xc9" in src[off + 4 : off + 18]
            ):
                return "got_bcmp"
            return "got_call_other"
        return "got_load"
    if k == 4:
        if off + 4 == len(src) and off >= 1 and src[off - 1] == 0xE8:
            return "plt_unwind_resume"
        return "plt_call_other"
    if k == 2:
        window = src[off + 4 : off + 24]
        if any(p in window for p in (b"\xff\xe0", b"\xff\xe1", b"\xff\xe2", b"\xff\xe6", b"\xff\xe7")):
            return "pc32_jtable"
        return "pc32_data"
    return "other"


def classify_serde_err_helper(blob: bytes, text: dict, rodata: dict, va: int) -> str | None:
    off = text["offset"] + (va - text["address"])
    code = blob[off : off + 256]
    found: set[str] = set()
    for i in range(len(code) - 7):
        if code[i] in (0x48, 0x4C) and code[i + 1] == 0x8D and (code[i + 2] & 0xC7) == 0x05:
            disp = struct.unpack_from("<i", code, i + 3)[0]
            tgt = va + i + 7 + disp
            if rodata["address"] <= tgt < rodata["address"] + rodata["size"]:
                s = blob[
                    rodata["offset"] + tgt - rodata["address"] : rodata["offset"] + tgt - rodata["address"] + 20
                ]
                if b"unknown field" in s:
                    found.add("field")
                if b"unknown variant" in s:
                    found.add("variant")
    return next(iter(found)) if len(found) == 1 else None


def parse_imm(tok: str) -> int | None:
    t = tok.strip()
    if t.startswith("0x") or t.startswith("-0x"):
        return int(t, 16)
    if t.isdigit():
        return int(t)
    return None


def decode_arm_literals(
    md: capstone.Cs,
    src: bytes,
    rels: list[dict],
    alias_lists: list[list[str]],
    ro_bytes: bytes,
    ro_va0: int,
    tab_va: int | None,
    rela: dict[int, int],
) -> dict[int, tuple[int, str]]:
    """Decode variant/field index and SIMD/bcmp literal refs strictly from unlinked instructions."""
    insns = list(md.disasm(src, 0))
    by_addr = {ins.address: i for i, ins in enumerate(insns)}
    rel_by_insn: dict[int, int] = {}
    for ridx, r in enumerate(rels):
        off = r["offset"]
        for i, ins in enumerate(insns):
            if ins.address <= off < ins.address + ins.size:
                rel_by_insn[i] = ridx
                break

    def extract_idx(start_i: int, depth: int = 0) -> int | None:
        if depth > 3:
            return None
        for j in range(start_i, min(len(insns), start_i + 16)):
            ins = insns[j]
            if ins.mnemonic in ("je", "jmp") and j > start_i:
                tgt = parse_imm(ins.op_str)
                if tgt is not None and tgt in by_addr:
                    res = extract_idx(by_addr[tgt], depth + 1)
                    if res is not None:
                        return res
                if ins.mnemonic == "jmp":
                    break
            if ins.mnemonic == "mov":
                # RMP sret: mov word ptr [rdi/rbx/r14], (k<<8)|9
                m_rmp = re.match(r"word ptr \[(?:rdi|rbx|r14|r15)\],\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
                if m_rmp:
                    v = parse_imm(m_rmp.group(1))
                    if v is not None and (v & 0xFF) == 9:
                        return v >> 8
                # JSON/local byte store: mov byte ptr [rax/rbx/rdi + 1], k  OR  mov eax, (k<<8)|...
                m_json = re.match(r"byte ptr \[(?:rax|rbx|rdi|r14) \+ 1\],\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
                if m_json:
                    return parse_imm(m_json.group(1))
                # Local return in eax/al: mov eax, k  or  mov al, k (in field-visitors local_*)
                m_reg = re.match(r"(?:eax|al|ecx|cl|edx|dl|ebx|bl|r14b|r15b),\s*(0x[0-9a-f]+|\d+)$", ins.op_str)
                if m_reg:
                    v = parse_imm(m_reg.group(1))
                    if v is not None and 0 <= v < len(alias_lists):
                        # Only trust if followed soon by ret or jmp to epilogue
                        for k2 in range(j + 1, min(len(insns), j + 6)):
                            if insns[k2].mnemonic in ("ret", "jmp"):
                                return v
            if ins.mnemonic == "xor" and ins.op_str in ("eax, eax", "ecx, ecx", "ebx, ebx"):
                for k2 in range(j + 1, min(len(insns), j + 5)):
                    if insns[k2].mnemonic in ("ret", "jmp"):
                        return 0
            if ins.mnemonic == "ret" and j > start_i:
                break
        return None

    def pick_key_for_len(vidx: int, want_len: int | None) -> bytes | None:
        cands = [s.encode("utf-8") for s in alias_lists[vidx]]
        if want_len is not None:
            exact = [c for c in cands if len(c) == want_len]
            if len(exact) == 1:
                return exact[0]
        if len(cands) == 1:
            return cands[0]
        return None

    preds: dict[int, tuple[int, str]] = {}
    for i, ridx in sorted(rel_by_insn.items()):
        ins = insns[i]
        k = rels[ridx].get("kind", rels[ridx].get("type"))
        if k != 2:
            continue
        if ins.mnemonic in ("pcmpeqb", "movdqa", "movdqu", "pxor") and "rip" in ins.op_str:
            vidx = extract_idx(i)
            if vidx is None or not (0 <= vidx < len(alias_lists)):
                continue
            s_bytes = pick_key_for_len(vidx, None)
            if s_bytes is None:
                # For aliased entries, choose the one >= 16 bytes
                long_c = [s.encode("utf-8") for s in alias_lists[vidx] if len(s.encode("utf-8")) >= 16]
                s_bytes = long_c[0] if len(long_c) == 1 else None
            if s_bytes is None:
                continue
            chunk = None
            if ins.op_str.startswith("xmm0,") or ins.mnemonic in ("movdqa", "movdqu"):
                # Determine slice offset by checking preceding load into xmm0 or xmm1
                chunk = s_bytes[:16] if len(s_bytes) >= 16 else None
                for b in range(i - 1, max(-1, i - 6), -1):
                    prev = insns[b]
                    if prev.mnemonic == "movdqu" and prev.op_str.startswith("xmm0,"):
                        m = re.search(r"\+\s*(0x[0-9a-f]+|\d+)\]", prev.op_str)
                        if m:
                            delta = parse_imm(m.group(1))
                            if delta is not None and delta + 16 <= len(s_bytes):
                                chunk = s_bytes[delta : delta + 16]
                        break
            elif ins.op_str.startswith("xmm1,"):
                for b in range(i - 1, max(-1, i - 6), -1):
                    prev = insns[b]
                    if prev.mnemonic == "movdqu" and prev.op_str.startswith("xmm1,"):
                        m = re.search(r"\+\s*(0x[0-9a-f]+|\d+)\]", prev.op_str)
                        delta = parse_imm(m.group(1)) if m else 0
                        if delta is not None and delta + 16 <= len(s_bytes):
                            chunk = s_bytes[delta : delta + 16]
                        break
                    if prev.mnemonic == "movq" and prev.op_str.startswith("xmm1,"):
                        chunk = s_bytes[16:24].ljust(16, b"\x00")
                        break
                    if prev.mnemonic == "movd" and prev.op_str.startswith("xmm1,"):
                        if "dword ptr" in prev.op_str:
                            chunk = s_bytes[16:20].ljust(16, b"\x00")
                        elif "byte ptr" in prev.op_str:
                            chunk = s_bytes[16:17].ljust(16, b"\x00")
                        else:
                            # e.g., `movzx eax/ecx, word/byte ptr [reg + 0x10]` followed by `movd xmm1, eax/ecx`
                            for b2 in range(b - 1, max(-1, b - 4), -1):
                                p2 = insns[b2]
                                if p2.mnemonic == "movzx":
                                    if "word ptr" in p2.op_str:
                                        chunk = s_bytes[16:18].ljust(16, b"\x00")
                                    elif "byte ptr" in p2.op_str:
                                        chunk = s_bytes[16:17].ljust(16, b"\x00")
                                    break
                                if p2.mnemonic == "mov" and "dword ptr" in p2.op_str:
                                    chunk = s_bytes[16:20].ljust(16, b"\x00")
                                    break
                        break
            if chunk is not None and len(chunk) == 16:
                va = find_unique_cst16(ro_bytes, ro_va0, chunk)
                if va is not None:
                    preds[ridx] = (va, "rodata_cst16_arm")
        elif ins.mnemonic == "lea":
            has_bcmp = any(
                insns[j].mnemonic == "call" and "qword ptr [rip]" in insns[j].op_str
                for j in range(i + 1, min(len(insns), i + 9))
            )
            if has_bcmp:
                # Extract bcmp length from mov edx, <len>
                bcmp_len = None
                for j in range(max(0, i - 5), min(len(insns), i + 7)):
                    if insns[j].mnemonic == "mov" and insns[j].op_str.startswith("edx,"):
                        bcmp_len = parse_imm(insns[j].op_str.split(",")[1])
                vidx = extract_idx(i)
                if vidx is not None and 0 <= vidx < len(alias_lists):
                    if tab_va is not None:
                        entry_va = tab_va + 16 * vidx
                        if entry_va in rela:
                            preds[ridx] = (rela[entry_va], "tab_str_ptr_arm")
                            continue
                    s_bytes = pick_key_for_len(vidx, bcmp_len)
                    if s_bytes is not None:
                        va = find_unique_rodata_exact(ro_bytes, ro_va0, s_bytes)
                        if va is not None:
                            preds[ridx] = (va, "rodata_unique_key_arm")
                elif bcmp_len is not None:
                    # If only one key across all fields has this exact bcmp_len and is unique in .rodata
                    matching = [
                        s.encode("utf-8")
                        for al in alias_lists
                        for s in al
                        if len(s.encode("utf-8")) == bcmp_len
                    ]
                    if len(matching) == 1:
                        va = find_unique_rodata_exact(ro_bytes, ro_va0, matching[0])
                        if va is not None:
                            preds[ridx] = (va, "rodata_unique_key_len")
    return preds


def load_original_window(w: dict) -> dict:
    cur = w
    while "prior_candidate" in cur:
        cur = cur["prior_candidate"]
    return cur


def extract_expecting_len(src: bytes) -> int | None:
    # 25-byte expecting stub: ... lea rsi, [rip+0]; mov edx, <imm32>; jmp rax
    for i in range(len(src) - 5):
        if src[i] == 0xBA:  # mov edx, imm32
            val = struct.unpack_from("<I", src, i + 1)[0]
            if 4 <= val <= 120:
                return val
    return None


def parse_bracket_strings(label: str) -> list[str] | None:
    m = re.search(r"\[([^\]]+)\]", label)
    if not m:
        return None
    parts = [p.strip() for p in m.group(1).split(",") if p.strip()]
    return parts if parts else None


def run_placement(root: Path, registry_path: Path) -> tuple[bytes, bytes, dict, dict]:
    blob, secs, rela, glob_dat = parse_target(root)
    text, rodata, dr, got = secs[".text"], secs[".rodata"], secs[".data.rel.ro"], secs[".got"]
    ro_bytes = blob[rodata["offset"] : rodata["offset"] + rodata["size"]]
    ro_va0 = rodata["address"]
    ro_arr = array.array("i")
    ro_arr.frombytes(ro_bytes[: (rodata["size"] // 4) * 4])

    str_entries = build_dr_indices(blob, rodata, dr, rela)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    registry = json.loads(registry_path.read_text(encoding="utf-8"))
    if registry.get("shards"):
        windows = list(registry.get("windows", []))
        for shard in registry["shards"]:
            shard_data = json.loads((root / shard).read_text(encoding="utf-8"))
            windows.extend(shard_data.get("windows", []))
        registry["windows"] = windows
    pinned = registry["evidence_sha256"]
    live_component = {w["id"]: w["component"] for w in registry["windows"]}
    wins = owner_corrections.undo(registry)["windows"]

    # Pure ELF .dynsym / .rela.dyn GOT inversion for `bcmp`
    assert len(glob_dat.get("bcmp", [])) == 1, f"Expected 1 GLOB_DAT bcmp slot, got {glob_dat.get('bcmp')}"
    elf_got_bcmp = glob_dat["bcmp"][0]

    json_cache: dict[str, dict] = {}
    bin_cache: dict[str, bytes] = {}

    def load_json_ev(p: str) -> dict:
        if p not in json_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned evidence digest changed: {p}")
            json_cache[p] = json.loads(raw)
        return json_cache[p]

    def load_bin_ev(p: str) -> bytes:
        if p not in bin_cache:
            raw = (root / p).read_bytes()
            if p in pinned and sha256_bytes(raw) != pinned[p]:
                raise ValueError(f"Pinned binary digest changed: {p}")
            bin_cache[p] = raw
        return bin_cache[p]

    def get_relocs(w: dict) -> list[dict]:
        r = w.get("relocations")
        if not r:
            return []
        if isinstance(r, list):
            return r
        v = load_json_ev(r["path"])
        for k in r["pointer"]:
            v = v[k]
        return v if isinstance(v, list) else [v]

    # Phase 1: Strictly held-out non-`staking` witnesses (`component != "consensus"`)
    role_witnesses: dict[str, set[int]] = {}
    serde_err_candidates: dict[tuple[str, int], set[int]] = {}

    for raw_w in wins:
        if (
            raw_w["component"] == "consensus"
            or raw_w["id"] in PINNED_ELIGIBLE_IDS
            or raw_w.get("comparison_mode", "offset-aligned") != "offset-aligned"
        ):
            continue
        w = raw_w
        while isinstance(w.get("prior_candidate"), dict) and "source" in w["prior_candidate"]:
            pc = w["prior_candidate"]
            w = {**w, **pc}
            if "prior_candidate" not in pc:
                w.pop("prior_candidate", None)
        rels = get_relocs(w)
        if not rels:
            continue
        s, e = w["start"], w["end"]
        _ev_parts = w.get("evidence", "").split("/"); ev_name = _ev_parts[-2] if len(_ev_parts) >= 2 else ""
        if ev_name in (
            "RE-001-node115-first-party-byte-census",
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
        ) and s >= 0x2000000:
            doc = load_json_ev(w["evidence"])
            owner = doc
            for k in w["relocations"]["pointer"][:-1]:
                owner = owner[k]
            src_b = load_bin_ev(w["source"]["path"])
            so = w["source"].get("offset", 0)
            src = src_b[so : so + (e - s)]
            tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
            method = owner.get("method", "")
            lbl = w["label"]
            is_vb = "visit_bytes" in method or "visit_bytes" in lbl
            reg = region_idx(s)
            for idx, r in enumerate(rels):
                off = r["offset"]
                dest = s + off + 4 + struct.unpack_from("<i", tbytes, off)[0]
                role = classify_unlinked_slot(src, rels, idx)
                if role in ("got_sdallocx", "got_bcmp", "plt_unwind_resume"):
                    role_witnesses.setdefault(role, set()).add(dest)
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                ):
                    role_witnesses.setdefault("got_from_utf8_lossy", set()).add(dest)
                elif role == "plt_call_other" and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt:
                        serde_err_candidates.setdefault((u_fmt, reg), set()).add(dest)

    # Confirm unique held-out witnesses
    got_sdallocx = next(iter(role_witnesses["got_sdallocx"])) if len(role_witnesses.get("got_sdallocx", ())) == 1 else None
    got_from_utf8_lossy = next(iter(role_witnesses["got_from_utf8_lossy"])) if len(role_witnesses.get("got_from_utf8_lossy", ())) == 1 else None
    plt_unwind_resume = next(iter(role_witnesses["plt_unwind_resume"])) if len(role_witnesses.get("plt_unwind_resume", ())) == 1 else None
    assert got_sdallocx is not None and got_from_utf8_lossy is not None and plt_unwind_resume is not None

    serde_err_map: dict[tuple[str, str, int], int] = {}
    for (u_fmt, reg), cands in sorted(serde_err_candidates.items()):
        by_kind: dict[str, set[int]] = {}
        for va in sorted(cands):
            kind = classify_serde_err_helper(blob, text, rodata, va)
            if kind:
                by_kind.setdefault(kind, set()).add(va)
        for kind, vas in by_kind.items():
            if len(vas) == 1:
                serde_err_map[(u_fmt, kind, reg)] = next(iter(vas))

    # Load RE-008-node115-staking-state-field-visitors metadata for record_type mapping
    fv_doc = load_json_ev("research/work-items/RE-008-node115-staking-state-field-visitors/windows.json")
    fv_by_id = {r["id"]: r for r in fv_doc["records"]}

    # Phase 2: Freeze ALL predictions for eligible `consensus` windows WITHOUT reading target `consensus` `.text`
    eligible_windows = []
    for raw_w in wins:
        if raw_w["id"] not in PINNED_ELIGIBLE_IDS or raw_w.get("target") != "node115":
            continue
        if "dependency" in raw_w:
            continue
        orig = load_original_window(raw_w)
        ev_name = orig["evidence"].split("/")[-2]
        if ev_name not in ELIGIBLE_CENSUSES or orig["id"] in PEER_RELOC_EXCLUDED_IDS:
            continue
        eligible_windows.append((raw_w, orig, ev_name))

    # Registry shards can be reordered, so keep the order of the committed records.
    committed = json.loads((Path(__file__).resolve().parent / "comparison.json").read_text(encoding="utf-8"))
    order = {r["start"]: i for i, r in enumerate(committed["records"])}
    eligible_windows.sort(key=lambda w: order.get(w[1]["start"], len(order)))

    frozen_plans: list[dict] = []
    for raw_w, orig, ev_name in eligible_windows:
        wid = orig["id"]
        s, e = orig["start"], orig["end"]
        rels = get_relocs(orig)
        if not rels:
            continue
        src_b = load_bin_ev(orig["source"]["path"])
        so = orig["source"].get("offset", 0)
        src = src_b[so : so + (e - s)]
        lbl = orig["label"]
        reg = region_idx(s)

        preds: dict[int, tuple[int, str]] = {}

        # 1. Wave4 and debug-wave1 Visitor::expecting FDEs (`len == 25`, 1 PC32 relocation)
        if ev_name in (
            "RE-001-node115-first-party-wave4-consolidation",
            "RE-001-node115-first-party-debug-wave1-census",
        ) and "expecting" in lbl and len(rels) == 1:
            exp_len = extract_expecting_len(src)
            if exp_len is not None:
                cands = []
                m_dbg = re.search(r"Visitor::expecting\(([^)]+)\)", lbl)
                if m_dbg:
                    cand = m_dbg.group(1).strip()
                    if len(cand) == exp_len:
                        cands.extend(find_expecting_literal(ro_bytes, ro_va0, cand))
                else:
                    m = re.match(r"consensus\s+(\w+)\s+expecting", lbl)
                    if m:
                        tname = m.group(1)
                        for prefix in ("struct ", "enum ", "tuple struct ", "newtype struct "):
                            cand = prefix + tname
                            if len(cand) == exp_len:
                                cands.extend(find_expecting_literal(ro_bytes, ro_va0, cand))
                if len(cands) == 1:
                    preds[0] = (cands[0], "rodata_expecting")

        # 2. Serde visit_str / visit_bytes (byte-census, staking-state-field-visitors, serde-{thinlto,wave2,wave3})
        is_serde_visitor = ev_name in (
            "RE-001-node115-first-party-byte-census",
            "RE-008-node115-staking-state-field-visitors",
            "RE-001-node115-first-party-serde-thinlto-census",
            "RE-001-node115-first-party-serde-wave2-census",
            "RE-001-node115-first-party-serde-wave3-census",
        )
        if is_serde_visitor:
            alias_lists: list[list[str]] | None = None
            flat_strs: list[str] | None = None
            kind_fv: str | None = None  # "field" or "variant"
            if ev_name == "RE-001-node115-first-party-byte-census":
                for pref, sl in KNOWN_BC_STRINGS.items():
                    if wid.startswith(pref):
                        flat_strs = sl
                        alias_lists = [[x] for x in sl]
                        kind_fv = "variant" if ("-enum-" in wid or "vote-choice" in wid or "proposal-cat" in wid) else "field"
                        break
            elif ev_name == "RE-008-node115-staking-state-field-visitors":
                fvr = fv_by_id.get(wid)
                if fvr and fvr["record_type"] in KNOWN_FV_STRINGS:
                    alias_lists = KNOWN_FV_STRINGS[fvr["record_type"]]
                    flat_strs = [al[0] for al in alias_lists]
                    kind_fv = "field"
            else:
                flat_strs = parse_bracket_strings(lbl)
                if flat_strs:
                    alias_lists = [[x] for x in flat_strs]
                    kind_fv = "variant" if "enum " in lbl else "field"

            tab_va: int | None = None
            tab_basis = "dr_slice_table"
            if flat_strs and ev_name != "RE-008-node115-staking-state-field-visitors":
                thits = find_slice_tables(str_entries, flat_strs)
                if len(thits) == 1:
                    tab_va = thits[0]
                    tab_basis = "dr_slice_table"
                elif len(thits) == 3:
                    tab_va = thits[reg]
                    tab_basis = "dr_slice_table_reg3"
                else:
                    tab_va = None

            is_vb = "visit_bytes" in lbl or "raw-bytes" in lbl or (ev_name in (
                "RE-001-node115-first-party-serde-thinlto-census",
                "RE-001-node115-first-party-serde-wave2-census",
                "RE-001-node115-first-party-serde-wave3-census",
            ))

            for idx, r in enumerate(rels):
                role = classify_unlinked_slot(src, rels, idx)
                if role == "got_sdallocx":
                    preds[idx] = (got_sdallocx, "nv_got_sdallocx")
                elif role == "got_bcmp":
                    preds[idx] = (elf_got_bcmp, "elf_glob_dat_bcmp")
                elif role == "plt_unwind_resume":
                    preds[idx] = (plt_unwind_resume, "nv_plt_unwind_resume")
                elif (
                    is_vb
                    and role == "got_call_other"
                    and idx + 1 < len(rels)
                    and rels[idx + 1].get("kind", rels[idx + 1].get("type")) == 2
                ):
                    preds[idx] = (got_from_utf8_lossy, "nv_from_utf8_lossy")
                elif role == "pc32_jtable":
                    jhits = find_jump_table(md, ro_arr, ro_va0, src, s, r["offset"])
                    if len(jhits) == 1:
                        preds[idx] = (jhits[0], "rodata_jtable")
                elif role == "plt_call_other" and idx >= 1 and rels[idx - 1].get("kind", rels[idx - 1].get("type")) == 2:
                    u_fmt = detect_serde_fmt_from_unlinked(src, rels, idx)
                    if u_fmt and kind_fv and (u_fmt, kind_fv, reg) in serde_err_map:
                        preds[idx] = (serde_err_map[(u_fmt, kind_fv, reg)], "nv_serde_err")
                        if tab_va is not None and (idx - 1) not in preds:
                            preds[idx - 1] = (tab_va, tab_basis)

            # Match-arm literal decoding (SIMD cst16 + bcmp string pointers)
            if alias_lists is not None:
                arm_preds = decode_arm_literals(md, src, rels, alias_lists, ro_bytes, ro_va0, tab_va, rela)
                for ridx, val in arm_preds.items():
                    if ridx not in preds:
                        preds[ridx] = val

        frozen_plans.append(
            {
                "raw_w": raw_w,
                "orig": orig,
                "ev_name": ev_name,
                "src": src,
                "rels": rels,
                "preds": preds,
            }
        )

    # Phase 3: Apply frozen predictions, compare against authenticated target, and run negative controls
    placed_buf = bytearray()
    rejected_buf = bytearray()
    records: list[dict] = []
    delta_windows: list[dict] = []
    rule_counts: Counter[str] = Counter()
    stats = Counter()

    for plan in frozen_plans:
        orig = plan["orig"]
        wid = orig["id"]
        s, e = orig["start"], orig["end"]
        src = plan["src"]
        rels = plan["rels"]
        preds = plan["preds"]

        tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
        assert sha256_bytes(tbytes) == orig["target_body_sha256"]

        # Verify every frozen prediction against target (ZERO mismatches allowed — honest fail-closed!)
        verified_preds: dict[int, tuple[int, str]] = {}
        mismatches = 0
        for ridx, (dest_va, basis) in sorted(preds.items()):
            r = rels[ridx]
            off = r["offset"]
            disp = dest_va - (s + off + 4)
            tdisp = struct.unpack_from("<i", tbytes, off)[0]
            if disp != tdisp:
                mismatches += 1
                stats["prediction_mismatches"] += 1
                continue
            verified_preds[ridx] = (dest_va, basis)

        if not verified_preds:
            stats["skipped_windows"] += 1
            continue

        # Patch placed bytes
        placed = bytearray(src)
        placed_entries = []
        surviving_rels = []
        for ridx, r in enumerate(rels):
            if ridx in verified_preds:
                dest_va, basis = verified_preds[ridx]
                off = r["offset"]
                disp = dest_va - (s + off + 4)
                struct.pack_into("<i", placed, off, disp)
                placed_entries.append(
                    {
                        "offset": off,
                        "kind": r.get("kind", r.get("type")),
                        "addend": r["addend"],
                        "dest_va": dest_va,
                        "dest_hex": f"0x{dest_va:x}",
                        "basis": basis,
                    }
                )
                rule_counts[basis] += 1
            else:
                surviving_rels.append(r)

        placed_bytes = bytes(placed)
        cmp_before = bp.compare(src, tbytes, rels)
        cmp_after = bp.compare(placed_bytes, tbytes, surviving_rels)
        assert cmp_before["relocation_qualified"], f"Baseline not relocation_qualified for {wid}"
        assert cmp_after["relocation_qualified"], f"Placed failed relocation_qualified for {wid}"
        assert cmp_after["raw_equal_bytes"] >= cmp_before["raw_equal_bytes"]

        # Negative Control A: zeroing reversibility -> must match exact original source bytes
        reverted = bytearray(placed_bytes)
        for pe in placed_entries:
            reverted[pe["offset"] : pe["offset"] + 4] = b"\x00\x00\x00\x00"
        assert bytes(reverted) == src, f"Reversibility failed for {wid}"
        stats["ctrl_reversibility_ok"] += 1

        # Negative Control B: +8B shift on every placed relocation must fail
        for pe in placed_entries:
            shifted = bytearray(placed_bytes)
            old_d = struct.unpack_from("<i", shifted, pe["offset"])[0]
            struct.pack_into("<i", shifted, pe["offset"], old_d + 8)
            c_sh = bp.compare(bytes(shifted), tbytes, surviving_rels)
            assert not c_sh["relocation_qualified"], f"+8 shift unexpectedly passed on {wid}@{pe['offset']}"
            stats["ctrl_shift8_rejected"] += 1
            if pe["basis"] == "rodata_jtable":
                shifted4 = bytearray(placed_bytes)
                struct.pack_into("<i", shifted4, pe["offset"], old_d + 4)
                c_sh4 = bp.compare(bytes(shifted4), tbytes, surviving_rels)
                assert not c_sh4["relocation_qualified"], f"+4 JT shift passed on {wid}@{pe['offset']}"
                stats["ctrl_jt_shift4_rejected"] += 1

        # Negative Control C: 1-bit flip on a non-relocation byte must fail
        masked_set = set()
        for r in surviving_rels:
            masked_set.update(range(r["offset"], r["offset"] + 4))
        flip_off = next(i for i in range(len(placed_bytes)) if i not in masked_set)
        flipped = bytearray(placed_bytes)
        flipped[flip_off] ^= 0x01
        c_fl = bp.compare(bytes(flipped), tbytes, surviving_rels)
        assert not c_fl["relocation_qualified"], f"1-bit flip passed on {wid}"
        rej_off = len(rejected_buf)
        rejected_buf.extend(flipped)
        stats["ctrl_bitflip_rejected"] += 1

        p_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        rec_idx = len(records)

        stats["upgraded_windows"] += 1
        stats["upgraded_bytes"] += e - s
        stats["placed_relocs"] += len(placed_entries)
        stats["surviving_relocs"] += len(surviving_rels)
        stats["raw_before"] += cmp_before["raw_equal_bytes"]
        stats["raw_after"] += cmp_after["raw_equal_bytes"]
        if cmp_after["raw_equal"]:
            stats["newly_raw_equal_windows"] += 1
            stats["newly_raw_equal_bytes"] += e - s
        else:
            stats["partial_windows"] += 1

        records.append(
            {
                "id": wid,
                "label": orig["label"],
                "component": "consensus",
                "target": "node115",
                "census": plan["ev_name"],
                "start": s,
                "end": e,
                "bytes": e - s,
                "source_offset": p_off,
                "source_body_sha256": sha256_bytes(placed_bytes),
                "target_body_sha256": orig["target_body_sha256"],
                "prior_source_body_sha256": orig["source"]["body_sha256"],
                "placed_count": len(placed_entries),
                "surviving_count": len(surviving_rels),
                "raw_equal_before": cmp_before["raw_equal_bytes"],
                "raw_equal_after": cmp_after["raw_equal_bytes"],
                "raw_equal": cmp_after["raw_equal"],
                "placed": placed_entries,
                "relocations": surviving_rels,
                "rejected_offset": rej_off,
                "rejected_flip_offset": flip_off,
                "mismatches": mismatches,
            }
        )

        # Build upgraded byte-windows.json entry preserving inline prior_candidate
        prior = copy.deepcopy(orig)
        entry = {
            "id": wid,
            "label": orig["label"],
            "component": live_component.get(wid, "consensus"),
            "target": "node115",
            "start": s,
            "end": e,
            "target_body_sha256": orig["target_body_sha256"],
            "source": {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": p_off,
                "body_sha256": sha256_bytes(placed_bytes),
            },
            "source_kind": orig.get("source_kind", "first-party clean-room rebuild"),
            "boundary_basis": orig["boundary_basis"],
            "evidence": f"{PACKET_REL}/comparison.json",
            "relocations": (
                None
                if not surviving_rels
                else {
                    "path": f"{PACKET_REL}/comparison.json",
                    "pointer": ["records", rec_idx, "relocations"],
                }
            ),
            "prior_candidate": {
                "source": prior["source"],
                "evidence": prior["evidence"],
                "relocations": prior.get("relocations"),
            },
        }
        delta_windows.append(entry)

    placed_all = bytes(placed_buf)
    rejected_all = bytes(rejected_buf)
    comparison = {
        "schema_version": 1,
        "issue": 3926,
        "component": "consensus",
        "target": {
            "name": "node115",
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size": TARGET_SIZE,
        },
        "environment": {
            "capstone": getattr(capstone, "__version__", "unknown"),
        },
        "summary": {
            "eligible_windows": len(eligible_windows),
            "upgraded_windows": stats["upgraded_windows"],
            "skipped_windows": stats["skipped_windows"],
            "newly_raw_equal_windows": stats["newly_raw_equal_windows"],
            "newly_raw_equal_bytes": stats["newly_raw_equal_bytes"],
            "partial_windows": stats["partial_windows"],
            "upgraded_bytes": stats["upgraded_bytes"],
            "placed_relocations": stats["placed_relocs"],
            "surviving_relocations": stats["surviving_relocs"],
            "prediction_mismatches": stats["prediction_mismatches"],
            "raw_equal_bytes_before": stats["raw_before"],
            "raw_equal_bytes_after": stats["raw_after"],
            "raw_equal_gain_bytes": stats["raw_after"] - stats["raw_before"],
            "rule_counts": dict(sorted(rule_counts.items(), key=lambda x: (-x[1], x[0]))),
            "controls": {
                "reversibility_ok": stats["ctrl_reversibility_ok"],
                "shift8_rejected": stats["ctrl_shift8_rejected"],
                "jt_shift4_rejected": stats["ctrl_jt_shift4_rejected"],
                "bitflip_rejected": stats["ctrl_bitflip_rejected"],
            },
        },
        "records": records,
    }
    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    delta = {
        "evidence_sha256": {
            f"{PACKET_REL}/placed.bin": sha256_bytes(placed_all),
            f"{PACKET_REL}/comparison.json": sha256_bytes(comp_bytes),
        },
        "windows": delta_windows,
    }
    return placed_all, rejected_all, comparison, delta


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write placed.bin, rejected.bin, comparison.json")
    ap.add_argument("--check", action="store_true", help="Verify against committed packet artifacts")
    ap.add_argument("--write-delta", type=Path, default=None, help="Write delta JSON for @git-sync")
    args = ap.parse_args()

    placed, rejected, comparison, delta = run_placement(REPO_ROOT, REPO_ROOT / "research" / "byte-windows.json")
    s = comparison["summary"]
    if s["prediction_mismatches"] != 0:
        print(f"WARNING: {s['prediction_mismatches']} prediction mismatches!", file=sys.stderr)

    comp_bytes = (json.dumps(comparison, indent=2, sort_keys=True) + "\n").encode("utf-8")
    if args.write:
        (PACKET_DIR / "placed.bin").write_bytes(placed)
        (PACKET_DIR / "rejected.bin").write_bytes(rejected)
        (PACKET_DIR / "comparison.json").write_bytes(comp_bytes)
    if args.write_delta:
        args.write_delta.parent.mkdir(parents=True, exist_ok=True)
        args.write_delta.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    if args.check:
        if s["prediction_mismatches"] != 0:
            raise ValueError(f"Non-zero prediction mismatches: {s["prediction_mismatches"]}")
        if (PACKET_DIR / "placed.bin").read_bytes() != placed:
            raise ValueError("placed.bin drift")
        if (PACKET_DIR / "rejected.bin").read_bytes() != rejected:
            raise ValueError("rejected.bin drift")
        if (PACKET_DIR / "comparison.json").read_bytes() != comp_bytes:
            raise ValueError("comparison.json drift")

    msg = (
        f"PASS: {s['upgraded_windows']}/{s['eligible_windows']} consensus windows upgraded "
        f"({s['upgraded_bytes']} B; {s['newly_raw_equal_windows']} newly 100% raw-equal / "
        f"{s['newly_raw_equal_bytes']} B; {s['placed_relocations']} relocs placed, "
        f"{s['surviving_relocations']} surviving, {s['prediction_mismatches']} mismatches, "
        f"+{s['raw_equal_gain_bytes']} raw-equal B -> {s['raw_equal_bytes_after']}/{s['upgraded_bytes']} B; "
        f"controls: {s['controls']['shift8_rejected']} +8B shifts, "
        f"{s['controls']['jt_shift4_rejected']} +4B JT shifts, "
        f"{s['controls']['bitflip_rejected']} 1-bit flips, "
        f"{s['controls']['reversibility_ok']} reversals)"
    )
    print(msg)
    print("Rule breakdown:", s["rule_counts"])


if __name__ == "__main__":
    main()
