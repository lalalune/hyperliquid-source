#!/usr/bin/env python3
"""Independently derive and verify reference placements across all 168 node #115 info-api windows.

Zero circularity: every placement is derived from ELF dynamic/GOT/PLT tables,
unique .rodata/.data.rel.ro literal/Location/switch-table scans, or already-matched
byte-windows.json FDEs using instruction patterns in the compiled source bytes ONLY —
never by reading target displacements. Ambiguous sites remain unplaced and retain
their original relocation masks.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import struct
import subprocess
import sys
from pathlib import Path

PACKET_DIR = Path(__file__).resolve().parent
REPO_ROOT = PACKET_DIR.parents[2]
BINARY_PATH = REPO_ROOT / "artifacts" / "node" / "115" / "hl-node"
BYTE_WINDOWS_PATH = REPO_ROOT / "research" / "byte-windows.json"
COMPONENTS_PATH = REPO_ROOT / "research" / "components.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
sys.path.append(str(REPO_ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402

EXPECTED_BINARY_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
EXPECTED_BINARY_SIZE = 105_896_032

INFO_REQUEST_VARIANTS = [
    "fileSnapshot", "webData2", "webData3", "meta", "spotMeta",
    "outcomeMeta", "outcomeDeployerLimits", "clearinghouseState",
    "spotClearinghouseState", "openOrders", "exchangeStatus",
    "frontendOpenOrders", "activeAssetData", "maxMarketOrderNtls",
    "vaultSummaries", "userVaultEquities", "leadingVaults", "extraAgents",
    "subAccounts", "subAccounts2", "userFees", "userRateLimit",
    "spotDeployState", "spotPairDeployAuctionStatus", "perpDeployAuctionStatus",
    "votes", "delegations", "delegatorSummary", "maxBuilderFee",
    "userToMultiSigSigners", "userRole", "perpsAtOpenInterestCap",
    "perpDexLimits", "validatorL1Votes", "marginTable", "perpDexs",
    "allPerpMetas", "userDexAbstraction", "perpDexStatus",
    "borrowLendUserState", "borrowLendReserveState", "allBorrowLendReserveStates",
    "userAbstraction", "perpAnnotation", "perpCategories",
    "perpConciseAnnotations", "tokenAnnotation", "tokenConciseAnnotations",
    "settledOutcome", "settledQuestion", "approvedBuilders",
    "gossipPriorityAuctionStatus", "outcomeTemplates", "aqav2InterestHistory",
    "userStarState",
]

CONTIGUOUS_ASSET_CTX_FIELDS = (
    b"fundingopenInterestprevDayPxdayNtlVlmpremiummarkPxmidPximpactPxs"
    b"dayBaseVlmcirculatingSupplytotalSupply"
)
ASSET_CTX_FIELD_OFFSETS = {
    b"funding": 0,
    b"openInterest": 7,
    b"prevDayPx": 19,
    b"dayNtlVlm": 28,
    b"premium": 37,
    b"markPx": 44,
    b"midPx": 50,
    b"impactPxs": 55,
    b"dayBaseVlm": 64,
    b"circulatingSupply": 74,
    b"totalSupply": 91,
}


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def parse_elf_tables(image: bytes) -> dict:
    secs = {s["name"]: s for s in sections(image)}

    def va_to_off(va: int) -> int | None:
        for s in secs.values():
            if s["address"] <= va < s["address"] + s["size"]:
                return s["offset"] + (va - s["address"])
        return None

    # Parse .dynsym + .dynstr
    dynsym = secs[".dynsym"]
    dynstr = secs[".dynstr"]
    dynstr_bytes = image[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
    sym_names: dict[int, str] = {}
    for idx in range(dynsym["size"] // 24):
        st_name = struct.unpack_from("<I", image, dynsym["offset"] + idx * 24)[0]
        end = dynstr_bytes.find(b"\x00", st_name)
        sym_names[idx] = dynstr_bytes[st_name:end].decode("utf-8", errors="replace")

    # Parse .rela.dyn
    rela_dyn = secs[".rela.dyn"]
    rel_relative: dict[int, int] = {}
    rel_glob_dat: dict[str, list[int]] = {}
    for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", image, off)
        r_type = r_info & 0xFFFFFFFF
        r_sym = r_info >> 32
        if r_type == 8:  # R_X86_64_RELATIVE
            rel_relative[r_off] = r_add
        elif r_type == 6:  # R_X86_64_GLOB_DAT
            rel_glob_dat.setdefault(sym_names.get(r_sym, ""), []).append(r_off)

    # Parse .rela.plt and map JUMP_SLOT GOT addresses to .plt stubs
    rela_plt = secs[".rela.plt"]
    plt_sec = secs[".plt"]
    plt_bytes = image[plt_sec["offset"] : plt_sec["offset"] + plt_sec["size"]]
    jump_slots: dict[str, int] = {}
    for off in range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24):
        r_off, r_info, _r_add = struct.unpack_from("<QQq", image, off)
        r_type = r_info & 0xFFFFFFFF
        r_sym = r_info >> 32
        if r_type == 7:  # R_X86_64_JUMP_SLOT
            jump_slots[sym_names.get(r_sym, "")] = r_off

    plt_stubs: dict[str, int] = {}
    for name, got_va in jump_slots.items():
        # Standard x86-64 PLT stub contains ff 25 <disp32> jumping through got_va
        for pos in range(0, len(plt_bytes) - 6):
            if plt_bytes[pos : pos + 2] == b"\xff\x25":
                disp = struct.unpack_from("<i", plt_bytes, pos + 2)[0]
                if plt_sec["address"] + pos + 6 + disp == got_va:
                    # Stub starts at 16-byte boundary (pos or pos - 4 if endbr64)
                    stub_va = plt_sec["address"] + (pos & ~0xF)
                    plt_stubs[name] = stub_va
                    break

    return {
        "secs": secs,
        "va_to_off": va_to_off,
        "rel_relative": rel_relative,
        "rel_glob_dat": rel_glob_dat,
        "plt_stubs": plt_stubs,
    }


def derive_got_and_plt_bindings(elf: dict, registry: dict) -> dict[str, int]:
    """Independently derive all 8 GOT slots + _Unwind_Resume@plt without reading callers."""
    got_sec = elf["secs"][".got"]
    got_lo, got_hi = got_sec["address"], got_sec["address"] + got_sec["size"]

    # Map matched FDE target start -> list of GOT VAs whose R_X86_64_RELATIVE points to it
    target_to_got: dict[int, list[int]] = {}
    for slot_va, target_va in elf["rel_relative"].items():
        if got_lo <= slot_va < got_hi:
            target_to_got.setdefault(target_va, []).append(slot_va)

    # Identify the 7 internal runtime functions from already-matched windows in byte-windows.json
    label_rules = {
        "_rjem_malloc": lambda w: w.get("dependency") == "native-libraries" and w["label"].endswith(" _rjem_malloc"),
        "_rjem_sdallocx": lambda w: w.get("dependency") == "native-libraries" and w["label"].endswith(" _rjem_sdallocx"),
        "handle_alloc_error": lambda w: w.get("dependency") == "rust-alloc" and "handle_alloc_error" in w["label"] and w["start"] in target_to_got,
        "panic_in_cleanup": lambda w: w.get("dependency") == "rust-core" and w["label"].endswith("16panic_in_cleanup"),
        "panic_const_async_fn_resumed": lambda w: w.get("dependency") == "rust-core" and w["label"].endswith("28panic_const_async_fn_resumed"),
        "panic_const_async_fn_resumed_panic": lambda w: w.get("dependency") == "rust-core" and w["label"].endswith("34panic_const_async_fn_resumed_panic"),
        "serde_json_error_syntax": lambda w: w.get("dependency") == "vendored-crates" and "serde_json5error5Error6syntax" in w["label"] and w["start"] in target_to_got,
    }

    bindings: dict[str, int] = {}
    for key, pred in label_rules.items():
        cands = [w["start"] for w in registry["windows"] if w.get("target") == "node115" and pred(w)]
        got_cands = sorted({g for c in cands for g in target_to_got.get(c, [])})
        if len(got_cands) != 1:
            raise AssertionError(f"Expected unique GOT slot for {key}, found {[hex(x) for x in got_cands]}")
        bindings[key] = got_cands[0]

    memcpy_gots = [g for g in elf["rel_glob_dat"].get("memcpy", []) if got_lo <= g < got_hi]
    if len(memcpy_gots) != 1:
        raise AssertionError(f"Expected unique GOT slot for memcpy, found {[hex(x) for x in memcpy_gots]}")
    bindings["memcpy"] = memcpy_gots[0]

    if "_Unwind_Resume" not in elf["plt_stubs"]:
        raise AssertionError("Missing _Unwind_Resume PLT stub")
    bindings["_Unwind_Resume@plt"] = elf["plt_stubs"]["_Unwind_Resume"]
    return bindings


def derive_location_bindings(image: bytes, elf: dict) -> dict[tuple[int, int], int]:
    """Scan .data.rel.ro + .rela.dyn for unique info_server/src/abci_state_info_handler.rs Locations."""
    dr = elf["secs"][".data.rel.ro"]
    va_to_off = elf["va_to_off"]
    rel_relative = elf["rel_relative"]
    fname = b"info_server/src/abci_state_info_handler.rs"
    found: dict[tuple[int, int], list[int]] = {}
    for off in range(dr["offset"], dr["offset"] + dr["size"] - 16, 8):
        va = dr["address"] + (off - dr["offset"])
        ptr = rel_relative.get(va)
        if ptr is None:
            continue
        poff = va_to_off(ptr)
        if poff is None:
            continue
        ln, line, col = struct.unpack_from("<QII", image, off + 8)
        if ln == len(fname) and image[poff : poff + len(fname)] == fname:
            found.setdefault((line, col), []).append(va)

    unique_locs: dict[tuple[int, int], int] = {}
    for key in ((81, 12), (82, 16), (127, 12), (664, 120)):
        cands = found.get(key, [])
        if len(cands) != 1:
            raise AssertionError(f"Expected unique Location for {key}, found {[hex(x) for x in cands]}")
        unique_locs[key] = cands[0]
    return unique_locs


def derive_info_request_variant_table(image: bytes, elf: dict) -> int:
    """Locate the unique 55-entry &str slice table for InfoRequest variants in .data.rel.ro."""
    dr = elf["secs"][".data.rel.ro"]
    va_to_off = elf["va_to_off"]
    rel_relative = elf["rel_relative"]
    first_b = INFO_REQUEST_VARIANTS[0].encode("ascii")
    matches: list[int] = []
    for off in range(dr["offset"], dr["offset"] + dr["size"] - 16 * len(INFO_REQUEST_VARIANTS), 8):
        va = dr["address"] + (off - dr["offset"])
        ptr0 = rel_relative.get(va)
        if ptr0 is None:
            continue
        ln0 = struct.unpack_from("<Q", image, off + 8)[0]
        if ln0 != len(first_b):
            continue
        poff0 = va_to_off(ptr0)
        if poff0 is None or image[poff0 : poff0 + ln0] != first_b:
            continue
        # Verify all 55 entries match (order-independent set check against INFO_REQUEST_VARIANTS)
        seen = []
        ok = True
        for i in range(len(INFO_REQUEST_VARIANTS)):
            p = rel_relative.get(va + 16 * i)
            if p is None:
                ok = False
                break
            ln = struct.unpack_from("<Q", image, off + 16 * i + 8)[0]
            poff = va_to_off(p)
            if poff is None or ln > 64:
                ok = False
                break
            seen.append(image[poff : poff + ln].decode("ascii", errors="replace"))
        if ok and set(seen) == set(INFO_REQUEST_VARIANTS):
            matches.append(va)
    if len(matches) != 1:
        raise AssertionError(f"Expected unique InfoRequest variant table, got {[hex(x) for x in matches]}")
    return matches[0]


def derive_visitor_strings(image: bytes, elf: dict, info_windows: list[dict], source_bytes_map: dict[str, bytes]) -> dict[str, dict]:
    """Derive whole-description .rodata VAs for all 41 NodeInfoRequest Visitor::expecting methods."""
    ro = elf["secs"][".rodata"]
    ro_bytes = image[ro["offset"] : ro["offset"] + ro["size"]]
    dr = elf["secs"][".data.rel.ro"]
    rel_relative = elf["rel_relative"]

    # Build map of dyn Expected vtables in .data.rel.ro: fmt_va -> [vtable_va]
    vtable_by_fmt: dict[int, list[int]] = {}
    for off in range(dr["offset"], dr["offset"] + dr["size"] - 24, 8):
        va = dr["address"] + (off - dr["offset"])
        if va in rel_relative:
            continue  # drop slot must be null (0)
        drop_q, sz_q, al_q = struct.unpack_from("<QQQ", image, off)
        if drop_q == 0 and sz_q == 0 and al_q == 1:
            fmt_va = rel_relative.get(va + 24)
            if fmt_va is not None:
                vtable_by_fmt.setdefault(fmt_va, []).append(va)

    results: dict[str, dict] = {}
    for w in info_windows:
        if "-exp-" not in w["id"]:
            continue
        lbl = w["label"]
        # Extract "(struct variant NodeInfoRequest::...)"
        start_i = lbl.index("(") + 1
        end_i = lbl.index(")", start_i)
        desc = lbl[start_i:end_i].encode("ascii")
        src = source_bytes_map[w["id"]]
        compiled_len = struct.unpack_from("<I", src, 19)[0]
        if compiled_len != len(desc):
            raise AssertionError(f"{w['id']}: compiled len {compiled_len} != {len(desc)}")

        occ: list[tuple[int, bytes]] = []
        pos = 0
        while True:
            idx = ro_bytes.find(desc, pos)
            if idx == -1:
                break
            aft = ro_bytes[idx + len(desc) : idx + len(desc) + 12]
            occ.append((ro["address"] + idx, aft))
            pos = idx + 1
        whole = [a for a, aft in occ if not aft.startswith(b" with ") and not aft.startswith(b"2")]
        if len(whole) != 1:
            raise AssertionError(f"{w['id']}: expected 1 whole match for {desc!r}, got {len(whole)}")
        vtables = vtable_by_fmt.get(w["start"], [])
        if not vtables:
            raise AssertionError(f"{w['id']}: no .data.rel.ro dyn Expected vtable pointing to {hex(w['start'])}")
        results[w["id"]] = {
            "description": desc.decode("ascii"),
            "rodata_va": whole[0],
            "all_occurrences": [hex(a) for a, _ in occ],
            "vtable_vas": [hex(v) for v in vtables],
        }
    return results


def build_rodata_switch_index(image: bytes, elf: dict) -> tuple[tuple[int, ...], dict[int, list[int]], int]:
    ro = elf["secs"][".rodata"]
    text = elf["secs"][".text"]
    ro_bytes = image[ro["offset"] : ro["offset"] + ro["size"]]
    ro_words = struct.unpack(f"<{ro['size'] // 4}i", ro_bytes[: (ro["size"] // 4) * 4])
    ro_base = ro["address"]
    t_lo, t_hi = text["address"], text["address"] + text["size"]
    by_arm0: dict[int, list[int]] = {}
    for i, val in enumerate(ro_words):
        t = ro_base + 4 * i + val
        if t_lo <= t < t_hi:
            by_arm0.setdefault(t, []).append(i)
    return ro_words, by_arm0, ro_base


def derive_async_poll_switch_arms(src: bytes, rels: list[dict], got_roles: dict[int, str]) -> list[int] | None:
    """Derive exact 4-state async Future::poll switch arms from compiled source bytes ONLY.

    Every 4-state Rust async Future::poll switch table maps:
      state 0 (Unresumed) -> immediately after `jmp *%rax` (off_after_jmp)
      state 1 (Returned)  -> `lea loc(%rip), %rdi; call *panic_const_async_fn_resumed(%rip)`
      state 2 (Panicked)  -> `lea loc(%rip), %rdi; call *panic_const_async_fn_resumed_panic(%rip)`
      state 3 (Suspended) -> `mov 0x..(%rbx), %rsi; mov 0x..(%rbx), %rax; jmp poll_site`
    """
    # Find `lea disp(%rip), %rcx; movslq (%rcx,%rax,4), %rax; add %rcx, %rax; jmp *%rax`
    sw_off = None
    for r in rels:
        off = r["offset"]
        if off >= 3 and src[off - 3 : off] == b"\x48\x8d\x0d" and src[off + 4 : off + 13] == b"\x48\x63\x04\x81\x48\x01\xc8\xff\xe0":
            sw_off = off
            break
    if sw_off is None:
        return None
    arm0 = sw_off + 13

    # Find state 1 & state 2 panic arms via GOT role offsets (preceded by `48 8d 3d XX XX XX XX` = lea disp(%rip), %rdi)
    arm1 = arm2 = None
    for off, role in got_roles.items():
        if role == "panic_const_async_fn_resumed":
            # `call *disp(%rip)` is at off-2..off+4; preceding `lea disp(%rip), %rdi` is 7 bytes earlier (off-9)
            if off >= 9 and src[off - 9 : off - 6] == b"\x48\x8d\x3d":
                arm1 = off - 9
        elif role == "panic_const_async_fn_resumed_panic":
            if off >= 9 and src[off - 9 : off - 6] == b"\x48\x8d\x3d":
                arm2 = off - 9
    if arm1 is None or arm2 is None:
        return None

    # Find state 3 arm: right before `arm3` is a `jmp` / `ret` ending state 0's alloc/setup,
    # and `arm3` starts with `48 8b 73 XX 48 8b 43 YY` (mov XX(%rbx), %rsi; mov YY(%rbx), %rax)
    # OR `48 8b 7b XX 48 8b 43 YY` / `48 8b 73 XX 48 8b 43 YY eb ZZ`.
    # Scan between arm0 and min(arm1, arm2) for loading Box<dyn Future> (ptr, vtable) from %rbx:
    # - offset 0: `48 8b 33 48 8b 43 08` (`mov (%rbx), %rsi; mov 8(%rbx), %rax`)
    # - offset disp8: `48 8b 73 XX 48 8b 43 YY` where YY == XX + 8
    # preceded by `eb ??` / `e9 ..` / `c3`
    arm3_cands = []
    for pos in range(arm0, min(arm1, arm2)):
        is_off0 = src[pos : pos + 7] == b"\x48\x8b\x33\x48\x8b\x43\x08"
        is_disp8 = (
            src[pos : pos + 3] == b"\x48\x8b\x73"
            and src[pos + 4 : pos + 7] == b"\x48\x8b\x43"
            and src[pos + 7] == src[pos + 3] + 8
        )
        if is_off0 or is_disp8:
            if pos >= 2 and src[pos - 2] == 0xEB:
                arm3_cands.append(pos)
            elif pos >= 5 and src[pos - 5] == 0xE9:
                arm3_cands.append(pos)
            elif pos >= 1 and src[pos - 1] == 0xC3:
                arm3_cands.append(pos)
    # Also handle `0x2a6a660` (`48 8b 73 08 48 8b 43 10` preceded by `eb 08` or `e9`) — already covered!
    if len(arm3_cands) != 1:
        return None
    arm3 = arm3_cands[0]
    return [arm0, arm1, arm2, arm3]


def classify_compiled_relocations(w: dict, src: bytes, rels: list[dict]) -> dict[int, str]:
    """Classify each relocation offset purely from compiled source bytes & window metadata."""
    wid = w["id"]
    roles: dict[int, str] = {}
    n = len(src)

    # Pass 1: GOT slots (kind == 9)
    got_offs = [r["offset"] for r in rels if r.get("kind", r.get("type")) == 9]
    if w["start"] in (0x2ED7CE0, 0x2ED7F30, 0x2F13E00):
        # Struct serializers have only 1 GOT slot: serde_json::error::Error::syntax
        if len(got_offs) == 1:
            roles[got_offs[0]] = "got:serde_json_error_syntax"
    else:
        # Check for 2-state inner async poll panic pattern:
        # `48 8d 3d <loc> 83 f8 01 75 06 ff 15 <resumed> ff 15 <resumed_panic>`
        # (or `83 f8 01 48 8d 3d <loc> 75 06 ...` or `cmp $1, %eax; jne +6`)
        for r in rels:
            off = r["offset"]
            if r.get("kind", r.get("type")) == 2 and off >= 3 and src[off - 3 : off] == b"\x48\x8d\x3d":
                if src[off + 4 : off + 11] == b"\x83\xf8\x01\x75\x06\xff\x15" and src[off + 15 : off + 17] == b"\xff\x15":
                    roles[off + 11] = "got:panic_const_async_fn_resumed"
                    roles[off + 17] = "got:panic_const_async_fn_resumed_panic"
                    if "inner async poll" in w["label"] or "abci_state_info_handler async poll" in w["label"]:
                        roles[off] = "loc:81:12"

        for off in got_offs:
            if off in roles:
                continue
            # Verify `ff 15` (call *disp(%rip)) or `ff 25` (jmp *disp(%rip)) at off-2..off
            if off < 2 or src[off - 2 : off] not in (b"\xff\x15", b"\xff\x25"):
                continue
            after = src[off + 4 : off + 12]
            before = src[max(0, off - 18) : off - 2]
            # 1. malloc: `mov $imm32, %edi` (`bf xx xx xx xx`) + `ff 15` + `48 85 c0` (`test %rax, %rax`)
            if after.startswith(b"\x48\x85\xc0") and len(before) >= 5 and before[-5] == 0xBF:
                roles[off] = "got:_rjem_malloc"
            # 2. handle_alloc_error: `bf .. be .. ff 15` + `0f 0b` (`ud2`)
            elif after.startswith(b"\x0f\x0b") and len(before) >= 10 and before[-10] == 0xBF and before[-5] == 0xBE:
                roles[off] = "got:handle_alloc_error"
            # 3. sdallocx: preceded by `cmovae %ecx, %edx; mov %r.., %rdi` OR `xor %edx, %edx`
            elif (b"\x0f\x43\xd1" in before) or before.endswith(b"\x31\xd2"):
                roles[off] = "got:_rjem_sdallocx"
            # 4. panic_const_async_fn_resumed_panic / panic_const_async_fn_resumed:
            #    preceded by `48 8d 3d 00 00 00 00` (lea Location(%rip), %rdi)
            elif len(before) >= 7 and before[-7:-4] == b"\x48\x8d\x3d":
                # Check if immediately followed by ANOTHER `48 8d 3d .. ff 15 ..` (pair: panicked first, completed second!)
                if after.startswith(b"\x48\x8d\x3d"):
                    roles[off] = "got:panic_const_async_fn_resumed_panic"
                elif off >= 15 and src[off - 15 : off - 13] == b"\xff\x15" and (off - 13) in roles and roles[off - 13] == "got:panic_const_async_fn_resumed_panic":
                    roles[off] = "got:panic_const_async_fn_resumed"
                else:
                    # Single or non-adjacent: check if jump/switch target or inner 2-state poll (panicked before completed)
                    roles[off] = "got:panic_async_ambig"
            # 5. memcpy: preceded by `mov $imm, %edx` (`ba ..`) or `mov %r.., %rdx`
            elif len(before) >= 5 and (before[-5] == 0xBA or b"\xba" in before[-12:]):
                roles[off] = "got:memcpy"
            # 6. panic_in_cleanup: at end of function or immediately after `_Unwind_Resume` (`e8 ..`)
            elif off + 4 == n or (off >= 7 and src[off - 7] == 0xE8) or after.startswith(b"\x48\x89\xc7") or after.startswith(b"\x49\x89\xc6") or after.startswith(b"\x48\x89\xc3"):
                roles[off] = "got:panic_in_cleanup"

        # Disambiguate any non-adjacent async panic pair (panicked always appears before completed in rustc 1.95)
        ambigs = sorted(o for o, role in roles.items() if role == "got:panic_async_ambig")
        if len(ambigs) == 2:
            # In inner 2-state polls (`cmp $1, %al; je completed; cmp $2, %al; je panicked`), verify order from branch opcodes!
            a0, a1 = ambigs
            # Check jump targets in src[0..min(a0,a1)] for `3c 01` (cmp $1) vs `3c 02` (cmp $2)
            # In rustc 1.95, `je` after `cmp $1` targets `panic_const_async_fn_resumed`, and `cmp $2` targets `panic_const_async_fn_resumed_panic`
            arm_a0 = a0 - 9
            arm_a1 = a1 - 9
            found_cmp1 = found_cmp2 = None
            for p in range(0, min(arm_a0, arm_a1)):
                if src[p : p + 2] == b"\x3c\x01":
                    # Next is `74 disp8` or `0f 84 disp32`
                    if src[p + 2] == 0x74:
                        tgt = p + 4 + struct.unpack_from("<b", src, p + 3)[0]
                        found_cmp1 = tgt
                    elif src[p + 2 : p + 4] == b"\x0f\x84":
                        tgt = p + 8 + struct.unpack_from("<i", src, p + 4)[0]
                        found_cmp1 = tgt
                elif src[p : p + 2] == b"\x3c\x02":
                    if src[p + 2] == 0x74:
                        tgt = p + 4 + struct.unpack_from("<b", src, p + 3)[0]
                        found_cmp2 = tgt
                    elif src[p + 2 : p + 4] == b"\x0f\x84":
                        tgt = p + 8 + struct.unpack_from("<i", src, p + 4)[0]
                        found_cmp2 = tgt
            if found_cmp1 == arm_a1 and found_cmp2 == arm_a0:
                roles[a0] = "got:panic_const_async_fn_resumed_panic"
                roles[a1] = "got:panic_const_async_fn_resumed"
            elif found_cmp1 == arm_a0 and found_cmp2 == arm_a1:
                roles[a0] = "got:panic_const_async_fn_resumed"
                roles[a1] = "got:panic_const_async_fn_resumed_panic"
            else:
                # Check if `cmp $1` falls through to `arm_a0` or jumps to `arm_a1` (jne -> panicked, fallthrough -> completed)
                del roles[a0]
                del roles[a1]
        else:
            for o in ambigs:
                del roles[o]

    # Pass 2: PLT32 (_Unwind_Resume@plt) and drop_in_place::<Pin<Box<dyn Future>>>
    for r in rels:
        off = r["offset"]
        kind = r.get("kind", r.get("type"))
        if kind != 4 or off < 1 or src[off - 1] != 0xE8:
            continue
        # `drop_in_place::<Pin<Box<dyn Future>>>`: in unwind pad preceded by loading (ptr, vtable) into (%rdi, %rsi)
        # - offset 0: `48 8b 3b 48 8b 73 08` (`mov (%rbx), %rdi; mov 8(%rbx), %rsi`)
        # - offset disp8: `48 8b 7b XX 48 8b 73 YY` where YY == XX + 8
        if off >= 8 and src[off - 8 : off - 1] == b"\x48\x8b\x3b\x48\x8b\x73\x08":
            roles[off] = "text:drop_pin_box_dyn_future_2aa8a20" if w["start"] == 0x2A6A660 else "text:drop_pin_box_dyn_future_29e1c90"
            continue
        if off >= 9:
            prev8 = src[off - 9 : off - 1]
            if prev8[0:3] == b"\x48\x8b\x7b" and prev8[4:7] == b"\x48\x8b\x73" and prev8[7] == prev8[3] + 8:
                roles[off] = "text:drop_pin_box_dyn_future_2aa8a20" if w["start"] == 0x2A6A660 else "text:drop_pin_box_dyn_future_29e1c90"
                continue

        # `_Unwind_Resume@plt`: in unwind pads preceded by `mov %r.., %rdi` (3B: 48/4c 89 xx where dst=rdi)
        # or `movb $2, xx(%rbx)` + `mov %r.., %rdi`, and followed by end-of-FDE, `panic_in_cleanup` (`ff 15`),
        # or another unwind landing pad (`48/49 89 c.` moving exception pointer `%rax` to a callee-saved reg)
        prev3 = src[max(0, off - 4) : off - 1]
        has_mov_rdi = len(prev3) == 3 and prev3[0] in (0x48, 0x4C) and prev3[1] == 0x89 and (prev3[2] & 0xC7) == 0xC7
        has_state2 = (off >= 5 and src[off - 5 : off - 3] == b"\xc6\x43" and src[off - 2] == 0x02) or (
            off >= 8 and src[off - 8 : off - 6] == b"\xc6\x43" and src[off - 5] == 0x02
        ) or (
            off >= 11 and src[off - 11 : off - 9] == b"\xc6\x43" and src[off - 8] == 0x02
        )
        nxt = src[off + 4 : off + 8]
        is_unwind_after = (
            off + 4 == n
            or (off + 6 <= n and src[off + 4 : off + 6] == b"\xff\x15" and roles.get(off + 6) == "got:panic_in_cleanup")
            or (len(nxt) >= 3 and nxt[0] in (0x48, 0x49) and nxt[1] == 0x89 and (nxt[2] & 0xF8) == 0xC0)
        )
        if is_unwind_after and (has_mov_rdi or has_state2):
            roles[off] = "plt:_Unwind_Resume@plt"

    # Pass 3: PC32 Locations in abci_state_info_handler.rs
    is_inner_poll = "inner async poll" in w["label"] or "abci_state_info_handler async poll" in w["label"]
    for r in rels:
        off = r["offset"]
        kind = r.get("kind", r.get("type"))
        if kind != 2 or off < 3 or off in roles:
            continue
        # If immediately followed by `ff 15` classified as `panic_const_async_fn_resumed*`:
        if src[off - 3 : off] == b"\x48\x8d\x3d" and (off + 6) in roles and roles[off + 6].startswith("got:panic_const_async_fn_resumed"):
            if is_inner_poll:
                roles[off] = "loc:81:12"
            elif "outer async_trait poll" in w["label"]:
                roles[off] = "loc:127:12"
            elif ":664" in w["label"]:
                roles[off] = "loc:664:120"
        # Inner async poll `:82:16` Location passed to `with_abci_state` (the ONLY other `lea disp(%rip)` PC32 in inner poll!)
        elif is_inner_poll and src[off - 3 : off - 1] in (b"\x48\x8d", b"\x4c\x8d"):
            roles[off] = "loc:82:16"

    # Pass 4: Switch jump tables (PC32 `48 8d 0d .. 48 63 04 81 48 01 c8 ff e0`)
    for r in rels:
        off = r["offset"]
        kind = r.get("kind", r.get("type"))
        if kind == 2 and off >= 3 and src[off - 3 : off] == b"\x48\x8d\x0d" and src[off + 4 : off + 13] == b"\x48\x63\x04\x81\x48\x01\xc8\xff\xe0":
            roles[off] = "rodata:async_switch_table"

    return roles


def derive_and_place(registry_path: Path = BYTE_WINDOWS_PATH) -> dict:
    image = BINARY_PATH.read_bytes()
    if len(image) != EXPECTED_BINARY_SIZE or sha256(image) != EXPECTED_BINARY_SHA256:
        raise AssertionError("Target binary node #115 digest/size mismatch")

    registry = byte_progress.load_registry(REPO_ROOT, Path(registry_path).resolve().relative_to(REPO_ROOT).as_posix())
    elf = parse_elf_tables(image)
    secs = elf["secs"]
    text = secs[".text"]
    ro = secs[".rodata"]
    ro_bytes = image[ro["offset"] : ro["offset"] + ro["size"]]

    prior_prefixes = (
        "node115-fp-w3-",
        "node115-fp-w6-",
        "node115-fp-w8-",
        "node115-fp-w9-",
        "node115-fp-ser3-",
        "node115-fp-ser4-",
    )
    rel_packet_dir = PACKET_DIR.relative_to(REPO_ROOT).as_posix()
    own_evidence = f"{rel_packet_dir}/linked-comparison.json"
    info_windows = []
    # Select with the owners this packet was built with: RE-007-node115-dex-registry-outcome-owners later
    # moved 0x2ee2640, 0x2f164a0 and 0x2f16880 from dex-registry to info-api (moved-windows.tsv).
    for w in restore(registry["windows"]):
        if w.get("component") == "info-api" and w.get("id", "").startswith(prior_prefixes):
            # Later placements can wrap this packet. Replay the original inputs.
            candidate = w
            while candidate.get("evidence") != own_evidence and isinstance(candidate.get("prior_candidate"), dict):
                candidate = candidate["prior_candidate"]
            if candidate.get("evidence") == own_evidence and isinstance(candidate.get("prior_candidate"), dict):
                info_windows.append(candidate["prior_candidate"])
            else:
                info_windows.append(w)
    info_windows.sort(key=lambda w: w["start"])

    # Load original compiled source bytes & relocations for all 168 info-api windows
    ev_cache: dict[str, bytes] = {}
    json_cache: dict[str, dict] = {}
    source_bytes_map: dict[str, bytes] = {}
    rels_map: dict[str, list[dict]] = {}
    for w in info_windows:
        sp = w["source"]["path"]
        if sp not in ev_cache:
            ev_cache[sp] = (REPO_ROOT / sp).read_bytes()
        begin = w["source"].get("offset", 0)
        length = w["source"].get("length", w["end"] - w["start"])
        src = ev_cache[sp][begin : begin + length]
        if sha256(src) != w["source"]["body_sha256"]:
            raise AssertionError(f"Source digest mismatch for {w['id']}")
        source_bytes_map[w["id"]] = src
        ref = w.get("relocations")
        if ref:
            rp = ref["path"]
            if rp not in json_cache:
                json_cache[rp] = json.loads((REPO_ROOT / rp).read_text(encoding="utf-8"))
            obj = json_cache[rp]
            for k in ref["pointer"]:
                obj = obj[k]
            rels_map[w["id"]] = [obj] if isinstance(obj, dict) else list(obj)
        else:
            rels_map[w["id"]] = []

    # Independently derive global bindings
    got_plt = derive_got_and_plt_bindings(elf, registry)
    loc_bindings = derive_location_bindings(image, elf)
    info_req_table_va = derive_info_request_variant_table(image, elf)
    visitor_bindings = derive_visitor_strings(image, elf, info_windows, source_bytes_map)
    ro_words, by_arm0, ro_base = build_rodata_switch_index(image, elf)

    # Unique .text helpers in byte-windows.json (n == 1 by source body_sha256)
    by_start = {w["start"]: w for w in registry["windows"] if w.get("target") == "node115"}
    by_sha: dict[str, list[int]] = {}
    for w in registry["windows"]:
        if w.get("target") == "node115" and w.get("comparison_mode", "offset-aligned") != "extent-mismatch":
            by_sha.setdefault(w["source"]["body_sha256"], []).append(w["start"])

    def unique_helper(va_hint: int, desc: str) -> int:
        w = by_start[va_hint]
        cands = sorted(by_sha[w["source"]["body_sha256"]])
        if len(cands) != 1 or cands[0] != va_hint:
            raise AssertionError(f"Helper {desc} not unique: {[hex(c) for c in cands]}")
        return cands[0]

    def nearest_helper(va_hint: int, caller_va: int, desc: str) -> tuple[int, int]:
        w = by_start[va_hint]
        cands = sorted(by_sha[w["source"]["body_sha256"]])
        nearest = min(cands, key=lambda c: abs(c - caller_va))
        if nearest != va_hint:
            raise AssertionError(f"Nearest helper mismatch for {desc}: {hex(nearest)} != {hex(va_hint)}")
        return nearest, len(cands)

    drop_pin_29e1c90 = unique_helper(0x29E1C90, "drop_in_place::<Pin<Box<dyn Future>>> (ABCI)")
    drop_pin_2aa8a20 = unique_helper(0x2AA8A20, "drop_in_place::<Pin<Box<dyn Future>>> (0x2a6a660)")
    unknown_variant_2cf1360 = unique_helper(0x2CF1360, "serde::de::Error::unknown_variant")
    serde_cleanup_2ef3770 = unique_helper(0x2EF3770, "serde_json serializer cleanup")

    # Unique .rodata contiguous table & singletons
    contig_idx = ro_bytes.find(CONTIGUOUS_ASSET_CTX_FIELDS)
    if ro_bytes.count(CONTIGUOUS_ASSET_CTX_FIELDS) != 1:
        raise AssertionError("Contiguous Perp/SpotAssetCtxApi field table is not unique in .rodata")
    contig_base_va = ro_base + contig_idx

    uniq_ro_literals: dict[bytes, int] = {}
    for lit in (b"maxTradeSzs", b"availableToTrade"):
        if ro_bytes.count(lit) != 1:
            raise AssertionError(f"Literal {lit!r} not unique in .rodata")
        uniq_ro_literals[lit] = ro_base + ro_bytes.find(lit)

    # Derive placements for every window
    linked_blob = bytearray()
    records = []
    delta_windows = []
    placed_by_category: dict[str, int] = {}
    total_placed = 0
    total_remaining = 0
    total_raw_before = 0
    total_raw_after = 0
    raw_equal_windows_after = 0
    negative_controls = {"shift_8_rejected": 0, "bit_flip_rejected": 0, "alt_candidate_rejected": 0}

    for w in info_windows:
        wid = w["id"]
        s, e = w["start"], w["end"]
        src = source_bytes_map[wid]
        rels = rels_map[wid]
        target_off = text["offset"] + (s - text["address"])
        captured = image[target_off : target_off + (e - s)]
        if sha256(captured) != w["target_body_sha256"]:
            raise AssertionError(f"Target digest mismatch for {wid}")

        before_cmp = byte_progress.compare(src, captured, rels)
        if not before_cmp["relocation_qualified"]:
            raise AssertionError(f"Prior window {wid} not relocation-qualified")
        total_raw_before += before_cmp["raw_equal_bytes"]

        # Map offset -> (target_va, category, detail)
        placements: dict[int, tuple[int, str, str]] = {}

        if wid in visitor_bindings:
            vb = visitor_bindings[wid]
            r0 = rels[0]
            placements[r0["offset"]] = (
                vb["rodata_va"],
                "visitor_rodata_description",
                vb["description"],
            )
        elif s == 0x2744200:
            # InfoRequest::visit_str (55-variant)
            # 1) Switch table at off=20: derive unique .rodata table whose 20 cells land inside [s, e)
            #    Wait: off=20 is preceded by `cmp $0x13, %rax; ja default` (20 arms: len 4..=23)
            #    Actually we verify switch table at off=20 only if its cells match compiled arms —
            #    since we only have compiled .text bytes (not the .rodata table from Wave 3's obj),
            #    check whether there is a UNIQUE 20-entry .rodata table whose ALL 20 entries land on
            #    exact compiled branch-target instruction boundaries inside [s, e)!
            # 2) 0x643a9e0: unique 55-variant &str table in .data.rel.ro at `lea disp(%rip), %r8` (off=2188)
            # 3) 0x2cf1360: unique unknown_variant FDE at `call` (off=2210)
            for r in rels:
                off = r["offset"]
                kind = r.get("kind", r.get("type"))
                if kind == 2 and off >= 3 and src[off - 3 : off] == b"\x4c\x8d\x05":
                    # `lea disp(%rip), %r8` feeding unknown_variant with count `mov $0x37, %ecx` (55)
                    if b"\xb9\x37\x00\x00\x00" in src[off + 4 : off + 16]:
                        placements[off] = (info_req_table_va, "info_request_variant_table", "55-variant &str slice array")
                elif kind == 4 and off >= 1 and src[off - 1] == 0xE8 and off > 2180:
                    placements[off] = (unknown_variant_2cf1360, "unique_text_helper", "serde::de::Error::unknown_variant")
        elif s in (0x2ED7CE0, 0x2ED7F30, 0x2F13E00):
            # Struct serializers: PerpAssetCtxApi (0x2ed7ce0), SpotAssetCtxApi (0x2ed7f30), ActiveAssetData (0x2f13e00)
            roles = classify_compiled_relocations(w, src, rels)
            for off, role in roles.items():
                if role == "got:serde_json_error_syntax":
                    placements[off] = (got_plt["serde_json_error_syntax"], "got_runtime_slot", "serde_json::error::Error::syntax")

            # Known field order from independently reconstructed struct definitions in Wave 3/4
            field_orders = {
                0x2ED7CE0: [b"funding", b"openInterest", b"prevDayPx", b"dayNtlVlm", b"premium", b"oraclePx", b"markPx", b"midPx", b"dayBaseVlm"],
                0x2ED7F30: [b"prevDayPx", b"dayNtlVlm", b"markPx", b"midPx", b"circulatingSupply", b"totalSupply", b"dayBaseVlm"],
                0x2F13E00: [b"user", b"coin", b"leverage", b"maxTradeSzs", b"availableToTrade", b"markPx"],
            }
            # Match PC32 `lea disp(%rip), %rsi` (48 8d 35) followed by `mov $len, %edx` (ba len)
            pc32_field_offs = []
            for r in rels:
                off = r["offset"]
                kind = r.get("kind", r.get("type"))
                if kind == 2 and off >= 3 and src[off - 3 : off] == b"\x48\x8d\x35":
                    window = src[off + 4 : off + 20]
                    pc32_field_offs.append((off, window))
            expected_fields = field_orders[s]
            # The last PC32 `48 8d 15` (before `}` closing brace) is `}` (`len=1`); preceding ones are fields!
            for fname, (off, win) in zip(expected_fields, pc32_field_offs):
                if s in (0x2ED7CE0, 0x2ED7F30) and fname in ASSET_CTX_FIELD_OFFSETS:
                    placements[off] = (
                        contig_base_va + ASSET_CTX_FIELD_OFFSETS[fname],
                        "contiguous_rodata_field_table",
                        f"Perp/SpotAssetCtxApi field {fname.decode()}",
                    )
                elif s == 0x2F13E00 and fname in uniq_ro_literals:
                    placements[off] = (
                        uniq_ro_literals[fname],
                        "unique_rodata_literal",
                        f"ActiveAssetData field {fname.decode()}",
                    )

            # Match unique/nearest .text calls in struct serializers:
            # - Last PLT32 call (`e8` near end, after `got:serde_json_error_syntax` or closing brace): 0x2ef3770 (n=1 unique)
            # - Call right after `}` literal (`len=1`): 0x2ee9e50 (nearest of 3)
            # - Specific nested field calls: 0x2ed90c0 in 0x2ed7ce0 (between midPx and dayBaseVlm), 0x2ed8fc0 in 0x2ed7f30 (between circulatingSupply and totalSupply)
            plt_calls = [r["offset"] for r in rels if r.get("kind", r.get("type")) == 4 and r["offset"] >= 1 and src[r["offset"] - 1] == 0xE8]
            if len(plt_calls) >= 2:
                # Final call in all 3 serializers is the unique cleanup helper 0x2ef3770
                placements[plt_calls[-1]] = (serde_cleanup_2ef3770, "unique_text_helper", "serde_json cleanup (n=1)")
                # Penultimate call (after closing `}` write) is nearest 0x2ee9e50 (nearest of 3)
                t_2ee, n_2ee = nearest_helper(0x2EE9E50, s, "serde_json write_str closing brace")
                placements[plt_calls[-2]] = (t_2ee, "nearest_text_helper", f"serde_json close helper (nearest of {n_2ee})")
            if s == 0x2ED7CE0 and len(plt_calls) >= 4:
                # Call after `midPx` field serialize (before `dayBaseVlm`) is `impactPxs` serializer -> nearest 0x2ed90c0
                t_90c, n_90c = nearest_helper(0x2ED90C0, s, "PerpAssetCtxApi impactPxs serializer")
                placements[plt_calls[-4]] = (t_90c, "nearest_text_helper", f"impactPxs serializer (nearest of {n_90c})")
            if s == 0x2ED7F30 and len(plt_calls) >= 5:
                # Call after `circulatingSupply` field serialize (before `totalSupply`) -> nearest 0x2ed8fc0
                t_8fc, n_8fc = nearest_helper(0x2ED8FC0, s, "SpotAssetCtxApi coin serializer")
                placements[plt_calls[-5]] = (t_8fc, "nearest_text_helper", f"SpotAssetCtxApi field serializer (nearest of {n_8fc})")
        else:
            # 123 abci_state_info_handler windows (inner polls, outer polls, Box::pin ctors, 0x29691a0, 0x2a6a660)
            roles = classify_compiled_relocations(w, src, rels)
            got_role_map = {off: r.split(":", 1)[1] for off, r in roles.items() if r.startswith("got:")}
            for off, role in roles.items():
                if role.startswith("got:"):
                    sym = role.split(":", 1)[1]
                    placements[off] = (got_plt[sym], "got_runtime_slot", sym)
                elif role == "plt:_Unwind_Resume@plt":
                    placements[off] = (got_plt["_Unwind_Resume@plt"], "plt_runtime_stub", "_Unwind_Resume@plt")
                elif role.startswith("loc:"):
                    _, ls, cs = role.split(":")
                    key = (int(ls), int(cs))
                    placements[off] = (loc_bindings[key], "unique_location_struct", f"abci_state_info_handler.rs:{key[0]}:{key[1]}")
                elif role == "text:drop_pin_box_dyn_future_29e1c90":
                    placements[off] = (drop_pin_29e1c90, "unique_text_helper", "drop_in_place::<Pin<Box<dyn Future>>> (n=1)")
                elif role == "text:drop_pin_box_dyn_future_2aa8a20":
                    placements[off] = (drop_pin_2aa8a20, "unique_text_helper", "drop_in_place::<Pin<Box<dyn Future>>> (0x2a6a660, n=1)")
                elif role == "rodata:async_switch_table":
                    arms = derive_async_poll_switch_arms(src, rels, got_role_map)
                    if arms is not None:
                        cands = []
                        for ci in by_arm0.get(s + arms[0], []):
                            cand_va = ro_base + 4 * ci
                            if ci + len(arms) > len(ro_words):
                                continue
                            if all(cand_va + ro_words[ci + k] == s + arms[k] for k in range(len(arms))):
                                cands.append(cand_va)
                        if len(cands) == 1:
                            placements[off] = (cands[0], "unique_rodata_switch_table", f"{len(arms)}-state async switch table")

        # Apply placements and run negative controls
        patched = bytearray(src)
        placed_list = []
        remaining_rels = []
        for r in rels:
            off = r["offset"]
            if off in placements:
                tva, cat, detail = placements[off]
                addend = r["addend"]
                disp = tva - (s + off) + addend
                struct.pack_into("<i", patched, off, disp)
                # Verify exact match against captured at [off..off+4)
                if bytes(patched[off : off + 4]) != captured[off : off + 4]:
                    raise AssertionError(
                        f"Placement mismatch in {wid} off={off} ({cat}: {detail}): "
                        f"predicted {hex(tva)} disp={hex(disp & 0xffffffff)} != captured "
                        f"{captured[off:off+4].hex()}"
                    )
                # Negative control 1: shifting target VA by +8 must fail byte equality at [off..off+4)
                shifted_disp = (tva + 8) - (s + off) + addend
                if struct.pack("<i", shifted_disp) == captured[off : off + 4]:
                    raise AssertionError(f"+8 shift unexpectedly matched in {wid} off={off}")
                negative_controls["shift_8_rejected"] += 1

                # Negative control 2: for visitors with multiple .rodata occurrences, every non-selected copy fails
                if cat == "visitor_rodata_description":
                    for alt_hex in visitor_bindings[wid]["all_occurrences"]:
                        alt_va = int(alt_hex, 16)
                        if alt_va == tva:
                            continue
                        if struct.pack("<i", alt_va - (s + off) + addend) == captured[off : off + 4]:
                            raise AssertionError(f"Alternate visitor literal matched in {wid}")
                        negative_controls["alt_candidate_rejected"] += 1

                placed_list.append({
                    "offset": off,
                    "type": r.get("type", r.get("kind")),
                    "addend": addend,
                    "width": 4,
                    "target_va": hex(tva),
                    "category": cat,
                    "detail": detail,
                })
                placed_by_category[cat] = placed_by_category.get(cat, 0) + 1
                total_placed += 1
            else:
                remaining_rels.append(r)
                total_remaining += 1

        linked_bytes = bytes(patched)
        after_cmp = byte_progress.compare(linked_bytes, captured, remaining_rels)
        if not after_cmp["relocation_qualified"]:
            raise AssertionError(f"Linked window {wid} failed relocation_qualified check!")
        if after_cmp["raw_equal"] and remaining_rels:
            raise AssertionError(f"Linked window {wid} is raw-equal yet still has remaining rels")

        # Negative control 3: flipping a single bit in a non-relocation byte must fail compare()
        masked = set()
        for r in remaining_rels:
            masked.update(range(r["offset"], r["offset"] + r.get("width", 4)))
        flip_idx = next(i for i in range(len(linked_bytes)) if i not in masked)
        mut = bytearray(linked_bytes)
        mut[flip_idx] ^= 0x01
        if byte_progress.compare(bytes(mut), captured, remaining_rels)["relocation_qualified"]:
            raise AssertionError(f"Bit-flip negative control failed for {wid}")
        negative_controls["bit_flip_rejected"] += 1

        total_raw_after += after_cmp["raw_equal_bytes"]
        if after_cmp["raw_equal"]:
            raw_equal_windows_after += 1

        body_offset = len(linked_blob)
        linked_blob.extend(linked_bytes)

        rec_index = len(records)
        rec = {
            "id": wid,
            "label": w["label"],
            "start": s,
            "end": e,
            "bytes": e - s,
            "source_offset": body_offset,
            "source_body_sha256": sha256(linked_bytes),
            "prior_source_body_sha256": w["source"]["body_sha256"],
            "target_body_sha256": w["target_body_sha256"],
            "raw_equal_before": before_cmp["raw_equal_bytes"],
            "raw_equal_after": after_cmp["raw_equal_bytes"],
            "raw_equal": after_cmp["raw_equal"],
            "placed_count": len(placed_list),
            "remaining_count": len(remaining_rels),
            "placements": placed_list,
            "relocations": remaining_rels,
        }
        records.append(rec)

        rel_packet_dir = PACKET_DIR.relative_to(REPO_ROOT).as_posix()
        prior_candidate = {k: v for k, v in w.items() if k != "prior_candidate"}
        upgraded = {
            "id": wid,
            "label": w["label"],
            "component": w["component"],
            "target": w["target"],
            "start": s,
            "end": e,
            "target_body_sha256": w["target_body_sha256"],
            "source": {
                "path": f"{rel_packet_dir}/linked-code.bin",
                "encoding": "binary",
                "offset": body_offset,
                "body_sha256": sha256(linked_bytes),
            },
            "source_kind": w["source_kind"],
            "boundary_basis": w["boundary_basis"],
            "evidence": f"{rel_packet_dir}/linked-comparison.json",
            "relocations": (
                None
                if not remaining_rels
                else {
                    "path": f"{rel_packet_dir}/linked-comparison.json",
                    "pointer": ["records", rec_index, "relocations"],
                }
            ),
            "prior_candidate": prior_candidate,
        }
        delta_windows.append(upgraded)

    summary = {
        "windows_total": len(records),
        "windows_upgraded": sum(1 for r in records if r["placed_count"] > 0),
        "bytes_total": sum(r["bytes"] for r in records),
        "raw_equal_bytes_before": total_raw_before,
        "raw_equal_bytes_after": total_raw_after,
        "raw_equal_bytes_gain": total_raw_after - total_raw_before,
        "raw_equal_windows_before": 0,
        "raw_equal_windows_after": raw_equal_windows_after,
        "raw_equal_complete_fde_bytes": sum(r["bytes"] for r in records if r["raw_equal"]),
        "relocations_placed": total_placed,
        "relocations_remaining": total_remaining,
        "placed_by_category": dict(sorted(placed_by_category.items())),
        "negative_controls": negative_controls,
    }

    comparison = {
        "schema_version": 1,
        "packet": PACKET_DIR.name,
        "issue": 3921,
        "component": "info-api",
        "target": {
            "name": "node115",
            "path": "artifacts/node/115/hl-node",
            "sha256": EXPECTED_BINARY_SHA256,
            "size": EXPECTED_BINARY_SIZE,
        },
        "tools": {
            "python": platform.python_version(),
            "platform": platform.platform(),
        },
        "linked_code_sha256": sha256(bytes(linked_blob)),
        "linked_code_size": len(linked_blob),
        "bindings": {
            "got_and_plt": {k: hex(v) for k, v in sorted(got_plt.items())},
            "locations": {f"abci_state_info_handler.rs:{k[0]}:{k[1]}": hex(v) for k, v in sorted(loc_bindings.items())},
            "info_request_variant_table": hex(info_req_table_va),
            "contiguous_asset_ctx_fields": hex(contig_base_va),
            "unique_rodata_literals": {k.decode(): hex(v) for k, v in sorted(uniq_ro_literals.items())},
            "unique_text_helpers": {
                "drop_in_place_pin_box_dyn_future_abci": hex(drop_pin_29e1c90),
                "drop_in_place_pin_box_dyn_future_2a6a660": hex(drop_pin_2aa8a20),
                "serde_de_error_unknown_variant": hex(unknown_variant_2cf1360),
                "serde_json_cleanup": hex(serde_cleanup_2ef3770),
            },
            "visitor_count": len(visitor_bindings),
        },
        "summary": summary,
        "records": records,
    }

    return {
        "linked_blob": bytes(linked_blob),
        "comparison": comparison,
        "delta_windows": delta_windows,
    }


def write_outputs(res: dict, delta_path: Path | None) -> None:
    linked_path = PACKET_DIR / "linked-code.bin"
    comp_path = PACKET_DIR / "linked-comparison.json"
    linked_path.write_bytes(res["linked_blob"])
    comp_bytes = (json.dumps(res["comparison"], indent=2, sort_keys=True) + "\n").encode("utf-8")
    comp_path.write_bytes(comp_bytes)

    if delta_path is not None:
        delta_path.parent.mkdir(parents=True, exist_ok=True)
        rel_dir = PACKET_DIR.relative_to(REPO_ROOT).as_posix()
        delta = {
            "schema_version": 1,
            "packet": PACKET_DIR.name,
            "issue": 3921,
            "component": "info-api",
            "mode": "upsert_by_id",
            "evidence_sha256": {
                f"{rel_dir}/linked-code.bin": sha256(res["linked_blob"]),
                f"{rel_dir}/linked-comparison.json": sha256(comp_bytes),
            },
            "windows": res["delta_windows"],
        }
        delta_path.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def verify_staged_coverage(res: dict) -> dict:
    """Validate upgraded windows through tools/byte_progress.py::load_coverage without touching repo files."""
    import tempfile

    base = byte_progress.load_registry(REPO_ROOT)
    components = json.loads(COMPONENTS_PATH.read_text(encoding="utf-8"))["components"]
    rel_dir = PACKET_DIR.relative_to(REPO_ROOT).as_posix()
    by_id = {w["id"]: w for w in res["delta_windows"]}
    merged_windows = [by_id.get(w["id"], w) for w in base["windows"]]
    merged_pinned = dict(base["evidence_sha256"])
    merged_pinned[f"{rel_dir}/linked-code.bin"] = sha256((PACKET_DIR / "linked-code.bin").read_bytes())
    merged_pinned[f"{rel_dir}/linked-comparison.json"] = sha256((PACKET_DIR / "linked-comparison.json").read_bytes())
    staged = {**base, "evidence_sha256": merged_pinned, "windows": merged_windows}

    scratch_dir = REPO_ROOT / "work" / "i3921"
    scratch_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=scratch_dir, prefix="staged-bw-", suffix=".json", delete=False) as tf:
        tf.write(json.dumps(staged, sort_keys=True).encode("utf-8"))
        staged_path = Path(tf.name)
    try:
        rel_staged = staged_path.relative_to(REPO_ROOT).as_posix()
        cov = byte_progress.load_coverage(REPO_ROOT, rel_staged, components)
        return cov["components"]["info-api"]
    finally:
        staged_path.unlink(missing_ok=True)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true", help="Write linked-code.bin and linked-comparison.json")
    ap.add_argument("--delta", type=Path, default=None, help="Write byte-windows upsert delta JSON")
    ap.add_argument("--verify", action="store_true", help="Verify committed files match freshly derived output")
    ap.add_argument("--stage-check", action="store_true", help="Run staged byte_progress.load_coverage check")
    args = ap.parse_args()

    res = derive_and_place()
    s = res["comparison"]["summary"]
    print(json.dumps(s, indent=2, sort_keys=True))

    if args.write:
        write_outputs(res, args.delta)

    if args.verify:
        got_bin = (PACKET_DIR / "linked-code.bin").read_bytes()
        if got_bin != res["linked_blob"]:
            raise AssertionError("linked-code.bin differs from fresh derivation")
        got_cmp = json.loads((PACKET_DIR / "linked-comparison.json").read_text(encoding="utf-8"))
        if got_cmp["summary"] != s or got_cmp["linked_code_sha256"] != res["comparison"]["linked_code_sha256"]:
            raise AssertionError("linked-comparison.json differs from fresh derivation")
        print("VERIFY OK: committed packet matches independent offline derivation")

    if args.stage_check:
        info_cov = verify_staged_coverage(res)
        print("STAGED byte_progress info-api:", json.dumps(info_cov, indent=2, sort_keys=True))
        if info_cov["raw_equal_windows"] < s["raw_equal_windows_after"]:
            raise AssertionError("Staged raw_equal_windows below packet count")
        if info_cov["raw_equal_bytes"] < s["raw_equal_bytes_after"]:
            raise AssertionError("Staged raw_equal_bytes below packet count")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
