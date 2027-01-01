#!/usr/bin/env python3
"""RE-012 #3927: Offline #115 emulation and parity closure for Firewall Mismatch Alert,
Gossip RPC Client Cache Retention, and Cold Quorum Load in `src/node-runtime`.

Never executes the captured ELF binary; reads and interprets pinned #115 bytes
offline only via `tools/x86_115.py`. Executes 7 exact `.eh_frame` FDEs natively:
  - 0x4d56d10..0x4d571fe (1,262 B, 290 insns): firewall_ips_alert_check (node/src/firewall_ips.rs:63:13)
  - 0x4d56a00..0x4d56d0d (  781 B, 217 insns): firewall_lookup_ip_disallowed
  - 0x57f6b50..0x57f6cc5 (  373 B, 121 insns): firewall_small_binary_search
  - 0x5a5d5a0..0x5a5d950 (  944 B, 233 insns): gossip_rpc_retain_client (node/src/gossip_rpc.rs:245:43)
  - 0x5a6d760..0x5a6db2a (  970 B, 184 insns): cold_quorum_load (node/src/node.rs:1012-1013)
  - 0x59dbfb0..0x59dbfc4 (   20 B,   5 insns): cold_quorum_str_fmt (String::fmt)
  - 0x1689420..0x168952a (  266 B,  68 insns): cold_quorum_u64_fmt (u64::fmt)

Usage:
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-012-i3927-firewall-gossip-quorum-emulation-115/verify.py --check
  PATH="/opt/homebrew/opt/binutils/bin:$PATH" python3 -Bu \\
      research/work-items/RE-012-i3927-firewall-gossip-quorum-emulation-115/verify.py --write
"""

if not __debug__:
    raise SystemExit("verify.py requires assertions enabled (do not run with python3 -O)")

import argparse
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115 as x  # noqa: E402

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MAP_BTREE_TAG = 1 << 63
NICHE_TAG_1 = (1 << 63) + 1
CLIENT_BLOCK_CACHE_LIMIT = 150_000
FIREWALL_SKIP_AWS_MASK = 0x50006
FIREWALL_SKIP_AWS_MAX = 0x12
FIREWALL_EXTRA_THRESHOLD = 6

# Exact target and companion FDEs executed natively.
FN_FIREWALL_ALERT = 0x4D56D10
FN_FIREWALL_LOOKUP = 0x4D56A00
FN_FIREWALL_BSEARCH = 0x57F6B50
FN_GOSSIP_RETAIN = 0x5A5D5A0
FN_COLD_QUORUM = 0x5A6D760
FN_STR_FMT = 0x59DBFB0
FN_U64_FMT = 0x1689420

EXACT_FDES = {
    FN_FIREWALL_ALERT: (0x4D56D10, 0x4D571FE, "firewall_ips_alert_check"),
    FN_FIREWALL_LOOKUP: (0x4D56A00, 0x4D56D0D, "firewall_lookup_ip_disallowed"),
    FN_FIREWALL_BSEARCH: (0x57F6B50, 0x57F6CC5, "firewall_small_binary_search"),
    FN_GOSSIP_RETAIN: (0x5A5D5A0, 0x5A5D950, "gossip_rpc_retain_client"),
    FN_COLD_QUORUM: (0x5A6D760, 0x5A6DB2A, "cold_quorum_load"),
    FN_STR_FMT: (0x59DBFB0, 0x59DBFC4, "cold_quorum_str_fmt"),
    FN_U64_FMT: (0x1689420, 0x168952A, "cold_quorum_u64_fmt"),
}

# Static helper FDEs verified for exact bounds and filter/retain predicate opcodes.
STATIC_HELPER_FDES = {
    0x51EAB50: (0x51EAB50, 0x51EACEA, "firewall_retain_extract_if"),
    0x5B91E90: (0x5B91E90, 0x5B92196, "firewall_collect_allowed_iter"),
}

# Pinned GOT / RELATIVE slots.
SLOT_STATIC_CONFIG = 0x64E0918
SLOT_ONCE_CALL = 0x64DF9F0
SLOT_ABCI_IPS = 0x64E5BF0
SLOT_UTC_NOW = 0x64E0990
SLOT_BUCKET_GUARD = 0x64E0008
SLOT_ALERT_EMIT = 0x64E0B18
SLOT_FIREWALL_LOOKUP = 0x64EB298
SLOT_FIREWALL_ALERT = 0x64EB2A0
SLOT_GOSSIP_RETAIN = 0x64E76F0
SLOT_COLD_QUORUM = 0x64E7450
SLOT_ARC1_DROP = 0x64E4F98
SLOT_ARC2_DROP = 0x64E4FA0
SLOT_UNWRAP_NONE = 0x64DF830
SLOT_LOCK_SLOW = 0x64E01F8
SLOT_UNLOCK_SLOW = 0x64E0F38
SLOT_U64_FMT = 0x64E0A98
SLOT_FMT_FORMAT = 0x64DF6E8
SLOT_FMT_PAD = 0x64DF720
SLOT_FMT_PAD_INTEGRAL = 0x64DFA00
SLOT_ALLOC = 0x64DF480
SLOT_HANDLE_OOM = 0x64DF490
SLOT_DEALLOC = 0x64DF4A0
SLOT_UNWRAP_FAILED = 0x64DF6A0
SLOT_MEMCPY = 0x64DF508

STATIC_CONFIG_VA = 0x64F06C0
PRIVATE_TO_PUBLIC_VA = 0x64FDF90

RELATIVE_SLOTS = {
    SLOT_STATIC_CONFIG: STATIC_CONFIG_VA,
    SLOT_ONCE_CALL: 0x5C87D50,
    SLOT_ABCI_IPS: 0x5B2AA70,
    SLOT_UTC_NOW: 0x1629690,
    SLOT_BUCKET_GUARD: 0x154CE40,
    SLOT_ALERT_EMIT: 0x150B310,
    SLOT_FIREWALL_LOOKUP: FN_FIREWALL_LOOKUP,
    SLOT_FIREWALL_ALERT: FN_FIREWALL_ALERT,
    SLOT_GOSSIP_RETAIN: FN_GOSSIP_RETAIN,
    SLOT_COLD_QUORUM: FN_COLD_QUORUM,
    SLOT_ARC1_DROP: 0x5A8D7C0,
    SLOT_ARC2_DROP: 0x5A8B3E0,
    SLOT_UNWRAP_NONE: 0x1680C10,
    SLOT_LOCK_SLOW: 0x5BB59D0,
    SLOT_UNLOCK_SLOW: 0x5BB5650,
    SLOT_U64_FMT: FN_U64_FMT,
    SLOT_FMT_FORMAT: 0x141E3A0,
    SLOT_FMT_PAD: 0x167FA70,
    SLOT_ALLOC: 0x6355830,
    SLOT_HANDLE_OOM: 0x141E251,
    SLOT_DEALLOC: 0x635DE30,
    SLOT_UNWRAP_FAILED: 0x1680C30,
}

PINNED_LOCATIONS = {
    0x649BA00: ("node/src/firewall_ips.rs", 63, 13),
    0x64B84D0: ("node/src/gossip_rpc.rs", 245, 43),
    0x64B8B50: ("node/src/node.rs", 1012, 9),
    0x64B8B68: ("node/src/node.rs", 1013, 14),
}

VA_FW_MSG = 0x916032
VA_FW_TMPL = 0x439EC4
VA_CQ_TMPL = 0x43BF07
VA_CQ_LABEL = 0x93B0F0
VA_UNWRAP_MSG = 0x93A9F7

PINNED_RODATA_BYTES = {
    VA_FW_MSG: b"firewall does not match validators",
    VA_FW_TMPL: b"\xc0\x1a @@ [abci_minus_firewall: \xc0\x1a] @ [firewall_minus_abci: \xc0\x01]\x00",
    VA_CQ_TMPL: b"\xc0,/hyperliquid_data/replay_deploy_cold_quorum/\xc0\x05.json\x00",
    VA_CQ_LABEL: b"initial_nv_stream_greeting_src",
    VA_UNWRAP_MSG: b"called `Result::unwrap()` on an `Err` value",
}

# Pinned helper predicate opcode anchors in 0x51eab50 & 0x5b91e90 (GNU objdump verified).
HELPER_OPCODE_ANCHORS = [
    (0x51EABD2, "84c0", "0x51eab50 test al, al on 0x4d56a00 return"),
    (0x51EABD4, "0f85b9000000", "0x51eab50 jne 0x51eac93 remove iff ret != 0"),
    (0x5B91F1D, "807a1801", "0x5b91e90 Large entry.allowed == 1 filter"),
    (0x5B91F5F, "807a2000", "0x5b91e90 Small entry.allowed != 0 filter"),
]

# Surgical ELF mutants: EVERY mutant is verified against raw ELF bytes AND GNU objdump (for .text),
# and MUST be KILLED PURELY SEMANTICALLY (zero unmapped-memory fault catches!).
ELF_MUTANTS = [
    # 0x4d56d10 firewall_ips_alert_check
    ("text", 0x4D56D3D, 0x12, 0x11, 0x4D56D3B, "83f812", "0x4d56d10 skip aws_name max 0x12->0x11 (Ee)"),
    ("text", 0x4D56D3E, 0x77, 0x76, 0x4D56D3E, "776d", "0x4d56d10 skip aws_name bound ja->jbe"),
    ("text", 0x4D56D41, 0x06, 0x04, 0x4D56D40, "bf06000500", "0x4d56d10 drop DummyTokyo(1) bit from 0x50006"),
    ("text", 0x4D56D43, 0x05, 0x04, 0x4D56D40, "bf06000500", "0x4d56d10 drop Eb(16) bit from 0x50006"),
    ("text", 0x4D56D48, 0x73, 0x72, 0x4D56D48, "7363", "0x4d56d10 skip bitmask bt jae->jb"),
    ("text", 0x4D5708A, 0x75, 0x74, 0x4D5708A, "750f", "0x4d56d10 abci_minus_firewall len!=0 jne->je"),
    ("text", 0x4D57094, 0x06, 0x07, 0x4D5708C, "4883bc241001000006", "0x4d56d10 firewall_minus_abci threshold 6->7"),
    ("text", 0x4D57096, 0x86, 0x87, 0x4D57095, "0f86cf000000", "0x4d56d10 firewall_minus_abci jbe->ja"),
    ("text", 0x4D570B7, 0x84, 0x85, 0x4D570B6, "0f84ae000000", "0x4d56d10 BucketGuard::guard je->jne"),
    ("text", 0x4D570EB, 0x45, 0x43, 0x4D570E3, "48c784246001000045000000", "0x4d56d10 alert msg len 0x45->0x43"),
    # 0x4d56a00 firewall_lookup_ip_disallowed
    ("text", 0x4D56A15, 0x0A, 0x0B, 0x4D56A12, "4080fe0a", "0x4d56a00 RFC1918 10/8 -> 11/8"),
    ("text", 0x4D56A23, 0xC0, 0xC1, 0x4D56A21, "81f9c0000000", "0x4d56a00 RFC1918 192.168/16 -> 193.168/16"),
    ("text", 0x4D56A2B, 0xAC, 0xAD, 0x4D56A29, "81f9ac000000", "0x4d56a00 RFC1918 172.16/12 -> 173.16/12"),
    ("text", 0x4D56A34, 0x10, 0x20, 0x4D56A33, "3c10", "0x4d56a00 RFC1918 172.16/12 octet2 0x10->0x20"),
    ("text", 0x4D56A3D, 0xA8, 0xA9, 0x4D56A3C, "3ca8", "0x4d56a00 RFC1918 192.168/16 octet2 0xa8->0xa9"),
    ("text", 0x4D56B92, 0x01, 0x00, 0x4D56B91, "3401", "0x4d56a00 primary lookup !allowed xor 1->0"),
    ("text", 0x4D56C90, 0x01, 0x00, 0x4D56C8E, "80f101", "0x4d56a00 NAT fallback !allowed xor 1->0"),
    # 0x5a5d5a0 gossip_rpc_retain_client
    ("text", 0x5A5D74D, 0x75, 0x74, 0x5A5D74D, "751e", "0x5a5d5a0 QC discontinuity clear jne->je"),
    ("text", 0x5A5D761, 0x44, 0x45, 0x5A5D75F, "490f44d5", "0x5a5d5a0 Timeout opt_qc cmove->cmovne"),
    ("text", 0x5A5D795, 0x44, 0x45, 0x5A5D793, "480f44d1", "0x5a5d5a0 QC vs Timeout round source cmove->cmovne"),
    ("text", 0x5A5D7A7, 0x45, 0x44, 0x5A5D7A5, "480f45f0", "0x5a5d5a0 saturating_add(1) cmovne->cmove"),
    ("text", 0x5A5D7F4, 0xF1, 0xF2, 0x5A5D7F0, "48817d60f1490200", "0x5a5d5a0 cache evict gate 150001->150002"),
    ("text", 0x5A5D7F8, 0x72, 0x73, 0x5A5D7F8, "727c", "0x5a5d5a0 cache evict entry jb->jae"),
    ("text", 0x5A5D824, 0xF0, 0xF1, 0x5A5D820, "48817d60f0490200", "0x5a5d5a0 cache evict loop limit 150000->150001"),
    ("text", 0x5A5D828, 0x76, 0x77, 0x5A5D828, "764c", "0x5a5d5a0 cache evict loop jbe->ja"),
    # 0x5a6d760 cold_quorum_load
    ("text", 0x5A6D820, 0x84, 0x85, 0x5A6D81F, "0f8439020000", "0x5a6d760 Result::Err unwrap je->jne"),
    ("text", 0x5A6D88D, 0x75, 0x74, 0x5A6D88D, "7508", "0x5a6d760 Option::None vs Some jne->je"),
    ("text", 0x5A6D8F5, 0x1E, 0x1D, 0x5A6D8F3, "41b91e000000", "0x5a6d760 greeting label len 30->29"),
    ("text", 0x5A6D9A9, 0x01, 0x02, 0x5A6D9A1, "48c78424c000000001000000", "0x5a6d760 Arc strong count 1->2"),
    # .rodata literals
    ("rodata", VA_FW_MSG, ord("f"), ord("g"), VA_FW_MSG, "6669726577616c6c", "rodata firewall alert msg 'f'->'g'"),
    ("rodata", VA_CQ_TMPL + 2, ord("/"), ord("_"), VA_CQ_TMPL, "c02c2f68797065726c6971756964", "rodata cold quorum template '/'->'_'"),
    ("rodata", VA_CQ_LABEL, ord("i"), ord("j"), VA_CQ_LABEL, "696e697469616c5f6e76", "rodata greeting label 'i'->'j'"),
]

# Isolated Rust mutants across firewall.rs, gossip_rpc.rs, and connections/quorum.rs.
RUST_MUTANTS = [
    (
        "src/firewall.rs",
        "fw_skip_mask_drop_ee",
        "pub const FIREWALL_ALERT_SKIP_AWS_MASK: u64 = 0x5_0006;",
        "pub const FIREWALL_ALERT_SKIP_AWS_MASK: u64 = 0x1_0006;",
    ),
    (
        "src/firewall.rs",
        "fw_skip_max_17",
        "pub const FIREWALL_ALERT_SKIP_AWS_MAX: u8 = 0x12;",
        "pub const FIREWALL_ALERT_SKIP_AWS_MAX: u8 = 0x11;",
    ),
    (
        "src/firewall.rs",
        "fw_extra_threshold_7",
        "pub const FIREWALL_EXTRA_ALERT_THRESHOLD: usize = 6;",
        "pub const FIREWALL_EXTRA_ALERT_THRESHOLD: usize = 7;",
    ),
    (
        "src/firewall.rs",
        "fw_rfc1918_drop_172",
        "a == 10 || (a == 172 && (b & 0xf0) == 16) || (a == 192 && b == 168)",
        "a == 10 || (a == 172 && b == 16) || (a == 192 && b == 168)",
    ),
    (
        "src/firewall.rs",
        "fw_lookup_no_invert_allowed",
        "return Some(!entry.allowed);",
        "return Some(entry.allowed);",
    ),
    (
        "src/firewall.rs",
        "fw_retain_invert_predicate",
        "lookup_ip_disallowed(entries, private_to_public, *ip) == Some(false)",
        "lookup_ip_disallowed(entries, private_to_public, *ip) != Some(false)",
    ),
    (
        "src/firewall.rs",
        "fw_ignore_bucket_guard",
        "let alert_emitted = threshold_exceeded && guard_allows();",
        "let alert_emitted = threshold_exceeded;",
    ),
    (
        "src/gossip_rpc.rs",
        "grpc_disable_discontinuity_clear",
        "if let Some((&last, _)) = self.clients.last_key_value()\n            && last != predecessor\n        {\n            self.clients.clear();\n        }",
        "if let Some((&last, _)) = self.clients.last_key_value()\n            && last == predecessor\n        {\n            self.clients.clear();\n        }",
    ),
    (
        "src/gossip_rpc.rs",
        "grpc_cache_limit_plus_one",
        "pub const CLIENT_BLOCK_CACHE_LIMIT: usize = 150_000;",
        "pub const CLIENT_BLOCK_CACHE_LIMIT: usize = 150_001;",
    ),
    (
        "src/gossip_rpc.rs",
        "grpc_pop_last_instead_of_first",
        "            self.clients\n                .pop_first()\n                .expect(\"client block cache non-empty above limit\");",
        "            self.clients\n                .pop_last()\n                .expect(\"client block cache non-empty above limit\");",
    ),
    (
        "src/connections/quorum.rs",
        "cq_path_dir_typo",
        "pub const COLD_QUORUM_DIR: &str = \"hyperliquid_data/replay_deploy_cold_quorum\";",
        "pub const COLD_QUORUM_DIR: &str = \"hyperliquid_data/replay_deploy_cold_quorums\";",
    ),
    (
        "src/connections/quorum.rs",
        "cq_greeting_label_typo",
        "pub const INITIAL_NV_STREAM_GREETING_SRC: &str = \"initial_nv_stream_greeting_src\";",
        "pub const INITIAL_NV_STREAM_GREETING_SRC: &str = \"initial_nv_stream_greeting_srx\";",
    ),
    (
        "src/connections/quorum.rs",
        "cq_invert_flag_forward",
        "let (header, prefix) = build_greeting(&quorum, flag, INITIAL_NV_STREAM_GREETING_SRC);",
        "let (header, prefix) = build_greeting(&quorum, !flag, INITIAL_NV_STREAM_GREETING_SRC);",
    ),
    (
        "src/connections/quorum.rs",
        "cq_height_plus_one",
        "            height,\n        }),",
        "            height: height.wrapping_add(1),\n        }),",
    ),
]


def require(cond: bool, msg: str) -> None:
    if type(cond) is not bool:
        raise TypeError("require() expects exact bool, got %s: %r" % (type(cond).__name__, msg))
    if type(msg) is not str or not msg:
        raise TypeError("require() expects non-empty exact str message")
    if not cond:
        raise AssertionError(msg)


def raw_bytes(image: x.Image, va: int, count: int) -> bytes:
    off = image.offset(va)
    return bytes(image.blob[off : off + count])


def ip_to_u32(ip: str) -> int:
    parts = [int(p) for p in ip.split(".")]
    require(len(parts) == 4 and all(0 <= p <= 255 for p in parts), "invalid IPv4: %r" % (ip,))
    return struct.unpack("<I", bytes(parts))[0]


def u32_to_ip(val: int) -> str:
    b = struct.pack("<I", val & 0xFFFFFFFF)
    return "%d.%d.%d.%d" % (b[0], b[1], b[2], b[3])


def ip_sort_key(ip: str) -> int:
    parts = [int(p) for p in ip.split(".")]
    return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]


class PatchedMemory(x.Memory):
    """Memory view honoring surgical single-byte patches and pinned writable static cells."""

    def __init__(self, image: x.Image, patches: dict[int, int] | None = None) -> None:
        super().__init__(image)
        self.patches = patches or {}
        self.static_cfg = bytearray(0x58)
        self.priv_to_pub = bytearray(0x20)

    def locate(self, addr: int, count: int):
        if STATIC_CONFIG_VA <= addr and addr + count <= STATIC_CONFIG_VA + len(self.static_cfg):
            return self.static_cfg, addr - STATIC_CONFIG_VA
        if PRIVATE_TO_PUBLIC_VA <= addr and addr + count <= PRIVATE_TO_PUBLIC_VA + len(self.priv_to_pub):
            return self.priv_to_pub, addr - PRIVATE_TO_PUBLIC_VA
        return super().locate(addr, count)

    def bytes_at(self, addr: int, count: int) -> bytes:
        data = super().bytes_at(addr, count)
        if not self.patches:
            return data
        if any(addr <= p < addr + count for p in self.patches):
            buf = bytearray(data)
            for p, b in self.patches.items():
                if addr <= p < addr + count:
                    buf[p - addr] = b
            return bytes(buf)
        return data


def make_machine(image: x.Image, patches: dict[int, int] | None = None, step_limit: int = x.STEP_LIMIT) -> x.Machine:
    m = x.Machine(image, patches)
    m.memory = PatchedMemory(image, patches)
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        m.memory.statics[slot] = dest
    m.memory.statics[SLOT_FMT_PAD_INTEGRAL] = rel[SLOT_FMT_PAD_INTEGRAL]
    m.memory.statics[SLOT_MEMCPY] = SLOT_MEMCPY
    m.real = frozenset(EXACT_FDES.keys())
    m.step_limit = step_limit
    return m


def bind_slot(m: x.Machine, slot: int, hook) -> None:
    m.slots[m.memory.statics[slot]] = hook


def run_subcall(m: x.Machine, entry: int, arg_regs: dict[int, int]) -> int:
    """Invoke a real #115 FDE natively mid-frame, preserving caller registers and flags."""
    saved_regs = list(m.regs)
    saved_xmm = list(m.xmm)
    saved_flags = (m.cf, m.zf, m.sf, m.of, m.pf, set(m.unsupported_flags))
    saved_keep_rdx = m.keep_rdx
    saved_xmm_res = m.xmm_result

    sub_rsp = (saved_regs[x.RSP] - 0x200) & ~0xF
    m.regs = [x.POISON] * 16
    for reg in x.CALLEE_SAVED:
        m.regs[reg] = 0x2222222222222200 + reg
    for reg, val in arg_regs.items():
        m.regs[reg] = val
    m.regs[x.RSP] = sub_rsp
    m.push(x.RETURN_SENTINEL)
    sub_saved = {reg: m.regs[reg] for reg in x.CALLEE_SAVED}
    sub_top = m.regs[x.RSP]

    pc = entry
    limit = 40000
    while pc != x.RETURN_SENTINEL:
        limit -= 1
        if limit < 0:
            raise x.Halt("subcall step limit")
        row = m.cache.get(pc)
        if row is None:
            row = x.decode(m.read_code, pc)
            m.cache[pc] = row
        m.seen.add(pc)
        m.steps += 1
        pc = m.step(row)
    if m.regs[x.RSP] != sub_top + 8:
        raise x.Halt("subcall unbalanced stack")
    for reg, val in sub_saved.items():
        if m.regs[reg] != val:
            raise x.Halt("subcall callee-saved register changed")
    ret = m.regs[x.RAX]

    m.regs = saved_regs
    m.xmm = saved_xmm
    m.cf, m.zf, m.sf, m.of, m.pf, m.unsupported_flags = saved_flags
    m.keep_rdx = saved_keep_rdx
    m.xmm_result = saved_xmm_res
    return ret


class BumpAllocator:
    def __init__(self, base: int, fill: int = 0xA5) -> None:
        self.cursor = base
        self.fill = fill
        self.live: dict[int, int] = {}

    def alloc(self, m: x.Machine, size: int, align: int = 16, track: bool = False) -> int:
        self.cursor = (self.cursor + align - 1) & ~(align - 1)
        va = self.cursor
        n = max(size, 1)
        m.memory.put_bytes(va, bytes([self.fill]) * n)
        self.cursor += n
        if track:
            self.live[va] = size
        return va

    def free(self, va: int, size: int) -> None:
        require(va in self.live, "dealloc of unknown/double-freed pointer %#x" % va)
        expected_size = self.live.pop(va)
        require(expected_size == size, "dealloc size mismatch at %#x: got %d expected %d" % (va, size, expected_size))


def build_firewall_btree(m: x.Machine, alloc: BumpAllocator, rows: list[tuple[str, bool]], force_height: int | None = None) -> tuple[int, int]:
    """Build a real #115 BTreeMap<Ipv4Addr, FirewallEntry> (leaf 0x198 B, internal 0x1f8 B)."""
    sorted_rows = sorted(rows, key=lambda r: ip_sort_key(r[0]))
    if not sorted_rows:
        return (0, 0)

    def make_leaf(chunk: list[tuple[str, bool]]) -> int:
        va = alloc.alloc(m, 0x198)
        m.memory.put_bytes(va, b"\x00" * 0x198)
        for i, (ip, allowed) in enumerate(chunk):
            m.memory.write(va + i * 32 + 0x18, 1, 1 if allowed else 0)
            m.memory.write(va + 0x168 + i * 4, 4, ip_to_u32(ip))
        m.memory.write(va + 0x196, 2, len(chunk))
        return va

    def make_internal(keys_vals: list[tuple[str, bool]], children: list[int]) -> int:
        require(len(children) == len(keys_vals) + 1, "internal node child/key mismatch")
        va = alloc.alloc(m, 0x1F8)
        m.memory.put_bytes(va, b"\x00" * 0x1F8)
        for i, (ip, allowed) in enumerate(keys_vals):
            m.memory.write(va + i * 32 + 0x18, 1, 1 if allowed else 0)
            m.memory.write(va + 0x168 + i * 4, 4, ip_to_u32(ip))
        m.memory.write(va + 0x196, 2, len(keys_vals))
        for i, child in enumerate(children):
            m.memory.write(va + 0x198 + i * 8, 8, child)
            m.memory.write(child + 0x160, 8, va)
            m.memory.write(child + 0x194, 2, i)
        return va

    # Build height 0, 1, or 2 trees cleanly (max 11 keys per node).
    if len(sorted_rows) <= 11 and (force_height is None or force_height == 0):
        return (make_leaf(sorted_rows), 0)

    # Split into leaves of up to 5 keys separated by pivot keys.
    leaves: list[int] = []
    pivots: list[tuple[str, bool]] = []
    idx = 0
    step = 2 if (force_height is not None and force_height >= 1 and len(sorted_rows) <= 11) else 5
    while idx < len(sorted_rows):
        chunk = sorted_rows[idx : idx + step]
        leaves.append(make_leaf(chunk))
        idx += step
        if idx < len(sorted_rows):
            pivots.append(sorted_rows[idx])
            idx += 1
            if idx == len(sorted_rows):
                leaves.append(make_leaf([]))
    require(len(pivots) <= 11, "height-1 split overflow")
    return (make_internal(pivots, leaves), 1)


def read_firewall_btree_entries(m: x.Machine, root: int, height: int) -> list[tuple[int, bool]]:
    """Walk a real #115 FirewallEntry BTree built in memory, returning (ip_u32, allowed)."""
    if root == 0:
        return []
    out: list[tuple[int, bool]] = []

    def walk(node: int, h: int) -> None:
        n = m.memory.read(node + 0x196, 2)
        for i in range(n):
            if h > 0:
                walk(m.memory.read(node + 0x198 + i * 8, 8), h - 1)
            ip_u32 = m.memory.read(node + 0x168 + i * 4, 4)
            allowed = m.memory.read(node + i * 32 + 0x18, 1) != 0
            out.append((ip_u32, allowed))
        if h > 0:
            walk(m.memory.read(node + 0x198 + n * 8, 8), h - 1)

    walk(root, height)
    return out


def build_firewall_map(m: x.Machine, alloc: BumpAllocator, spec: dict) -> int:
    """Write a 32-byte L1Map<Ipv4Addr, FirewallEntry> (Small VecDeque or Large BTree)."""
    map_va = alloc.alloc(m, 0x20)
    rows = [(r[0], bool(r[1])) for r in spec["rows"]]
    sorted_rows = sorted(rows, key=lambda r: ip_sort_key(r[0]))
    if spec["kind"] == "small":
        cap = spec.get("cap", max(len(sorted_rows), 1))
        head = spec.get("head", 0)
        if cap == 0:
            buf = 8
        else:
            buf = alloc.alloc(m, cap * 40)
            for i, (ip, allowed) in enumerate(sorted_rows):
                slot = (head + i) % cap
                entry_va = buf + slot * 40
                m.memory.write(entry_va + 0x00, 4, ip_to_u32(ip))
                m.memory.write(entry_va + 0x08, 8, 0)
                m.memory.write(entry_va + 0x10, 8, 1)
                m.memory.write(entry_va + 0x18, 8, 0)
                m.memory.write(entry_va + 0x20, 1, 1 if allowed else 0)
        m.memory.write(map_va + 0x00, 8, cap)
        m.memory.write(map_va + 0x08, 8, buf)
        m.memory.write(map_va + 0x10, 8, head)
        m.memory.write(map_va + 0x18, 8, len(sorted_rows))
    else:
        root, height = build_firewall_btree(m, alloc, sorted_rows, force_height=spec.get("height"))
        m.memory.write(map_va + 0x00, 8, MAP_BTREE_TAG)
        m.memory.write(map_va + 0x08, 8, root)
        m.memory.write(map_va + 0x10, 8, height)
        m.memory.write(map_va + 0x18, 8, len(sorted_rows))
    return map_va


def setup_private_to_public(m: x.Machine, alloc: BumpAllocator, nat_pairs: list[list[str]], init_once: bool) -> None:
    """Populate 0x64fdf90 LazyLock<Vec<(Ipv4Addr, Ipv4Addr)>>."""
    buf = 8
    if nat_pairs:
        buf = alloc.alloc(m, len(nat_pairs) * 8)
        for i, (priv_ip, pub_ip) in enumerate(nat_pairs):
            m.memory.write(buf + i * 8 + 0, 4, ip_to_u32(priv_ip))
            m.memory.write(buf + i * 8 + 4, 4, ip_to_u32(pub_ip))

    def write_table() -> None:
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x00, 8, len(nat_pairs))
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x08, 8, buf)
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x10, 8, len(nat_pairs))
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x18, 4, 0)

    if init_once:
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x00, 8, 0)
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x08, 8, 0)
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x10, 8, 0)
        m.memory.write(PRIVATE_TO_PUBLIC_VA + 0x18, 4, 3)
        return write_table
    write_table()
    return None


def emulate_firewall_lookup(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    """Emulate 0x4d56a00 (+ 0x57f6b50) natively."""
    m = make_machine(image, patches)
    alloc = BumpAllocator(x.HEAP_BASE + 0x1000, fill=out_fill)
    map_va = build_firewall_map(m, alloc, case["fw_map"])
    once_cb = setup_private_to_public(m, alloc, case["nat"], case.get("nat_once", False))
    once_called = [False]

    def hook_once_call(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == PRIVATE_TO_PUBLIC_VA + 0x18, "unexpected Once target in 0x4d56a00")
        once_called[0] = True
        if once_cb is not None:
            once_cb()

    bind_slot(m, SLOT_ONCE_CALL, hook_once_call)
    m.run(FN_FIREWALL_LOOKUP, {x.RDI: map_va, x.RSI: ip_to_u32(case["ip"])})
    raw_ret = m.regs[x.RAX] & 0xFF
    decoded = {0: False, 1: True, 2: None}[raw_ret]
    return {"raw": raw_ret, "disallowed": decoded, "nat_once_called": once_called[0]}, set(m.seen), m.steps


def emulate_firewall_alert(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    """Emulate 0x4d56d10 (+ 0x4d56a00 + 0x57f6b50) natively."""
    m = make_machine(image, patches)
    alloc = BumpAllocator(x.HEAP_BASE + 0x1000, fill=out_fill)
    fw_map_va = build_firewall_map(m, alloc, case["fw_map"])
    nat_once_cb = setup_private_to_public(m, alloc, case["nat"], case.get("nat_once", False))

    # STATIC_CONFIG at 0x64f06c0
    aws_disc = int(case["aws_name"])
    cfg_once_needed = bool(case.get("cfg_once", False))
    if cfg_once_needed:
        m.memory.write(STATIC_CONFIG_VA + 0x48, 1, 0xFF)
        m.memory.write(STATIC_CONFIG_VA + 0x50, 4, 3)
    else:
        m.memory.write(STATIC_CONFIG_VA + 0x48, 1, aws_disc)
        m.memory.write(STATIC_CONFIG_VA + 0x50, 4, 0)

    user20_va = alloc.alloc(m, 0x20)
    user20 = bytes(range(0x10, 0x24))
    m.memory.put_bytes(user20_va, user20)
    validators_va = alloc.alloc(m, 0x40)
    guard_va = alloc.alloc(m, 0x40)
    chain_byte = int(case.get("chain", 3))

    state = {
        "cfg_once_called": False,
        "abci_query_called": False,
        "guard_called": False,
        "alert_emitted": False,
        "alert_msg": None,
        "abci_minus_firewall": [],
        "firewall_minus_abci": [],
        "drops_5242": 0,
        "drops_5249": 0,
        "temp_dropped": False,
    }
    sets: dict[int, list[int]] = {}
    diffs: dict[int, list[int]] = {}
    next_id = [100]
    abci_large_store: dict[int, list[int]] = {}
    cursors: dict[int, dict] = {}

    def hook_once_call(mach: x.Machine) -> None:
        rdi = mach.regs[x.RDI]
        if rdi == STATIC_CONFIG_VA + 0x50:
            state["cfg_once_called"] = True
            mach.memory.write(STATIC_CONFIG_VA + 0x48, 1, aws_disc)
            mach.memory.write(STATIC_CONFIG_VA + 0x50, 4, 0)
        elif rdi == PRIVATE_TO_PUBLIC_VA + 0x18:
            if nat_once_cb is not None:
                nat_once_cb()
        else:
            raise AssertionError("unexpected Once::call_once target %#x" % rdi)

    def hook_abci_ips(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        require((mach.regs[x.RSI] & 0xFF) == chain_byte, "chain mismatch to 0x5b2aa70")
        require(mach.regs[x.RDX] == validators_va, "validators ptr mismatch to 0x5b2aa70")
        opt_ptr = mach.regs[x.RCX]
        require(mach.memory.read(opt_ptr, 1) == 1, "expected Some(user20) tag=1")
        require(mach.memory.bytes_at(opt_ptr + 1, 20) == user20, "user20 bytes mismatch")
        state["abci_query_called"] = True

        abci_spec = case["abci_map"]
        ips = [ip_to_u32(ip) for ip in abci_spec["ips"]]
        if abci_spec["kind"] == "small":
            cap = abci_spec.get("cap", max(len(ips), 1))
            head = abci_spec.get("head", 0)
            buf = 8 if cap == 0 else alloc.alloc(mach, cap * 24)
            for i, ip_u32 in enumerate(ips):
                slot = (head + i) % cap
                entry_va = buf + slot * 24
                mach.memory.put_bytes(entry_va, bytes([i & 0xFF]) * 20)
                mach.memory.write(entry_va + 0x14, 4, ip_u32)
            mach.memory.write(out_va + 0x00, 8, cap)
            mach.memory.write(out_va + 0x08, 8, buf)
            mach.memory.write(out_va + 0x10, 8, head)
            mach.memory.write(out_va + 0x18, 8, len(ips))
        else:
            if ips:
                root_tok = alloc.alloc(mach, 0x20)
                abci_large_store[root_tok] = list(ips)
                mach.memory.write(out_va + 0x00, 8, MAP_BTREE_TAG)
                mach.memory.write(out_va + 0x08, 8, root_tok)
                mach.memory.write(out_va + 0x10, 8, 1)
                mach.memory.write(out_va + 0x18, 8, len(ips))
            else:
                mach.memory.write(out_va + 0x00, 8, MAP_BTREE_TAG)
                mach.memory.write(out_va + 0x08, 8, 0)
                mach.memory.write(out_va + 0x10, 8, 0)
                mach.memory.write(out_va + 0x18, 8, 0)
        mach.regs[x.RAX] = out_va

    def hook_collect_fw(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        it = mach.regs[x.RSI]
        tag = mach.memory.read(it + 0x00, 8)
        allowed_ips: set[int] = set()
        if tag == 2:
            # Small VecDeque two slices (stride 40 bytes; allowed at +0x20).
            for s_off, e_off in ((0x08, 0x10), (0x18, 0x20)):
                p = mach.memory.read(it + s_off, 8)
                end = mach.memory.read(it + e_off, 8)
                require((end - p) % 40 == 0, "unaligned firewall Small slice")
                while p < end:
                    if mach.memory.read(p + 0x20, 1) != 0:
                        allowed_ips.add(mach.memory.read(p + 0x00, 4))
                    p += 40
        elif tag == 1:
            root = mach.memory.read(it + 0x10, 8)
            height = mach.memory.read(it + 0x18, 8)
            length = mach.memory.read(it + 0x40, 8)
            entries = read_firewall_btree_entries(mach, root, height)
            require(len(entries) == length, "Large firewall BTree len mismatch")
            for ip_u32, allowed in entries:
                if allowed:
                    allowed_ips.add(ip_u32)
        else:
            require(tag == 0, "unexpected firewall iter tag %#x" % tag)
        sid = next_id[0]
        next_id[0] += 1
        ordered = sorted(allowed_ips, key=lambda u: ip_sort_key(u32_to_ip(u)))
        sets[sid] = ordered
        mach.memory.write(out_va + 0x00, 8, sid if ordered else 0)
        mach.memory.write(out_va + 0x08, 8, 0)
        mach.memory.write(out_va + 0x10, 8, len(ordered))
        mach.regs[x.RAX] = out_va

    def hook_collect_abci(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        it = mach.regs[x.RSI]
        tag = mach.memory.read(it + 0x00, 8)
        abci_ips: set[int] = set()
        if tag == 2:
            for s_off, e_off in ((0x08, 0x10), (0x18, 0x20)):
                p = mach.memory.read(it + s_off, 8)
                end = mach.memory.read(it + e_off, 8)
                require((end - p) % 24 == 0, "unaligned abci Small slice")
                while p < end:
                    abci_ips.add(mach.memory.read(p + 0x14, 4))
                    p += 24
        elif tag == 1:
            root = mach.memory.read(it + 0x10, 8)
            length = mach.memory.read(it + 0x40, 8)
            items = abci_large_store[root]
            require(len(items) == length, "Large abci len mismatch")
            abci_ips.update(items)
        else:
            require(tag == 0, "unexpected abci iter tag %#x" % tag)
        sid = next_id[0]
        next_id[0] += 1
        ordered = sorted(abci_ips, key=lambda u: ip_sort_key(u32_to_ip(u)))
        sets[sid] = ordered
        mach.memory.write(out_va + 0x00, 8, sid if ordered else 0)
        mach.memory.write(out_va + 0x08, 8, 0)
        mach.memory.write(out_va + 0x10, 8, len(ordered))
        mach.regs[x.RAX] = out_va

    def hook_drop_temp(mach: x.Machine) -> None:
        state["temp_dropped"] = True

    def hook_set_diff(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        left_sid = mach.memory.read(mach.regs[x.RSI] + 0x00, 8)
        right_sid = mach.memory.read(mach.regs[x.RDX] + 0x00, 8)
        left_vals = sets.get(left_sid, [])
        right_set = set(sets.get(right_sid, []))
        res = [v for v in left_vals if v not in right_set]
        did = next_id[0]
        next_id[0] += 1
        diffs[did] = res
        mach.memory.write(out_va + 0x00, 8, did)
        mach.regs[x.RAX] = out_va

    def hook_collect_diff(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        did = mach.memory.read(mach.regs[x.RSI] + 0x00, 8)
        vals = list(diffs[did])
        sid = next_id[0]
        next_id[0] += 1
        sets[sid] = vals
        mach.memory.write(out_va + 0x00, 8, sid if vals else 0)
        mach.memory.write(out_va + 0x08, 8, 0)
        mach.memory.write(out_va + 0x10, 8, len(vals))
        mach.regs[x.RAX] = out_va

    def hook_cursor_init(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        sid = mach.regs[x.RSI]
        require(mach.regs[x.RCX] == 2, "expected Unbounded lower bound tag=2")
        cursors[out_va] = {"sid": sid, "idx": 0}
        mach.memory.write(out_va + 0x00, 8, sid)
        mach.regs[x.RAX] = out_va

    def hook_retain_next(mach: x.Machine) -> None:
        extract_if = mach.regs[x.RDI]
        env_ptr = mach.regs[x.RSI]
        len_ptr = mach.memory.read(extract_if + 0x00, 8)
        root_ptr = mach.memory.read(extract_if + 0x08, 8)
        cursor_va = extract_if + 0x10
        cur = cursors.get(cursor_va)
        if cur is None:
            mach.regs[x.RAX] = 0
            return
        # Exact 3-level deref from 0x51eabc3..0x51eabc7 to recover r14 (fw_map_va).
        p1 = mach.memory.read(env_ptr, 8)
        p2 = mach.memory.read(p1, 8)
        r14 = mach.memory.read(p2, 8)
        require(r14 == fw_map_va, "r14 capture mismatch in 0x51eab50")
        arr = sets[cur["sid"]]
        while cur["idx"] < len(arr):
            ip_u32 = arr[cur["idx"]]
            # Execute the REAL #115 0x4d56a00 natively!
            ret = run_subcall(mach, FN_FIREWALL_LOOKUP, {x.RDI: r14, x.RSI: ip_u32}) & 0xFF
            # Exact 0x51eabd2 (`test al, al; jne 0x51eac93`): remove iff ret != 0.
            if ret != 0:
                arr.pop(cur["idx"])
                cur_len = mach.memory.read(len_ptr, 8)
                mach.memory.write(len_ptr, 8, cur_len - 1)
                if not arr:
                    mach.memory.write(root_ptr, 8, 0)
                mach.regs[x.RAX] = 1
                return
            cur["idx"] += 1
        mach.regs[x.RAX] = 0

    def hook_utc_now(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        mach.memory.write(out_va + 0x00, 4, 0x00010203)
        mach.memory.write(out_va + 0x04, 4, 0x00001234)
        mach.memory.write(out_va + 0x08, 4, 0x00005678)

    def hook_bucket_guard(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == guard_va, "BucketGuard ptr mismatch")
        state["guard_called"] = True
        mach.regs[x.RAX] = 1 if case.get("guard_allows", True) else 0

    def hook_alert_emit(mach: x.Machine) -> None:
        require(mach.regs[x.RSI] == VA_FW_TMPL, "alert template VA mismatch")
        require(mach.regs[x.RCX] == 0x649BA00, "alert Location VA mismatch")
        args_va = mach.regs[x.RDX]
        # Arg 0: fmt::Arguments literal ("firewall does not match validators", encoded (len<<1)|1)
        arg0_ptr = mach.memory.read(args_va + 0x00, 8)
        require(mach.memory.read(args_va + 0x08, 8) == 0x582A220, "arg0 formatter mismatch")
        msg_ptr = mach.memory.read(arg0_ptr + 0x00, 8)
        msg_enc = mach.memory.read(arg0_ptr + 0x08, 8)
        require((msg_enc & 1) == 1, "expected Rust 1.95 literal Arguments encoding")
        msg_len = msg_enc >> 1
        state["alert_msg"] = mach.memory.bytes_at(msg_ptr, msg_len).decode("utf-8")
        # Arg 1: &(&BTreeSet<&Ipv4Addr>) -> abci_minus_firewall
        arg1_ptr = mach.memory.read(args_va + 0x10, 8)
        require(mach.memory.read(args_va + 0x18, 8) == 0x582A2A0, "arg1 formatter mismatch")
        set1_ptr = mach.memory.read(arg1_ptr, 8)
        sid1 = mach.memory.read(set1_ptr, 8)
        # Arg 2: &(&BTreeSet<&Ipv4Addr>) -> firewall_minus_abci
        arg2_ptr = mach.memory.read(args_va + 0x20, 8)
        require(mach.memory.read(args_va + 0x28, 8) == 0x582A2A0, "arg2 formatter mismatch")
        set2_ptr = mach.memory.read(arg2_ptr, 8)
        sid2 = mach.memory.read(set2_ptr, 8)
        state["abci_minus_firewall"] = [u32_to_ip(u) for u in sets.get(sid1, [])]
        state["firewall_minus_abci"] = [u32_to_ip(u) for u in sets.get(sid2, [])]
        state["alert_emitted"] = True

    def hook_drop_5242(mach: x.Machine) -> None:
        sid = mach.memory.read(mach.regs[x.RDI], 8)
        # Capture final computed diff sets right as 0x4d56d10 drops them (0x100(%rsp) first, then (%rsp)).
        state["drops_5242"] += 1
        if state["drops_5242"] == 1:
            state["firewall_minus_abci"] = [u32_to_ip(u) for u in sets.get(sid, [])]
        elif state["drops_5242"] == 2:
            state["abci_minus_firewall"] = [u32_to_ip(u) for u in sets.get(sid, [])]

    def hook_drop_5249(mach: x.Machine) -> None:
        state["drops_5249"] += 1

    bind_slot(m, SLOT_ONCE_CALL, hook_once_call)
    bind_slot(m, SLOT_ABCI_IPS, hook_abci_ips)
    bind_slot(m, SLOT_UTC_NOW, hook_utc_now)
    bind_slot(m, SLOT_BUCKET_GUARD, hook_bucket_guard)
    bind_slot(m, SLOT_ALERT_EMIT, hook_alert_emit)

    m.calls[0x5349480] = hook_collect_fw
    m.calls[0x5346A40] = hook_collect_abci
    m.calls[0x4DF7D90] = hook_drop_temp
    m.calls[0x5428670] = hook_set_diff
    m.calls[0x5345CA0] = hook_collect_diff
    m.calls[0x4D38E70] = hook_cursor_init
    m.calls[0x51EAB50] = hook_retain_next
    m.calls[0x5242F10] = hook_drop_5242
    m.calls[0x5249E80] = hook_drop_5249

    m.run(
        FN_FIREWALL_ALERT,
        {
            x.RDI: fw_map_va,
            x.RSI: user20_va,
            x.RDX: chain_byte,
            x.RCX: validators_va,
            x.R8: guard_va,
        },
    )

    if not state["abci_query_called"]:
        require(state["drops_5242"] == 0 and state["drops_5249"] == 0, "early skip should not drop sets")
    else:
        require(state["temp_dropped"] and state["drops_5242"] == 2 and state["drops_5249"] == 2,
                "incomplete drops in 0x4d56d10")

    return {
        "skipped_by_aws_name": not state["abci_query_called"],
        "cfg_once_called": state["cfg_once_called"],
        "abci_minus_firewall": state["abci_minus_firewall"],
        "firewall_minus_abci": state["firewall_minus_abci"],
        "threshold_exceeded": state["guard_called"],
        "alert_emitted": state["alert_emitted"],
        "alert_msg": state["alert_msg"],
    }, set(m.seen), m.steps


def emulate_gossip_retain(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    """Emulate 0x5a5d5a0 natively."""
    m = make_machine(image, patches)
    alloc = BumpAllocator(x.HEAP_BASE + 0x1000, fill=out_fill)

    self_va = alloc.alloc(m, 0x60)
    rbp_va = alloc.alloc(m, 0x80)
    m.memory.put_bytes(rbp_va, b"\x00" * 0x80)
    m.memory.write(self_va + 0x30, 8, rbp_va)
    m.memory.write(self_va + 0x38, 8, int(case.get("fallback_round", 0)))

    lock_init = 1 if case.get("contended_lock", False) else 0
    m.memory.write(rbp_va + 0x10, 1, lock_init)

    # Initial cache map state (Small VecDeque or Large BTree right-spine of arbitrary height).
    map_spec = case["cache"]
    live_map: dict[int, tuple[int, int]] = {}
    arc_ids: dict[int, str] = {}

    def make_arc(label: str, refcount: int) -> int:
        va = alloc.alloc(m, 0x100)
        m.memory.put_bytes(va, b"\x00" * 0x100)
        m.memory.write(va + 0x00, 8, refcount)
        arc_ids[va] = label
        return va

    initial_keys: list[int] = list(map_spec["keys"])
    reported_len = int(map_spec.get("reported_len", len(initial_keys)))
    for k in initial_keys:
        rc1 = int(map_spec.get("existing_rc1", 2))
        rc2 = int(map_spec.get("existing_rc2", 2))
        a1 = make_arc("old1_%d" % k, rc1)
        a2 = make_arc("old2_%d" % k, rc2)
        live_map[k] = (a1, a2)

    if map_spec["kind"] == "small":
        cap = int(map_spec.get("cap", max(len(initial_keys), 1)))
        head = int(map_spec.get("head", 0))
        buf = 8 if cap == 0 else alloc.alloc(m, cap * 24)
        for i, k in enumerate(initial_keys):
            slot = (head + i) % cap
            a1, a2 = live_map[k]
            m.memory.write(buf + slot * 24 + 0x00, 8, k)
            m.memory.write(buf + slot * 24 + 0x08, 8, a1)
            m.memory.write(buf + slot * 24 + 0x10, 8, a2)
        m.memory.write(rbp_va + 0x48, 8, cap)
        m.memory.write(rbp_va + 0x50, 8, buf)
        m.memory.write(rbp_va + 0x58, 8, head)
        m.memory.write(rbp_va + 0x60, 8, reported_len)
    else:
        height = int(map_spec.get("height", 0))
        if map_spec.get("empty_root", False) or (not initial_keys and not map_spec.get("empty_leaf", False)):
            root = 0
        else:
            # Build rightmost spine of exact height `height` (supports height 0..10!).
            leaf = alloc.alloc(m, 0x178)
            m.memory.put_bytes(leaf, b"\x00" * 0x178)
            if map_spec.get("empty_leaf", False):
                m.memory.write(leaf + 0x112, 2, 0)
            else:
                # Place last key at keys[leaf_len - 1] (offset 0xb8 + (leaf_len - 1)*8).
                leaf_len = min(len(initial_keys), 11)
                tail = initial_keys[-leaf_len:]
                for i, k in enumerate(tail):
                    m.memory.write(leaf + 0xB8 + i * 8, 8, k)
                m.memory.write(leaf + 0x112, 2, leaf_len)
            cur = leaf
            for _ in range(height):
                node = alloc.alloc(m, 0x178)
                m.memory.put_bytes(node, b"\x00" * 0x178)
                m.memory.write(node + 0x112, 2, 1)
                m.memory.write(node + 0x118 + 1 * 8, 8, cur)
                cur = node
            root = cur
        m.memory.write(rbp_va + 0x48, 8, MAP_BTREE_TAG)
        m.memory.write(rbp_va + 0x50, 8, root)
        m.memory.write(rbp_va + 0x58, 8, height)
        m.memory.write(rbp_va + 0x60, 8, reported_len)

    # Incoming client Arc pair.
    in_arc1 = make_arc("in1", 1)
    in_arc2 = make_arc("in2", 1)
    parent = case["parent"]
    if parent["kind"] == "qc":
        m.memory.write(in_arc1 + 0x28, 8, NICHE_TAG_1)
        m.memory.write(in_arc1 + 0x60, 8, int(parent["qc_round"]))
    else:
        m.memory.write(in_arc1 + 0x28, 8, 0)
        m.memory.write(in_arc1 + 0x58, 8, int(parent["tc_qc_round"]))
        m.memory.write(in_arc1 + 0xB0, 8, int(parent["tc_round"]))
        if parent["opt_qc_round"] is None:
            m.memory.write(in_arc1 + 0xB8, 8, NICHE_TAG_1)
        else:
            m.memory.write(in_arc1 + 0xB8, 8, 0)
            m.memory.write(in_arc1 + 0xE8, 8, int(parent["opt_qc_round"]))

    state = {
        "clear_called": False,
        "inserted_round": None,
        "replaced_old": False,
        "evicted_keys": [],
        "arc1_slow_drops": [],
        "arc2_slow_drops": [],
        "lock_slow_called": False,
        "unlock_slow_called": False,
        "panicked": None,
    }
    sim_len = [reported_len]

    def hook_lock_slow(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == rbp_va + 0x10, "lock_slow mutex ptr mismatch")
        require((mach.regs[x.RDX] & 0xFFFFFFFF) == 1_000_000_000, "lock_slow 1s timeout mismatch")
        state["lock_slow_called"] = True
        mach.memory.write(rbp_va + 0x10, 1, 2 if case.get("contended_unlock", False) else 1)

    def hook_unlock_slow(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == rbp_va + 0x10, "unlock_slow mutex ptr mismatch")
        require((mach.regs[x.RSI] & 0xFFFFFFFF) == 0, "unlock_slow fair arg mismatch")
        state["unlock_slow_called"] = True
        mach.memory.write(rbp_va + 0x10, 1, 0)

    def hook_clear(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == rbp_va + 0x48, "clear map ptr mismatch")
        state["clear_called"] = True
        live_map.clear()
        sim_len[0] = 0
        mach.memory.write(rbp_va + 0x60, 8, 0)

    def hook_insert(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == rbp_va + 0x48, "insert map ptr mismatch")
        rnd = mach.regs[x.RSI]
        a1 = mach.regs[x.RDX]
        a2 = mach.regs[x.RCX]
        require(a1 == in_arc1 and a2 == in_arc2, "insert Arc pair mismatch")
        state["inserted_round"] = rnd
        old = live_map.get(rnd)
        live_map[rnd] = (a1, a2)
        if old is None:
            sim_len[0] += 1
            mach.memory.write(rbp_va + 0x60, 8, sim_len[0])
            mach.regs[x.RAX] = 0
            mach.regs[x.RDX] = 0
        else:
            state["replaced_old"] = True
            mach.regs[x.RAX] = old[0]
            mach.regs[x.RDX] = old[1]
        mach.keep_rdx = True

    def hook_pop_first(mach: x.Machine) -> None:
        out_va = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == rbp_va + 0x48, "pop_first map ptr mismatch")
        if case.get("force_pop_none", False) or not live_map:
            mach.memory.write(out_va + 0x00, 8, 0)
            mach.memory.write(out_va + 0x08, 8, 0)
            mach.memory.write(out_va + 0x10, 8, 0)
            return
        k = min(live_map)
        a1, a2 = live_map.pop(k)
        sim_len[0] -= 1
        mach.memory.write(rbp_va + 0x60, 8, sim_len[0])
        state["evicted_keys"].append(k)
        mach.memory.write(out_va + 0x00, 8, k)
        mach.memory.write(out_va + 0x08, 8, a1)
        mach.memory.write(out_va + 0x10, 8, a2)

    def hook_arc1_drop(mach: x.Machine) -> None:
        ptr = mach.memory.read(mach.regs[x.RDI], 8)
        state["arc1_slow_drops"].append(arc_ids.get(ptr, hex(ptr)))

    def hook_arc2_drop(mach: x.Machine) -> None:
        ptr = mach.memory.read(mach.regs[x.RDI], 8)
        state["arc2_slow_drops"].append(arc_ids.get(ptr, hex(ptr)))

    def hook_unwrap_none(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == 0x64B84D0, "unexpected panic Location in 0x5a5d5a0")
        raise x.Panicked("unwrap_none_at_gossip_rpc_245")

    bind_slot(m, SLOT_LOCK_SLOW, hook_lock_slow)
    bind_slot(m, SLOT_UNLOCK_SLOW, hook_unlock_slow)
    bind_slot(m, SLOT_ARC1_DROP, hook_arc1_drop)
    bind_slot(m, SLOT_ARC2_DROP, hook_arc2_drop)
    bind_slot(m, SLOT_UNWRAP_NONE, hook_unwrap_none)

    m.calls[0x4DC0950] = hook_clear
    m.calls[0x4DDB720] = hook_insert
    m.calls[0x4DE4340] = hook_pop_first

    if case.get("contended_unlock", False) and not case.get("contended_lock", False):
        # Set lock byte to 2 during insert so unlock cmpxchg(1->0) fails and takes slow tail-jump.
        orig_insert = hook_insert

        def hook_insert_contend_unlock(mach: x.Machine) -> None:
            orig_insert(mach)
            mach.memory.write(rbp_va + 0x10, 1, 2)

        m.calls[0x4DDB720] = hook_insert_contend_unlock

    try:
        m.run(FN_GOSSIP_RETAIN, {x.RDI: self_va, x.RSI: in_arc1, x.RDX: in_arc2})
    except x.Panicked as exc:
        state["panicked"] = str(exc)

    if state["panicked"] is None:
        require(m.memory.read(rbp_va + 0x10, 1) == 0, "mutex left locked after 0x5a5d5a0")

    return {
        "clear_called": state["clear_called"],
        "inserted_round": state["inserted_round"],
        "replaced_old": state["replaced_old"],
        "evicted_keys": state["evicted_keys"],
        "final_keys": sorted(live_map.keys()),
        "final_len": sim_len[0],
        "arc1_slow_drops": state["arc1_slow_drops"],
        "arc2_slow_drops": state["arc2_slow_drops"],
        "lock_slow_called": state["lock_slow_called"],
        "unlock_slow_called": state["unlock_slow_called"],
        "panicked": state["panicked"],
    }, set(m.seen), m.steps


def format_rust_template(m: x.Machine, tmpl_va: int, args_va: int, out_buf: list[bytes]) -> None:
    """Interpret Rust 1.95 compact format template at tmpl_va, invoking real #115 fmt callbacks natively."""
    pos = tmpl_va
    arg_idx = 0
    while True:
        tag = m.memory.bytes_at(pos, 1)[0]
        pos += 1
        if tag == 0:
            break
        if tag == 0xC0:
            val_ptr = m.memory.read(args_va + arg_idx * 16 + 0, 8)
            fn_ptr = m.memory.read(args_va + arg_idx * 16 + 8, 8)
            arg_idx += 1
            fmt_ctx = 0x700000000 + arg_idx * 0x100
            ret = run_subcall(m, fn_ptr, {x.RDI: val_ptr, x.RSI: fmt_ctx}) & 0xFF
            require(ret == 0, "format callback %#x returned Err" % fn_ptr)
        elif tag < 0x80:
            out_buf.append(m.memory.bytes_at(pos, tag))
            pos += tag
        else:
            raise AssertionError("unsupported template tag %#x at %#x" % (tag, pos - 1))


def emulate_cold_quorum(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    """Emulate 0x5a6d760 (+ 0x59dbfb0 String::fmt + 0x1689420 u64::fmt) natively."""
    m = make_machine(image, patches)
    alloc = BumpAllocator(x.HEAP_BASE + 0x1000, fill=out_fill)

    out_va = alloc.alloc(m, 0x28)
    ctx_va = alloc.alloc(m, 0x40)
    home_bytes = case["home_dir"].encode("utf-8")
    home_buf = 1 if not home_bytes else alloc.alloc(m, len(home_bytes))
    if home_bytes:
        m.memory.put_bytes(home_buf, home_bytes)

    def write_static_config() -> None:
        m.memory.write(STATIC_CONFIG_VA + 0x18, 8, len(home_bytes))
        m.memory.write(STATIC_CONFIG_VA + 0x20, 8, home_buf)
        m.memory.write(STATIC_CONFIG_VA + 0x28, 8, len(home_bytes))
        m.memory.write(STATIC_CONFIG_VA + 0x50, 4, 0)

    cfg_once_needed = bool(case.get("cfg_once", False))
    if cfg_once_needed:
        m.memory.write(STATIC_CONFIG_VA + 0x50, 4, 3)
    else:
        write_static_config()

    state = {
        "cfg_once_called": False,
        "formatted_path": None,
        "greeting_called": False,
        "greeting_quorum_ok": False,
        "greeting_flag": None,
        "greeting_label": None,
        "panicked": None,
    }
    fmt_chunks: list[bytes] = []
    quorum_80 = bytes(((i * 37 + int(case["height"]) + 11) & 0xFF) for i in range(80))
    # Guarantee first qword is neither None (1<<63) nor Err ((1<<63)+1).
    quorum_80 = struct.pack("<Q", 0x1122334455667788) + quorum_80[8:]

    # Deterministic 88-byte greeting builder output:
    #   +0x00..+0x18 (24B): Arc payload prefix
    #   +0x18..+0x38 (32B): returned header (r14, r15, xmm0)
    #   +0x38..+0x58 (32B): Arc payload suffix
    g_prefix = bytes((0xA0 + i) for i in range(24))
    g_header = bytes((0x40 + i) for i in range(32))
    g_suffix = bytes((0xC0 + i) for i in range(32))

    def hook_once_call(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == STATIC_CONFIG_VA + 0x50, "unexpected Once target in 0x5a6d760")
        state["cfg_once_called"] = True
        write_static_config()

    def hook_fmt_pad(mach: x.Machine) -> None:
        ptr = mach.regs[x.RSI]
        n = mach.regs[x.RDX]
        if n:
            fmt_chunks.append(mach.memory.bytes_at(ptr, n))
        mach.regs[x.RAX] = 0

    def hook_fmt_pad_integral(mach: x.Machine) -> None:
        buf_ptr = mach.regs[x.R8]
        buf_len = mach.regs[x.R9]
        if buf_len:
            fmt_chunks.append(mach.memory.bytes_at(buf_ptr, buf_len))
        mach.regs[x.RAX] = 0

    def hook_fmt_format(mach: x.Machine) -> None:
        str_out = mach.regs[x.RDI]
        tmpl_va = mach.regs[x.RSI]
        args_va = mach.regs[x.RDX]
        fmt_chunks.clear()
        format_rust_template(mach, tmpl_va, args_va, fmt_chunks)
        rendered = b"".join(fmt_chunks)
        state["formatted_path"] = rendered.decode("utf-8")
        if case.get("zero_cap_path", False):
            # Exercise the cap == 0 dealloc skip branch at 0x5a6d87a (static/non-owned buf).
            p = alloc.alloc(mach, max(len(rendered), 1), track=False)
            if rendered:
                mach.memory.put_bytes(p, rendered)
            mach.memory.write(str_out + 0x00, 8, 0)
            mach.memory.write(str_out + 0x08, 8, p)
            mach.memory.write(str_out + 0x10, 8, len(rendered))
        else:
            cap = max(len(rendered), 1)
            p = alloc.alloc(mach, cap, track=True)
            if rendered:
                mach.memory.put_bytes(p, rendered)
            mach.memory.write(str_out + 0x00, 8, cap)
            mach.memory.write(str_out + 0x08, 8, p)
            mach.memory.write(str_out + 0x10, 8, len(rendered))
        mach.regs[x.RAX] = str_out

    def hook_load_json(mach: x.Machine) -> None:
        res_out = mach.regs[x.RDI]
        p_ptr = mach.regs[x.RSI]
        p_len = mach.regs[x.RDX]
        loc = mach.regs[x.RCX]
        require(loc == 0x64B8B50, "load_json Location VA mismatch")
        seen_path = mach.memory.bytes_at(p_ptr, p_len).decode("utf-8")
        require(seen_path == state["formatted_path"], "load_json path mismatch")
        mode = case["load_result"]
        if mode == "err":
            mach.memory.write(res_out + 0x00, 8, NICHE_TAG_1)
            mach.memory.write(res_out + 0x08, 8, 0xCAFEBABE)
        elif mode == "none":
            mach.memory.write(res_out + 0x00, 8, MAP_BTREE_TAG)
        else:
            mach.memory.put_bytes(res_out, quorum_80)
        mach.regs[x.RAX] = res_out

    def hook_build_greeting(mach: x.Machine) -> None:
        g_out = mach.regs[x.RDI]
        require(mach.regs[x.RSI] == ctx_va, "ctx ptr mismatch in 0x5647da0")
        got_quorum = mach.memory.bytes_at(mach.regs[x.RDX], 80)
        got_flag = mach.memory.read(mach.regs[x.RCX], 1)
        lbl_ptr = mach.regs[x.R8]
        lbl_len = mach.regs[x.R9]
        state["greeting_called"] = True
        state["greeting_quorum_ok"] = got_quorum == quorum_80
        state["greeting_flag"] = bool(got_flag)
        state["greeting_label"] = mach.memory.bytes_at(lbl_ptr, lbl_len).decode("utf-8")
        mach.memory.put_bytes(g_out + 0x00, g_prefix)
        mach.memory.put_bytes(g_out + 0x18, g_header)
        mach.memory.put_bytes(g_out + 0x38, g_suffix)
        mach.regs[x.RAX] = g_out

    def hook_alloc(mach: x.Machine) -> None:
        sz = mach.regs[x.RDI]
        require(sz == 0xB0, "unexpected alloc size %#x in 0x5a6d760" % sz)
        if case.get("oom", False):
            mach.regs[x.RAX] = 0
        else:
            mach.regs[x.RAX] = alloc.alloc(mach, sz, track=False)

    def hook_dealloc(mach: x.Machine) -> None:
        ptr = mach.regs[x.RDI]
        sz = mach.regs[x.RSI]
        alloc.free(ptr, sz)

    def hook_memcpy(mach: x.Machine) -> None:
        dst = mach.regs[x.RDI]
        src = mach.regs[x.RSI]
        n = mach.regs[x.RDX]
        mach.memory.put_bytes(dst, mach.memory.bytes_at(src, n))
        mach.regs[x.RAX] = dst

    def hook_unwrap_failed(mach: x.Machine) -> None:
        msg = mach.memory.bytes_at(mach.regs[x.RDI], mach.regs[x.RSI]).decode("utf-8")
        require(msg == "called `Result::unwrap()` on an `Err` value", "unwrap message mismatch")
        require(mach.regs[x.R8] == 0x64B8B68, "unwrap Location mismatch")
        raise x.Panicked("unwrap_err_at_node_1013")

    def hook_handle_oom(mach: x.Machine) -> None:
        require(mach.regs[x.RDI] == 8 and mach.regs[x.RSI] == 0xB0, "handle_alloc_error layout mismatch")
        raise x.Panicked("oom_0xb0")

    bind_slot(m, SLOT_ONCE_CALL, hook_once_call)
    bind_slot(m, SLOT_FMT_FORMAT, hook_fmt_format)
    bind_slot(m, SLOT_FMT_PAD, hook_fmt_pad)
    bind_slot(m, SLOT_FMT_PAD_INTEGRAL, hook_fmt_pad_integral)
    bind_slot(m, SLOT_ALLOC, hook_alloc)
    bind_slot(m, SLOT_DEALLOC, hook_dealloc)
    bind_slot(m, SLOT_MEMCPY, hook_memcpy)
    bind_slot(m, SLOT_UNWRAP_FAILED, hook_unwrap_failed)
    bind_slot(m, SLOT_HANDLE_OOM, hook_handle_oom)

    m.calls[0x50DB0F0] = hook_load_json
    m.calls[0x5647DA0] = hook_build_greeting

    try:
        m.run(
            FN_COLD_QUORUM,
            {
                x.RDI: out_va,
                x.RSI: 1 if case["flag"] else 0,
                x.RDX: int(case["height"]),
                x.RCX: ctx_va,
            },
        )
    except x.Panicked as exc:
        state["panicked"] = str(exc)

    if state["panicked"] is None:
        require(m.regs[x.RAX] == out_va, "sret rax mismatch in 0x5a6d760")
        require(not alloc.live, "leaked path string allocation in 0x5a6d760: %r" % (alloc.live,))

    result = {
        "cfg_once_called": state["cfg_once_called"],
        "formatted_path": state["formatted_path"],
        "greeting_called": state["greeting_called"],
        "greeting_quorum_ok": state["greeting_quorum_ok"],
        "greeting_flag": state["greeting_flag"],
        "greeting_label": state["greeting_label"],
        "panicked": state["panicked"],
        "is_some": False,
        "header_hex": None,
        "arc_strong": None,
        "arc_weak": None,
        "arc_tag": None,
        "arc_prefix_hex": None,
        "arc_quorum_ok": False,
        "arc_suffix_hex": None,
        "arc_height": None,
    }
    if state["panicked"] is None:
        first_word = m.memory.read(out_va, 8)
        if first_word != MAP_BTREE_TAG:
            result["is_some"] = True
            result["header_hex"] = m.memory.bytes_at(out_va, 32).hex()
            arc_ptr = m.memory.read(out_va + 0x20, 8)
            result["arc_strong"] = m.memory.read(arc_ptr + 0x00, 8)
            result["arc_weak"] = m.memory.read(arc_ptr + 0x08, 8)
            result["arc_prefix_hex"] = m.memory.bytes_at(arc_ptr + 0x10, 24).hex()
            result["arc_tag"] = m.memory.read(arc_ptr + 0x28, 8)
            result["arc_quorum_ok"] = m.memory.bytes_at(arc_ptr + 0x30, 80) == quorum_80
            result["arc_suffix_hex"] = m.memory.bytes_at(arc_ptr + 0x80, 32).hex()
            result["arc_height"] = m.memory.read(arc_ptr + 0xA8, 8)
    return result, set(m.seen), m.steps


def model_case(case: dict) -> dict:
    """Independent pure-Python reference model for cross-checking every vector."""
    fn = case["fn"]

    def is_priv(ip: str) -> bool:
        a, b, _, _ = [int(p) for p in ip.split(".")]
        return a == 10 or (a == 172 and (b & 0xF0) == 16) or (a == 192 and b == 168)

    def lookup_disallowed(rows: list, nat: list, ip: str):
        m = {r[0]: bool(r[1]) for r in rows}
        if ip in m:
            return not m[ip]
        if is_priv(ip):
            for priv_ip, pub_ip in nat:
                if priv_ip == ip:
                    return (not m[pub_ip]) if pub_ip in m else None
        return None

    if fn == "firewall_lookup":
        res = lookup_disallowed(case["fw_map"]["rows"], case["nat"], case["ip"])
        raw = 2 if res is None else (1 if res else 0)
        return {
            "raw": raw,
            "disallowed": res,
            "nat_once_called": bool(case.get("nat_once", False) and is_priv(case["ip"])),
        }

    if fn == "firewall_alert":
        aws = int(case["aws_name"])
        skipped = aws <= FIREWALL_SKIP_AWS_MAX and ((FIREWALL_SKIP_AWS_MASK >> aws) & 1) != 0
        if skipped:
            return {
                "skipped_by_aws_name": True,
                "cfg_once_called": bool(case.get("cfg_once", False)),
                "abci_minus_firewall": [],
                "firewall_minus_abci": [],
                "threshold_exceeded": False,
                "alert_emitted": False,
                "alert_msg": None,
            }
        fw_allowed = {r[0] for r in case["fw_map"]["rows"] if bool(r[1])}
        abci_set = set(case["abci_map"]["ips"])
        abci_minus = sorted(
            (ip for ip in (abci_set - fw_allowed) if lookup_disallowed(case["fw_map"]["rows"], case["nat"], ip) is False),
            key=ip_sort_key,
        )
        fw_minus = sorted(fw_allowed - abci_set, key=ip_sort_key)
        threshold = (len(abci_minus) > 0) or (len(fw_minus) > FIREWALL_EXTRA_THRESHOLD)
        emitted = threshold and bool(case.get("guard_allows", True))
        return {
            "skipped_by_aws_name": False,
            "cfg_once_called": bool(case.get("cfg_once", False)),
            "abci_minus_firewall": abci_minus,
            "firewall_minus_abci": fw_minus,
            "threshold_exceeded": threshold,
            "alert_emitted": emitted,
            "alert_msg": "firewall does not match validators" if emitted else None,
        }

    if fn == "gossip_retain":
        cache = case["cache"]
        keys = list(cache["keys"])
        reported_len = int(cache.get("reported_len", len(keys)))
        empty_visible = (
            len(keys) == 0
            or (cache["kind"] == "large" and (cache.get("empty_root", False) or cache.get("empty_leaf", False)))
        )
        last_round = int(case.get("fallback_round", 0)) if empty_visible else keys[-1]
        p = case["parent"]
        if p["kind"] == "qc":
            pred = int(p["qc_round"])
            basis = int(p["qc_round"])
        else:
            pred = int(p["tc_qc_round"]) if p["opt_qc_round"] is None else int(p["opt_qc_round"])
            basis = int(p["tc_round"])
        rnd = min(basis + 1, (1 << 64) - 1)
        clear_called = last_round != pred
        live = set() if clear_called else set(keys)
        sim_len = 0 if clear_called else reported_len
        replaced = rnd in live
        arc1_drops: list[str] = []
        arc2_drops: list[str] = []
        if replaced:
            if int(cache.get("existing_rc1", 2)) == 1:
                arc1_drops.append("old1_%d" % rnd)
            if int(cache.get("existing_rc2", 2)) == 1:
                arc2_drops.append("old2_%d" % rnd)
        else:
            live.add(rnd)
            sim_len += 1
        evicted: list[int] = []
        panicked = None
        while sim_len > CLIENT_BLOCK_CACHE_LIMIT:
            if case.get("force_pop_none", False) or not live:
                panicked = "unwrap_none_at_gossip_rpc_245"
                break
            k = min(live)
            live.remove(k)
            sim_len -= 1
            evicted.append(k)
            if k == rnd:
                arc1_drops.append("in1")
                arc2_drops.append("in2")
            else:
                if int(cache.get("existing_rc1", 2)) == 1:
                    arc1_drops.append("old1_%d" % k)
                if int(cache.get("existing_rc2", 2)) == 1:
                    arc2_drops.append("old2_%d" % k)
        return {
            "clear_called": clear_called,
            "inserted_round": rnd,
            "replaced_old": replaced,
            "evicted_keys": evicted,
            "final_keys": sorted(live),
            "final_len": sim_len,
            "arc1_slow_drops": arc1_drops,
            "arc2_slow_drops": arc2_drops,
            "lock_slow_called": bool(case.get("contended_lock", False)),
            "unlock_slow_called": bool(case.get("contended_unlock", False)) and panicked is None,
            "panicked": panicked,
        }

    if fn == "cold_quorum":
        path = "%s/hyperliquid_data/replay_deploy_cold_quorum/%d.json" % (case["home_dir"], int(case["height"]))
        mode = case["load_result"]
        base = {
            "cfg_once_called": bool(case.get("cfg_once", False)),
            "formatted_path": path,
            "greeting_called": False,
            "greeting_quorum_ok": False,
            "greeting_flag": None,
            "greeting_label": None,
            "panicked": None,
            "is_some": False,
            "header_hex": None,
            "arc_strong": None,
            "arc_weak": None,
            "arc_tag": None,
            "arc_prefix_hex": None,
            "arc_quorum_ok": False,
            "arc_suffix_hex": None,
            "arc_height": None,
        }
        if mode == "err":
            base["panicked"] = "unwrap_err_at_node_1013"
            return base
        if mode == "none":
            return base
        base["greeting_called"] = True
        base["greeting_quorum_ok"] = True
        base["greeting_flag"] = bool(case["flag"])
        base["greeting_label"] = "initial_nv_stream_greeting_src"
        if case.get("oom", False):
            base["panicked"] = "oom_0xb0"
            return base
        base["is_some"] = True
        base["header_hex"] = bytes((0x40 + i) for i in range(32)).hex()
        base["arc_strong"] = 1
        base["arc_weak"] = 1
        base["arc_tag"] = NICHE_TAG_1
        base["arc_prefix_hex"] = bytes((0xA0 + i) for i in range(24)).hex()
        base["arc_quorum_ok"] = True
        base["arc_suffix_hex"] = bytes((0xC0 + i) for i in range(32)).hex()
        base["arc_height"] = int(case["height"])
        return base

    raise AssertionError("unknown fn %r" % (fn,))


def emulate_case(image: x.Image, case: dict, patches: dict[int, int] | None = None, out_fill: int = 0xA5):
    fn = case["fn"]
    if fn == "firewall_lookup":
        return emulate_firewall_lookup(image, case, patches=patches, out_fill=out_fill)
    if fn == "firewall_alert":
        return emulate_firewall_alert(image, case, patches=patches, out_fill=out_fill)
    if fn == "gossip_retain":
        return emulate_gossip_retain(image, case, patches=patches, out_fill=out_fill)
    if fn == "cold_quorum":
        return emulate_cold_quorum(image, case, patches=patches, out_fill=out_fill)
    raise AssertionError("unknown fn %r" % (fn,))


def build_cases() -> list[dict]:
    cases: list[dict] = []

    def add(cid: str, fn: str, **kwargs) -> None:
        c = {"id": cid, "fn": fn}
        c.update(kwargs)
        cases.append(c)

    nat_std = [
        ["10.1.2.3", "198.51.100.10"],
        ["172.16.0.5", "198.51.100.20"],
        ["172.31.255.9", "198.51.100.21"],
        ["192.168.7.8", "198.51.100.30"],
    ]
    fw_rows_rich = [
        ["10.1.2.4", True],
        ["198.51.100.10", True],
        ["198.51.100.20", False],
        ["198.51.100.21", True],
        ["198.51.100.30", True],
        ["203.0.113.1", True],
        ["203.0.113.2", False],
    ]
    fw_rows_large14 = [["203.0.113.%d" % (10 + i), (i % 2 == 0)] for i in range(14)] + [
        ["198.51.100.10", True],
        ["198.51.100.20", False],
    ]

    # --- Group A: 0x4d56a00 (+ 0x57f6b50) FirewallIps::lookup_ip_disallowed ---
    add("fw_l01_small_direct_allowed", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 0}, nat=nat_std, ip="203.0.113.1")
    add("fw_l02_small_wrapped_direct_blocked", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6}, nat=nat_std, ip="203.0.113.2")
    add("fw_l03_small_public_miss", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6}, nat=nat_std, ip="198.51.100.99")
    add("fw_l04_small_nat_10_allowed_once", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6}, nat=nat_std, ip="10.1.2.3", nat_once=True)
    add("fw_l05_small_nat_172_16_blocked", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6}, nat=nat_std, ip="172.16.0.5")
    add("fw_l06_small_nat_172_31_allowed", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6}, nat=nat_std, ip="172.31.255.9")
    add("fw_l07_small_nat_192_168_allowed", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6}, nat=nat_std, ip="192.168.7.8")
    add("fw_l08_small_nat_172_15_not_private", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6},
        nat=[["172.15.0.1", "198.51.100.10"]], ip="172.15.0.1")
    add("fw_l09_small_nat_172_32_not_private", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6},
        nat=[["172.32.0.1", "198.51.100.10"]], ip="172.32.0.1")
    add("fw_l10_small_nat_192_169_not_private", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 6},
        nat=[["192.169.0.1", "198.51.100.10"]], ip="192.169.0.1")
    add("fw_l11_small_priv_unmapped_empty_nat_once", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 0}, nat=[], ip="10.9.9.9", nat_once=True)
    add("fw_l12_small_priv_direct_overrides_nat", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 0},
        nat=[["10.1.2.4", "198.51.100.20"]], ip="10.1.2.4")
    add("fw_l13_small_empty_map", "firewall_lookup",
        fw_map={"kind": "small", "rows": [], "cap": 0, "head": 0}, nat=nat_std, ip="10.1.2.3")
    add("fw_l14_large_empty_map_priv", "firewall_lookup",
        fw_map={"kind": "large", "rows": []}, nat=nat_std, ip="10.1.2.3")
    add("fw_l15_large_empty_map_unmapped_priv", "firewall_lookup",
        fw_map={"kind": "large", "rows": []}, nat=[], ip="10.1.2.3")
    add("fw_l16_large_h1_direct_allowed", "firewall_lookup",
        fw_map={"kind": "large", "rows": fw_rows_large14, "height": 1}, nat=nat_std, ip="203.0.113.18")
    add("fw_l17_large_h1_direct_blocked", "firewall_lookup",
        fw_map={"kind": "large", "rows": fw_rows_large14, "height": 1}, nat=nat_std, ip="203.0.113.19")
    add("fw_l18_large_h1_nat_allowed", "firewall_lookup",
        fw_map={"kind": "large", "rows": fw_rows_large14, "height": 1}, nat=nat_std, ip="10.1.2.3")
    add("fw_l19_large_h1_nat_blocked", "firewall_lookup",
        fw_map={"kind": "large", "rows": fw_rows_large14, "height": 1}, nat=nat_std, ip="172.16.0.5")
    add("fw_l20_large_h1_miss_unmapped_priv", "firewall_lookup",
        fw_map={"kind": "large", "rows": fw_rows_large14, "height": 1}, nat=nat_std, ip="10.255.255.255")
    add("fw_l21_large_h1_miss_public", "firewall_lookup",
        fw_map={"kind": "large", "rows": fw_rows_large14, "height": 1}, nat=nat_std, ip="198.51.100.250")
    add("fw_l22_small_bsearch_head_edge_gt_max", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 7}, nat=[], ip="255.255.255.254")
    add("fw_l23_small_bsearch_lt_min", "firewall_lookup",
        fw_map={"kind": "small", "rows": fw_rows_rich, "cap": 10, "head": 7}, nat=[], ip="1.0.0.1")
    add("fw_l24_small_empty_nonzero_cap", "firewall_lookup",
        fw_map={"kind": "small", "rows": [], "cap": 4, "head": 0}, nat=[], ip="203.0.113.1")

    # --- Group B: 0x4d56d10 Firewall Mismatch Alert Evaluation ---
    # AwsName skip mask {1=DummyTokyo, 2=DummyTokyo2, 16=Eb, 18=Ee} vs non-skipped boundaries {0, 3, 15, 17, 19, 33}.
    add("fw_a01_skip_dummy_tokyo_1", "firewall_alert",
        aws_name=1, fw_map={"kind": "small", "rows": []}, abci_map={"kind": "small", "ips": []}, nat=[], guard_allows=True)
    add("fw_a02_skip_dummy_tokyo2_2_once", "firewall_alert",
        aws_name=2, cfg_once=True, fw_map={"kind": "small", "rows": []}, abci_map={"kind": "small", "ips": []}, nat=[], guard_allows=True)
    add("fw_a03_skip_eb_16", "firewall_alert",
        aws_name=16, fw_map={"kind": "small", "rows": []}, abci_map={"kind": "small", "ips": []}, nat=[], guard_allows=True)
    add("fw_a04_skip_ee_18", "firewall_alert",
        aws_name=18, fw_map={"kind": "small", "rows": []}, abci_map={"kind": "small", "ips": []}, nat=[], guard_allows=True)
    add("fw_a05_nonskip_ec_0_exact_match", "firewall_alert",
        aws_name=0, fw_map={"kind": "small", "rows": [["203.0.113.1", True]], "cap": 4, "head": 0},
        abci_map={"kind": "small", "ips": ["203.0.113.1"], "cap": 4, "head": 0}, nat=[], guard_allows=True)
    add("fw_a06_nonskip_ed_17_once_threshold_6_no_alert", "firewall_alert",
        aws_name=17, cfg_once=True,
        fw_map={"kind": "small", "rows": [["203.0.113.%d" % i, True] for i in range(1, 7)], "cap": 8, "head": 5},
        abci_map={"kind": "small", "ips": [], "cap": 4, "head": 0}, nat=[], guard_allows=True)
    add("fw_a07_nonskip_solo_19_once_threshold_7_alerts", "firewall_alert",
        aws_name=19, cfg_once=True,
        fw_map={"kind": "small", "rows": [["203.0.113.%d" % i, True] for i in range(1, 8)], "cap": 10, "head": 6},
        abci_map={"kind": "small", "ips": [], "cap": 0, "head": 0}, nat=[], guard_allows=True)
    add("fw_a08_threshold_7_guard_blocks_alert", "firewall_alert",
        aws_name=33,
        fw_map={"kind": "small", "rows": [["203.0.113.%d" % i, True] for i in range(1, 8)], "cap": 10, "head": 0},
        abci_map={"kind": "small", "ips": ["203.0.113.100"], "cap": 4, "head": 3}, nat=[], guard_allows=False)
    add("fw_a09_retain_keeps_nat_allowed_triggers_alert", "firewall_alert",
        aws_name=3,
        fw_map={"kind": "small", "rows": [["198.51.100.10", True], ["203.0.113.2", False]], "cap": 6, "head": 4},
        abci_map={"kind": "small", "ips": ["10.1.2.3", "203.0.113.2", "203.0.113.99"], "cap": 6, "head": 4},
        nat=nat_std, guard_allows=True)
    add("fw_a10_retain_drops_missing_and_blocked_no_alert", "firewall_alert",
        aws_name=15,
        fw_map={"kind": "small", "rows": [["203.0.113.2", False]], "cap": 4, "head": 0},
        abci_map={"kind": "small", "ips": ["203.0.113.2", "203.0.113.99"], "cap": 4, "head": 2},
        nat=nat_std, guard_allows=True)
    add("fw_a11_large_both_empty", "firewall_alert",
        aws_name=35,
        fw_map={"kind": "large", "rows": []},
        abci_map={"kind": "large", "ips": []}, nat=[], guard_allows=True)
    add("fw_a12_large_both_nonempty_nat_alert", "firewall_alert",
        aws_name=35,
        fw_map={"kind": "large", "rows": fw_rows_large14, "height": 1},
        abci_map={"kind": "large", "ips": ["10.1.2.3", "172.16.0.5", "203.0.113.10", "203.0.113.99"]},
        nat=nat_std, guard_allows=True)
    add("fw_a13_small_empty_fw_and_wrapped_abci", "firewall_alert",
        aws_name=33,
        fw_map={"kind": "small", "rows": [], "cap": 4, "head": 0},
        abci_map={"kind": "small", "ips": ["203.0.113.1", "203.0.113.2"], "cap": 4, "head": 3},
        nat=[], guard_allows=True)

    # --- Group C: 0x5a5d5a0 GossipRpc::retain_client ---
    add("gr_01_small_empty_matches_fallback_qc", "gossip_retain",
        fallback_round=100,
        cache={"kind": "small", "keys": [], "cap": 4, "head": 0},
        parent={"kind": "qc", "qc_round": 100})
    add("gr_02_small_empty_mismatch_fallback_clears", "gossip_retain",
        fallback_round=99,
        cache={"kind": "small", "keys": [], "cap": 4, "head": 0},
        parent={"kind": "qc", "qc_round": 100})
    add("gr_03_small_unwrapped_contiguous_qc", "gossip_retain",
        cache={"kind": "small", "keys": [10, 11, 12], "cap": 8, "head": 0},
        parent={"kind": "qc", "qc_round": 12})
    add("gr_04_small_wrapped_contiguous_qc", "gossip_retain",
        cache={"kind": "small", "keys": [10, 11, 12, 13], "cap": 5, "head": 3},
        parent={"kind": "qc", "qc_round": 13})
    add("gr_05_small_discontinuity_qc_clears", "gossip_retain",
        cache={"kind": "small", "keys": [10, 11, 12], "cap": 8, "head": 0},
        parent={"kind": "qc", "qc_round": 50})
    add("gr_06_timeout_none_opt_qc_contiguous_advances_past_qc", "gossip_retain",
        cache={"kind": "small", "keys": [100, 101], "cap": 4, "head": 2},
        parent={"kind": "timeout", "tc_qc_round": 101, "tc_round": 105, "opt_qc_round": None})
    add("gr_07_timeout_some_opt_qc_contiguous_advances", "gossip_retain",
        cache={"kind": "small", "keys": [200, 204], "cap": 4, "head": 0},
        parent={"kind": "timeout", "tc_qc_round": 199, "tc_round": 210, "opt_qc_round": 204})
    add("gr_08_timeout_some_opt_qc_mismatch_clears", "gossip_retain",
        cache={"kind": "small", "keys": [200, 204], "cap": 4, "head": 0},
        parent={"kind": "timeout", "tc_qc_round": 204, "tc_round": 210, "opt_qc_round": 203})
    add("gr_09_qc_u64_max_saturates_replaces_rc2", "gossip_retain",
        cache={"kind": "small", "keys": [(1 << 64) - 1], "cap": 4, "head": 0, "existing_rc1": 2, "existing_rc2": 2},
        parent={"kind": "qc", "qc_round": (1 << 64) - 1})
    add("gr_10_timeout_u64_max_saturates_replaces_rc1_slow_drop", "gossip_retain",
        cache={"kind": "small", "keys": [(1 << 64) - 1], "cap": 4, "head": 0, "existing_rc1": 1, "existing_rc2": 1},
        parent={"kind": "timeout", "tc_qc_round": (1 << 64) - 1, "tc_round": (1 << 64) - 1, "opt_qc_round": None})
    add("gr_11_large_empty_root", "gossip_retain",
        fallback_round=5,
        cache={"kind": "large", "keys": [], "height": 0, "empty_root": True},
        parent={"kind": "qc", "qc_round": 5})
    add("gr_12_large_h0_empty_leaf", "gossip_retain",
        fallback_round=7,
        cache={"kind": "large", "keys": [], "height": 0, "empty_leaf": True},
        parent={"kind": "qc", "qc_round": 7})
    add("gr_13_large_h0_contiguous", "gossip_retain",
        cache={"kind": "large", "keys": [20, 21, 22], "height": 0},
        parent={"kind": "qc", "qc_round": 22})
    add("gr_14_large_h3_remainder_only", "gossip_retain",
        cache={"kind": "large", "keys": [30, 31], "height": 3},
        parent={"kind": "qc", "qc_round": 31})
    add("gr_15_large_h8_unrolled_exact_mult8", "gossip_retain",
        cache={"kind": "large", "keys": [40, 41], "height": 8},
        parent={"kind": "qc", "qc_round": 41})
    add("gr_16_large_h9_remainder_and_unrolled", "gossip_retain",
        cache={"kind": "large", "keys": [50, 51], "height": 9},
        parent={"kind": "qc", "qc_round": 51})
    add("gr_17_evict_at_150000_no_evict", "gossip_retain",
        cache={"kind": "large", "keys": [1, 2, 3], "height": 0, "reported_len": 149_999},
        parent={"kind": "qc", "qc_round": 3})
    add("gr_18_evict_one_at_150001_rc1_slow_drop", "gossip_retain",
        cache={"kind": "large", "keys": [1, 2, 3], "height": 0, "reported_len": 150_000,
               "existing_rc1": 1, "existing_rc2": 1},
        parent={"kind": "qc", "qc_round": 3})
    add("gr_19_evict_two_loop_at_150002_rc2_fast_drop", "gossip_retain",
        cache={"kind": "large", "keys": [1, 2, 3], "height": 0, "reported_len": 150_001,
               "existing_rc1": 2, "existing_rc2": 2},
        parent={"kind": "qc", "qc_round": 3})
    add("gr_20_evict_pop_none_panics", "gossip_retain",
        cache={"kind": "large", "keys": [1, 2, 3], "height": 0, "reported_len": 150_000},
        parent={"kind": "qc", "qc_round": 3}, force_pop_none=True)
    add("gr_21_contended_lock_and_unlock_slow_paths", "gossip_retain",
        cache={"kind": "small", "keys": [8, 9], "cap": 4, "head": 0},
        parent={"kind": "qc", "qc_round": 9}, contended_lock=True, contended_unlock=True)

    # --- Group D: 0x5a6d760 (+ 0x59dbfb0 + 0x1689420) Cold Quorum Load ---
    add("cq_01_none_small_height_0", "cold_quorum",
        home_dir="/home/hl", flag=False, height=0, load_result="none")
    add("cq_02_none_height_9_once_zero_cap", "cold_quorum",
        home_dir="/srv/node", flag=True, height=9, load_result="none", cfg_once=True, zero_cap_path=True)
    add("cq_03_some_flag_false_height_42", "cold_quorum",
        home_dir="/home/hl", flag=False, height=42, load_result="some")
    add("cq_04_some_flag_true_height_999", "cold_quorum",
        home_dir="/var/lib/hl", flag=True, height=999, load_result="some")
    add("cq_05_some_height_1000_four_digit_loop", "cold_quorum",
        home_dir="/hl", flag=True, height=1000, load_result="some")
    add("cq_06_some_height_1234567890_multi_chunk", "cold_quorum",
        home_dir="/data/mainnet", flag=False, height=1_234_567_890, load_result="some")
    add("cq_07_some_height_u64_max_empty_home", "cold_quorum",
        home_dir="", flag=True, height=(1 << 64) - 1, load_result="some")
    add("cq_08_err_panics_unwrap", "cold_quorum",
        home_dir="/home/hl", flag=False, height=777, load_result="err")
    add("cq_09_some_oom_panics_handle_alloc_error", "cold_quorum",
        home_dir="/home/hl", flag=True, height=888, load_result="some", oom=True)

    return cases


def verify_readelf_fdes() -> None:
    readelf = shutil.which("readelf")
    require(readelf is not None, "GNU readelf not found on PATH (prepend /opt/homebrew/opt/binutils/bin on macOS)")
    ver = subprocess.check_output([readelf, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU readelf" in ver, "expected GNU readelf on PATH, got: %s" % ver.splitlines()[0])
    out = subprocess.check_output([readelf, "-wf", str(x.BINARY)], text=True, stderr=subprocess.DEVNULL)
    found: dict[int, tuple[int, int]] = {}
    pat = re.compile(r"pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)")
    all_fdes = {**EXACT_FDES, **STATIC_HELPER_FDES}
    wanted = set(all_fdes.keys())
    for line in out.splitlines():
        if "FDE " not in line or "pc=" not in line:
            continue
        m = pat.search(line)
        if m:
            s = int(m.group(1), 16)
            if s in wanted:
                found[s] = (s, int(m.group(2), 16))
    for entry, (start, end, name) in all_fdes.items():
        require(found.get(entry) == (start, end),
                "GNU readelf FDE mismatch for %s (%#x): got %r expected (%#x, %#x)"
                % (name, entry, found.get(entry), start, end))


def verify_static(image: x.Image) -> tuple[dict[int, int], int]:
    # 1. Exact .eh_frame FDE bounds via both x86_115 and GNU readelf, plus linear decode.
    insn_counts: dict[int, int] = {}
    for entry, (start, end, name) in EXACT_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        insn_counts[entry] = len(x.decode_range(image, start, end))
    for entry, (start, end, name) in STATIC_HELPER_FDES.items():
        got = image.exact_fde(entry)
        require(got == (start, end), "helper FDE mismatch for %s (%#x): got %r" % (name, entry, got))
        x.decode_range(image, start, end)
    verify_readelf_fdes()

    # 2. Pinned RELATIVE slots, GLOB_DAT memcpy relocation, and Location records.
    rel = image.relative()
    for slot, dest in RELATIVE_SLOTS.items():
        require(rel.get(slot) == dest, "RELATIVE slot %#x: expected %#x, got %r" % (slot, dest, rel.get(slot)))
    require(SLOT_FMT_PAD_INTEGRAL in rel, "expected RELATIVE slot at %#x (pad_integral)" % SLOT_FMT_PAD_INTEGRAL)
    memcpy_relocs = [(s, k, a, sym) for s, k, a, sym in image.relocations() if s == SLOT_MEMCPY]
    require(len(memcpy_relocs) == 1 and memcpy_relocs[0][1] == 6,
            "expected R_X86_64_GLOB_DAT at memcpy slot %#x, got %r" % (SLOT_MEMCPY, memcpy_relocs))
    for loc_va, expected_loc in PINNED_LOCATIONS.items():
        got_loc = image.location(loc_va, rel)
        require(got_loc == expected_loc, "Location %#x mismatch: got %r expected %r" % (loc_va, got_loc, expected_loc))

    # 3. Pinned .rodata bytes.
    for va, expected_raw in PINNED_RODATA_BYTES.items():
        got_raw = raw_bytes(image, va, len(expected_raw))
        require(got_raw == expected_raw, "rodata bytes %#x mismatch: got %r" % (va, got_raw))

    # 4. Verify GNU objdump for every .text ELF mutant AND helper predicate anchor.
    objdump = shutil.which("objdump")
    require(objdump is not None, "GNU objdump not found on PATH (prepend /opt/homebrew/opt/binutils/bin on macOS)")
    od_ver = subprocess.check_output([objdump, "--version"], text=True, stderr=subprocess.STDOUT)
    require("GNU objdump" in od_ver, "expected GNU objdump on PATH, got: %s" % od_ver.splitlines()[0])

    def verify_objdump_anchor(anchor_va: int, expected_hex: str, desc: str) -> None:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, anchor_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "raw bytes mismatch at %#x (%s): got %s" % (anchor_va, desc, got_bytes.hex()))
        out = subprocess.check_output(
            [
                objdump, "-d", "-Mintel", "--insn-width=16",
                "--start-address=%#x" % anchor_va,
                "--stop-address=%#x" % (anchor_va + len(expected_bytes)),
                str(x.BINARY),
            ],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        prefix = "%x:" % anchor_va
        matched = [line for line in out.splitlines() if line.strip().startswith(prefix)]
        require(len(matched) == 1, "GNU objdump did not anchor instruction at %#x (%s)" % (anchor_va, desc))
        hex_tokens = " ".join("%02x" % b for b in expected_bytes)
        require(hex_tokens in matched[0], "GNU objdump bytes mismatch at %#x: %s" % (anchor_va, matched[0]))

    for anchor_va, expected_hex, desc in HELPER_OPCODE_ANCHORS:
        verify_objdump_anchor(anchor_va, expected_hex, desc)

    objdump_verified = 0
    for kind, patch_va, old_b, new_b, anchor_va, expected_hex, desc in ELF_MUTANTS:
        expected_bytes = bytes.fromhex(expected_hex)
        got_bytes = raw_bytes(image, anchor_va, len(expected_bytes))
        require(got_bytes == expected_bytes,
                "ELF mutant bytes mismatch at %#x (%s): got %s" % (anchor_va, desc, got_bytes.hex()))
        require(image.blob[image.offset(patch_va)] == old_b,
                "ELF mutant patch byte mismatch at %#x (%s)" % (patch_va, desc))
        require(old_b != new_b, "ELF mutant is a no-op at %#x" % patch_va)
        if kind == "text":
            verify_objdump_anchor(anchor_va, expected_hex, desc)
            objdump_verified += 1

    return insn_counts, objdump_verified


def run_rust_mutants() -> list[str]:
    """Run all isolated Rust mutants in a temp copy (never mutating the worktree)."""
    with tempfile.TemporaryDirectory(prefix="re012-i3927-fgq-mut-") as tmpdir:
        tmp = pathlib.Path(tmpdir)
        tmp_src = tmp / "src"
        tmp_src.mkdir()
        for entry in sorted((ROOT / "src").iterdir()):
            if entry.name == "node-runtime":
                continue
            (tmp_src / entry.name).symlink_to(entry)
        dst_rt = tmp_src / "node-runtime"
        shutil.copytree(
            ROOT / "src" / "node-runtime",
            dst_rt,
            ignore=shutil.ignore_patterns("target"),
        )
        (tmp / "research").symlink_to(ROOT / "research")
        target_dir = tmp / "target"
        manifest = dst_rt / "Cargo.toml"

        def run_cargo() -> tuple[int, str]:
            proc = subprocess.run(
                [
                    "cargo", "test",
                    "--manifest-path", str(manifest),
                    "--offline", "--locked",
                    "--target-dir", str(target_dir),
                    "--test", "firewall_gossip_quorum_emulation_115",
                ],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            return proc.returncode, proc.stdout

        base_rc, base_out = run_cargo()
        require(base_rc == 0 and "test result: ok." in base_out,
                "isolated Rust baseline failed (rc=%d):\n%s" % (base_rc, base_out))

        killed: list[str] = []
        for rel_path, name, target, replacement in RUST_MUTANTS:
            rs_path = dst_rt / rel_path
            orig = rs_path.read_text(encoding="utf-8")
            count = orig.count(target)
            require(count == 1, "Rust mutant %s target matched %d times in %s" % (name, count, rel_path))
            require(target != replacement, "Rust mutant %s is a no-op" % name)
            rs_path.write_text(orig.replace(target, replacement, 1), encoding="utf-8")
            try:
                rc, out = run_cargo()
            finally:
                rs_path.write_text(orig, encoding="utf-8")
            require(rc == 101 and "test result: FAILED." in out,
                    "Rust mutant %s survived or failed to compile (rc=%d):\n%s" % (name, rc, out))
            killed.append(name)

        return killed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Verify vectors, model, ELF and Rust mutants (default)")
    mode.add_argument("--write", action="store_true", help="Write vectors.jsonl then verify everything")
    args = parser.parse_args()

    image = x.load_image(x.BINARY, SHA256)
    insn_counts, objdump_verified = verify_static(image)
    text_mutant_total = sum(1 for row in ELF_MUTANTS if row[0] == "text")

    cases = build_cases()
    results: list[dict] = []
    seen_all: set[int] = set()
    total_steps = 0
    for case in cases:
        actual, seen, steps = emulate_case(image, case)
        expected = model_case(case)
        require(actual == expected, "model mismatch on %s:\n  actual:   %r\n  expected: %r"
                % (case["id"], actual, expected))
        seen_all |= seen
        total_steps += steps
        results.append({"case": case, "expected": actual})

    # Exact reachable non-pad / non-unwind instruction completeness across all 7 native FDEs.
    # Unvisited sets contain ONLY alignment NOPs, noreturn ud2 guards, and unwind landing pads:
    #   - 0x4d56d10: 0x4d5703b (5B alignment nop) + >= 0x4d5719e (unwind landing pads)
    #   - 0x4d56a00: alignment nops (0x4d56a67, 0x4d56ace, 0x4d56b1f, 0x4d56bd1)
    #   - 0x57f6b50: alignment nops + unreachable head==cap guard if any (checked strictly below)
    #   - 0x5a5d5a0: alignment nops (0x5a5d621, 0x5a5d657, 0x5a5d814) + 0x5a5d8b5 (ud2) + >= 0x5a5d8e1 (unwind)
    #   - 0x5a6d760: 0x5a6da90 (dead jmp after noreturn unwrap_failed), 0x5a6daaa (ud2), >= 0x5a6daac (unwind)
    #   - 0x59dbfb0: 100% (0 unvisited)
    #   - 0x1689420: alignment nop (0x1689451)
    reachable_summary: list[tuple[int, str, int, int, int]] = []
    for entry_va, unwind_bound, extra_dead in (
        (FN_FIREWALL_ALERT, 0x4D5719E, set()),
        (FN_FIREWALL_LOOKUP, 0x4D56D0D, set()),
        # 0x57f6cc3 is unreachable for valid VecDeque invariants (head < cap && len > 0 => front_len > 0).
        (FN_FIREWALL_BSEARCH, 0x57F6CC5, {0x57F6CC3}),
        # 0x5a5d8a1 is mathematically unreachable: reached only when rdx!=0 && (rdx&7)==0 && rdx<8.
        (FN_GOSSIP_RETAIN, 0x5A5D8E1, {0x5A5D8A1, 0x5A5D8B5}),
        (FN_COLD_QUORUM, 0x5A6DAAC, {0x5A6DA90, 0x5A6DAAA}),
        (FN_STR_FMT, 0x59DBFC4, set()),
        (FN_U64_FMT, 0x168952A, set()),
    ):
        s_va, e_va, fname = EXACT_FDES[entry_va]
        insns = x.decode_range(image, s_va, e_va)
        reachable = [r.va for r in insns if r.va < unwind_bound and r.op != "nop" and r.va not in extra_dead]
        unvisited = [va for va in reachable if va not in seen_all]
        require(not unvisited, "unvisited reachable insns in %s (%#x): %s"
                % (fname, entry_va, [hex(v) for v in unvisited]))
        hit_total = sum(1 for r in insns if r.va in seen_all)
        reachable_summary.append((entry_va, fname, len(reachable), hit_total, insn_counts[entry_va]))

    # Caller-buffer poison independence across all vectors (0x00 and 0xCC vs 0xA5).
    for poison_byte in (0x00, 0xCC):
        for row in results:
            got, _, _ = emulate_case(image, row["case"], out_fill=poison_byte)
            require(got == row["expected"],
                    "poison 0x%02x changed result on %s" % (poison_byte, row["case"]["id"]))

    # Write / verify vectors.jsonl.
    jsonl_lines = [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in results]
    jsonl_bytes = ("\n".join(jsonl_lines) + "\n").encode("utf-8")
    vectors_path = HERE / "vectors.jsonl"
    if args.write:
        vectors_path.write_bytes(jsonl_bytes)
    require(vectors_path.is_file(), "missing vectors.jsonl (run with --write first)")
    require(vectors_path.read_bytes() == jsonl_bytes, "vectors.jsonl differs from fresh #115 emulation")
    vectors_sha = hashlib.sha256(jsonl_bytes).hexdigest()

    # Surgical ELF mutants: 100% KILLED PURELY SEMANTICALLY (ZERO unmapped-memory fault catches!).
    elf_killed: list[tuple[int, str, str]] = []
    for _kind, patch_va, _old_b, new_b, _anchor_va, _hex, desc in ELF_MUTANTS:
        patch = {patch_va: new_b}
        killed_by = None
        for row in results:
            case = row["case"]
            got, _, _ = emulate_case(image, case, patches=patch)
            if got != row["expected"]:
                killed_by = case["id"]
                break
        require(killed_by is not None, "ELF mutant survived at %#x (%s)" % (patch_va, desc))
        elf_killed.append((patch_va, desc, killed_by))

    rust_killed = run_rust_mutants()

    # Deterministic report.
    by_fn: dict[str, int] = {}
    for r in results:
        fn = r["case"]["fn"]
        by_fn[fn] = by_fn.get(fn, 0) + 1
    print("target: artifacts/node/115/hl-node sha256=%s" % SHA256)
    print("exact_fdes: %d/%d verified (x86_115 + GNU readelf; +%d static helper FDEs)"
          % (len(EXACT_FDES), len(EXACT_FDES), len(STATIC_HELPER_FDES)))
    print("relative_slots: %d/%d verified (+pad_integral); glob_dat: 1/1 (0x64df508 memcpy); locations: %d/%d; rodata_bytes: %d/%d; helper_anchors: %d/%d"
          % (len(RELATIVE_SLOTS), len(RELATIVE_SLOTS), len(PINNED_LOCATIONS), len(PINNED_LOCATIONS),
             len(PINNED_RODATA_BYTES), len(PINNED_RODATA_BYTES),
             len(HELPER_OPCODE_ANCHORS), len(HELPER_OPCODE_ANCHORS)))
    print("vectors: %d (firewall_lookup=%d, firewall_alert=%d, gossip_retain=%d, cold_quorum=%d), total_steps=%d, sha256=%s"
          % (len(results), by_fn["firewall_lookup"], by_fn["firewall_alert"],
             by_fn["gossip_retain"], by_fn["cold_quorum"], total_steps, vectors_sha))
    print("out_poison_independence: %d/%d vectors identical across 0xA5/0x00/0xCC" % (len(results), len(results)))
    for entry_va, fname, reach_n, hit_n, total_n in reachable_summary:
        s_va, e_va, _ = EXACT_FDES[entry_va]
        print("coverage: %#x %s %d/%d reachable (%d/%d total insns, %d B)"
              % (entry_va, fname, reach_n, reach_n, hit_n, total_n, e_va - s_va))
    print("elf_mutants: %d/%d KILLED (purely_semantic=true, objdump_verified=%d/%d)"
          % (len(elf_killed), len(ELF_MUTANTS), objdump_verified, text_mutant_total))
    for patch_va, desc, killed_by in elf_killed:
        print("  elf_mutant %#x KILLED by %s (%s)" % (patch_va, killed_by, desc))
    print("rust_mutants: %d/%d KILLED (rc=101, test result: FAILED.)"
          % (len(rust_killed), len(RUST_MUTANTS)))
    for name in rust_killed:
        print("  rust_mutant %s KILLED" % name)
    print("STATUS: PASS")


if __name__ == "__main__":
    main()
