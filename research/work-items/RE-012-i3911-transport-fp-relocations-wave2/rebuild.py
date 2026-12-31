#!/usr/bin/env python3
"""Zero-peeking independent relocation placement for 27 aligned first-party transport FDEs (Wave 2).

Issue: #3911 (component: transport)
Target: artifacts/node/115/hl-node (SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301)

Strictly disjoint from Batch 2 (RE-012-i3911-transport-fp-relocations):
- 20 windows fully placed -> 100% raw byte equality (relocations: null)
- 7 windows partially placed -> all independently anchored relocations placed, ambiguous/TLS/unmatched
  call relocations honestly retained in comparison.json
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PACKET_REL = "research/work-items/RE-012-i3911-transport-fp-relocations-wave2"

# Each spec is (window_id, family, rule_map, open_offsets_set)
# Every rule resolves dest independently WITHOUT inspecting target .text of any window in this batch.
SPECS: list[tuple[str, str, dict[int, tuple], set[int]]] = [
    # --- 20 windows -> 100% raw-equal (relocations: null) ---
    (
        "node115-fp-gossip-greeting-2c7bc50",
        "gossip_greeting_debug",
        {14: ("ro_unique", b"LivedatacboeBin8Ext8")},
        set(),
    ),
    (
        "node115-fp-dbg-w2-transport-2674690",
        "node_ip_serde",
        {
            24: ("ip_relro_slice", 0),
            38: ("matched_id", "node115-rmp-json-w13-17fbba0"),
        },
        set(),
    ),
    (
        "node115-fp-dbg-w2-transport-41fd130",
        "node_ip_serde",
        {
            24: ("ip_relro_slice", 1),
            38: ("matched_id", "node115-rmp-json-w13-2f7fef0"),
        },
        set(),
    ),
    (
        "node115-fp-dbg-w2-transport-59fc350",
        "node_ip_serde",
        {
            24: ("ip_relro_slice", 2),
            38: ("matched_id", "node115-rmp-json-w13-47d2d80"),
        },
        set(),
    ),
    (
        "node115-fp-gossip-greeting-2b415d0",
        "gossip_greeting_debug",
        {
            20: ("ro_cgu_off", b"DefaultSplitClientBlocks", 0, 7),
            27: ("ro_cgu_off", b"DefaultSplitClientBlocks", 0, 0),
        },
        set(),
    ),
    (
        "node115-fp-lock-profiles-4770c30",
        "lock_profiles",
        {
            10: ("ro_unique", b"writentotalmaxprofiled_r"),
            17: ("ro_unique", b"read\\011\\012"),
            55: ("matched_id", "node115-lock-profiles-47735c0"),
            74: ("ro_unique", b"\xc0\x00$min > max"),
            85: ("rel_slot_for_id", "node115-std-1680500"),
        },
        set(),
    ),
    (
        "node115-fp-rateconfig-50dd4f0",
        "rateconfig",
        {
            18: ("matched_id", "node115-ip-config-4fcd700"),
            40: ("rel_slot_for_id", "node115-thinlto-5ca84b0"),
            52: ("ro_unique", b"\x10read_to_string: \xc0\x02: \xc0\x00"),
            62: ("matched_id", "node115-ip-config-5101070"),
            75: ("matched_id", "node115-w20-unattributed-b-50f0580"),
            97: ("matched_id", "node115-w20-unattributed-b-50f0580"),
            105: ("plt", "_Unwind_Resume"),
            111: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        set(),
    ),
    (
        "node115-fp-wst-w1-transport-26a7660",
        "node_ip_serde",
        {
            30: ("matched_id", "node115-w20-rmp-serde-a-25e7670"),
            47: ("ip_ro_str", 0),
            60: ("matched_id", "node115-w20-rmp-serde-a-25e8750"),
            80: ("matched_id", "node115-w3-thinlto-vendored-crates-25bd680"),
        },
        set(),
    ),
    (
        "node115-fp-dbg-w2-transport-26745e0",
        "node_ip_serde",
        {
            46: ("rel_slot_for_id", "node115-thinlto-141ca00"),
            63: ("ip_relro_slice", 0),
            82: ("matched_id", "node115-rmp-json-w13-17fbba0"),
            124: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            158: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            166: ("plt", "_Unwind_Resume"),
        },
        set(),
    ),
    (
        "node115-fp-dbg-w2-transport-41fd080",
        "node_ip_serde",
        {
            46: ("rel_slot_for_id", "node115-thinlto-141ca00"),
            63: ("ip_relro_slice", 1),
            82: ("matched_id", "node115-rmp-json-w13-2f7fef0"),
            124: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            158: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            166: ("plt", "_Unwind_Resume"),
        },
        set(),
    ),
    (
        "node115-fp-dbg-w2-transport-59fc2a0",
        "node_ip_serde",
        {
            46: ("rel_slot_for_id", "node115-thinlto-141ca00"),
            63: ("ip_relro_slice", 2),
            82: ("matched_id", "node115-rmp-json-w13-47d2d80"),
            124: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            158: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            166: ("plt", "_Unwind_Resume"),
        },
        set(),
    ),
    (
        "node115-fp-rateconfig-50dd610",
        "rateconfig",
        {
            19: ("matched_id", "node115-ip-config-4fcd700"),
            39: ("rel_slot_for_id", "node115-vendor-5c54b60"),
            51: ("ro_unique", b"\x16serde_json::from_str: \xc0"),
            61: ("matched_id", "node115-ip-config-5101070"),
            103: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            114: ("matched_id", "node115-w20-unattributed-b-50f0580"),
            130: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            160: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            168: ("plt", "_Unwind_Resume"),
            180: ("matched_id", "node115-ip-config-50f06e0"),
            188: ("plt", "_Unwind_Resume"),
            194: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        set(),
    ),
    (
        "node115-fp-w8-transport-2b40880",
        "gossip_greeting_debug",
        {
            40: ("ro_cgu_off", b"TcpGreetingsend_abcibroadcast_group", 0, 0),
            68: ("ro_cgu_off", b"TcpGreetingsend_abcibroadcast_group", 0, 11),
            75: ("vtable_for_id", "node115-rsc-2a5e1a0", 1, 1, 0),
            82: ("rel_slot_for_id", "node115-libcore-parent"),
            106: ("ro_cgu_off", b"TcpGreetingsend_abcibroadcast_group", 0, 20),
            113: ("vtable_for_id", "node115-fp-gossip-greeting-2b415d0", 1, 1, 0),
            134: ("ro_cgu_off", b"TcpGreetingsend_abcibroadcast_group", 0, 35),
            141: ("vtable_for_id", "node115-fp-gossip-greeting-2c7bc50", 8, 8, 0),
            206: ("ro_unique", b" }assertion failed: digi"),
            227: ("ro_unique", b"})]attempted to finish a"),
        },
        set(),
    ),
    (
        "node115-fp-w7-transport-5aac6a0",
        "gossip_bincode",
        {
            19: ("matched_id", "node115-fp-w6-serialization-5821150"),
            135: ("matched_id", "node115-fp-w6-serialization-5821250"),
            159: ("matched_id", "node115-fp-w6-serialization-5821250"),
            203: ("ro_unique", b"GossipRpcRequestexpand"),
            222: ("ro_unique", b"\x00" * 12 + struct.pack("<I", 2) + b"\x00\x08\xef\xff"),
        },
        set(),
    ),
    (
        "node115-fp-ser2-transport-53caf10",
        "transport_serde",
        {
            58: ("ro_unique_off", b"signed_actionsbroadcaster", 0),
            76: ("matched_id", "node115-re008-bundle-5090810"),
            103: ("ro_unique_off", b"signed_actionsbroadcaster", 14),
            118: ("matched_id", "node115-re008-bundle-506d150"),
            141: ("ro_unique_off", b"signed_actionsbroadcaster", 25),
            159: ("matched_id", "node115-re008-bundle-5079ee0"),
            240: ("rel_slot_for_id", "node115-thinlto-5c54800"),
            280: ("matched_id", "node115-coll-w12-5963a10"),
            316: ("matched_id", "node115-coll-w12-5963a10"),
        },
        set(),
    ),
    (
        "node115-fp-ser3-transport-4771750",
        "transport_serde",
        {
            58: ("ro_unique_off", b"ntotalmaxprofiled_rw_lock", 0),
            76: ("matched_id", "node115-w20-serde-json-b-4777ad0"),
            103: ("ro_unique_off", b"ntotalmaxprofiled_rw_lock", 1),
            118: ("matched_id", "node115-w20-serde-json-b-47781a0"),
            141: ("ro_unique_off", b"ntotalmaxprofiled_rw_lock", 6),
            159: ("matched_id", "node115-w20-serde-json-b-47781a0"),
            240: ("rel_slot_for_id", "node115-thinlto-5c54800"),
            280: ("matched_id", "node115-coll-w12-4787e90"),
            316: ("matched_id", "node115-coll-w12-4787e90"),
        },
        set(),
    ),
    (
        "node115-fp-w7-transport-2e464f0",
        "gossip_bincode",
        {
            19: ("matched_id", "node115-fp-w6-serialization-2cd79c0"),
            44: ("blind_jt", 7, 5, 0),
            167: ("ro_cgu_off", b"ClientBlocksErrorGossipR", 0, 0),
            186: ("ro_unique", b"\x00" * 12 + struct.pack("<I", 6) + b"EvmForFr"),
            206: ("matched_id", "node115-fp-w6-serialization-2cd7ac0"),
            234: ("matched_id", "node115-fp-w6-serialization-2cd7ac0"),
            272: ("matched_id", "node115-fp-w6-serialization-2cd7ac0"),
            296: ("matched_id", "node115-fp-w6-serialization-2cd7ac0"),
            330: ("matched_id", "node115-fp-w6-serialization-2cd7ac0"),
            354: ("matched_id", "node115-fp-w6-serialization-2cd7ac0"),
        },
        set(),
    ),
    (
        "node115-fp-i3911-rwlock-record-delay-4771f70",
        "rw_lock",
        {
            45: ("matched_id", "node115-i3911-rwlock-readsite-rustc-entry-476f260"),
            410: ("cst8_f64", float(2**64)),
            501: ("rel_slot_lock_slow",),
            527: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            610: ("plt", "_Unwind_Resume"),
            621: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            629: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        set(),
    ),
    (
        "node115-fp-tcp-4785a10",
        "tcp_stats_registry",
        {
            24: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, -8, 4),
            38: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 56, 52),
            58: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            94: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 8, 4),
            104: ("matched_id", "node115-tcp-keys-476f010"),
            184: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            240: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            291: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            473: ("ro_unique_add", b"\x00" * 9 + b"\xff" * 8 + b"fallback", -5),
            566: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            594: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, -16, -4),
            616: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, -8, 4),
            623: ("vtable_for_id", "node115-tcp-keys-4783390", 8, 8, 0),
            630: ("loc_before_vtable", "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs:219:20", "node115-tcp-keys-4783390"),
            652: ("rel_slot_for_id", "node115-std-5c87d50"),
            661: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 56, 52),
            676: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            698: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 56, 52),
            705: ("vtable_for_id", "node115-tcp-keys-47831e0", 8, 8, 0),
            712: ("loc_before_vtable", "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs:219:20", "node115-tcp-keys-4783390"),
            734: ("rel_slot_for_id", "node115-std-5c87d50"),
            749: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            762: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            776: ("rel_slot_lock_slow",),
            791: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            799: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            820: ("rel_slot_for_id", "node115-reserve-failure-141e251"),
            838: ("rel_slot_for_id", "node115-reserve-failure-141e251"),
            891: ("rel_slot_for_id", "node115-reserve-failure-141e251"),
            934: ("rel_slot_for_id", "node115-tracing-log-5cff6a0"),
            961: ("rel_slot_for_id", "node115-tracing-log-5cff6a0"),
            969: ("rel_slot_for_id", "node115-std-1680cab"),
            984: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            994: ("plt", "_Unwind_Resume"),
            1001: ("rel_slot_idx_off", "node115-tcp-47834c0", -1, 0, -4),
            1009: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            1017: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        set(),
    ),
    (
        "node115-fp-tcp-4781450",
        "tcp_stats_registry",
        {
            19: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 72, 4),
            33: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 56, 52),
            55: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            91: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 8, 4),
            101: ("matched_id", "node115-tcp-keys-476f130"),
            176: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            227: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            287: ("matched_id", "node115-std-5c842e0"),
            303: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            481: ("ro_unique_add", b"\x00" * 9 + b"\xff" * 8 + b"fallback", -5),
            557: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            588: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 64, -4),
            610: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 72, 4),
            617: ("vtable_for_id", "node115-tcp-keys-47808f0", 8, 8, 0),
            624: ("loc_before_vtable", "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs:219:20", "node115-tcp-keys-47808f0"),
            654: ("rel_slot_for_id", "node115-std-5c87d50"),
            668: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 56, 52),
            683: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            705: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 56, 52),
            712: ("vtable_for_id", "node115-tcp-keys-4780840", 8, 8, 0),
            719: ("loc_before_vtable", "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs:219:20", "node115-tcp-keys-47808f0"),
            749: ("rel_slot_for_id", "node115-std-5c87d50"),
            771: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            784: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            803: ("rel_slot_lock_slow",),
            823: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            831: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            852: ("rel_slot_for_id", "node115-reserve-failure-141e251"),
            870: ("rel_slot_for_id", "node115-reserve-failure-141e251"),
            928: ("rel_slot_for_id", "node115-reserve-failure-141e251"),
            976: ("rel_slot_for_id", "node115-tracing-log-5cff6a0"),
            998: ("rel_slot_for_id", "node115-tracing-log-5cff6a0"),
            1006: ("rel_slot_for_id", "node115-std-1680cab"),
            1021: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            1031: ("plt", "_Unwind_Resume"),
            1038: ("rel_slot_idx_off", "node115-tcp-4780920", 0, 0, -4),
            1046: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            1054: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        set(),
    ),
    # --- 7 partial upgrades (ambiguous/TLS/unmatched-callee sites honestly retained masked) ---
    (
        "node115-fp-tcp-client-5ab3b90",
        "tcp_client_connect",
        {
            40: ("blind_jt", 17, 4, 0),
            122: ("blind_jt_add", 17, 4, 16, 12),
            308: ("ro_cgu_off", b"could not resolve to any", 0, 0),
            324: ("rel_slot_for_id", "node115-thinlto-5c700a0"),
            363: ("blind_jt_add", 17, 4, 36, 32),
            400: ("blind_jt_add", 17, 4, 52, 48),
            439: ("ro_cgu_off", b"`Ready` polled after completion", -1, 0),
            446: ("loc_cgu", "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/core/src/future/ready.rs:23:35", "max"),
            457: ("rel_slot_for_id", "node115-std-1680bd0"),
            469: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:33:60", "max"),
            475: ("rel_slot_for_id", "node115-std-1681e80"),
            482: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:33:60", "max"),
            488: ("rel_slot_for_id", "node115-float-core-1681e60"),
            495: ("loc_cgu", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:118:82", "max"),
            501: ("rel_slot_for_id", "node115-float-core-1681e60"),
            513: ("loc_cgu", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:118:82", "max"),
            519: ("rel_slot_for_id", "node115-std-1681e80"),
            531: ("loc_cgu", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:139:74", "max"),
            537: ("rel_slot_for_id", "node115-std-1681e80"),
            549: ("loc_cgu", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:139:74", "max"),
            555: ("rel_slot_for_id", "node115-float-core-1681e60"),
            567: ("loc_cgu", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:144:92", "max"),
            573: ("rel_slot_for_id", "node115-std-1681e80"),
            582: ("loc_cgu", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:144:92", "max"),
            588: ("rel_slot_for_id", "node115-float-core-1681e60"),
            628: ("matched_id", "node115-tcp-client-5a5be00"),
            661: ("matched_id", "node115-w20-unattributed-b-5a4b8f0"),
            674: ("matched_id", "node115-tcp-client-5a41f10"),
            689: ("plt", "_Unwind_Resume"),
            697: ("rel_slot_for_id", "node115-std-1680cab"),
            748: ("matched_id", "node115-w20-unattributed-b-5a4b8f0"),
            905: ("rel_slot_for_id", "node115-vendor-475b2e0"),
            954: ("loc_unique", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:164:18"),
            960: ("rel_slot_for_id", "node115-rust-tls-rt-vendored-crates-5cf2b50"),
            977: ("loc_unique", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/net/tcp/stream.rs:164:18"),
            997: ("matched_id", "node115-rust-vendor-w6-vendored-crates-5cf24b0"),
            1023: ("glob_dat", "close"),
            1095: ("rel_slot_for_id", "node115-rust-tls-rt-vendored-crates-5cf22f0"),
            1176: ("glob_dat", "getsockopt"),
            1244: ("glob_dat", "__errno_location"),
            1262: ("matched_id", "node115-rust-vendor-w6-vendored-crates-4ee5320"),
            1279: ("glob_dat", "close"),
            1287: ("matched_id", "node115-tcp-client-5a518e0"),
            1322: ("matched_id", "node115-tcp-client-5a5be00"),
            1378: ("matched_id", "node115-w20-unattributed-b-5a4b8f0"),
            1414: ("matched_id", "node115-tcp-client-5a41f10"),
            1428: ("matched_id", "node115-tcp-4ece740"),
            1478: ("ro_cgu_off", b"ip not v4tcp_bytes", -1, 0),
            1488: ("matched_id", "node115-tcp-client-4ece1f0"),
            1501: ("matched_id", "node115-rust-vendor-w6-vendored-crates-4ee5320"),
            1516: ("glob_dat", "close"),
            1526: ("matched_id", "node115-tcp-client-5a518e0"),
            1590: ("rel_slot_for_id", "node115-fp-tcp-4784d00"),
            1633: ("glob_dat", "memcpy"),
            1668: ("glob_dat", "memcpy"),
            1740: ("rel_slot_for_id", "node115-std-1680c10"),
            1771: ("plt", "_Unwind_Resume"),
            1789: ("glob_dat", "close"),
            1799: ("matched_id", "node115-tcp-client-5a518e0"),
            1810: ("rel_slot_for_id", "node115-std-1680cab"),
            1828: ("plt", "_Unwind_Resume"),
            1841: ("matched_id", "node115-tcp-client-5a4fb20"),
            1864: ("plt", "_Unwind_Resume"),
            1889: ("glob_dat", "close"),
            1897: ("matched_id", "node115-tcp-client-5a518e0"),
            1905: ("rel_slot_for_id", "node115-std-1680cab"),
            1929: ("glob_dat", "close"),
            1955: ("rel_slot_for_id", "node115-std-1680cab"),
            1966: ("matched_id", "node115-tcp-client-5a4fb20"),
            1979: ("matched_id", "node115-tcp-client-5a5be00"),
            2005: ("matched_id", "node115-w20-unattributed-b-5a4b8f0"),
            2028: ("rel_slot_for_id", "node115-std-1680cab"),
            2034: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        {1734},  # ICF-merged poll_evented.rs:302:26 Location
    ),
    (
        "node115-fp-lock-profiles-4770c90",
        "lock_profiles",
        {
            56: ("matched_id", "node115-receive-select-5cdf410"),
            62: ("rel_slot_for_id", "node115-held-lifecycle-5ca0d20"),
            186: ("rel_slot_for_id", "node115-rust-vendor-w6-rust-alloc-5ce8da0"),
            232: ("rel_slot_for_id", "node115-rust-vendor-w6-rust-alloc-5ce86d0"),
            262: ("rel_slot_for_id", "node115-thinlto-1629690"),
            481: ("ro_unique", b"profiled_rw_lock_increment"),
            502: ("ro_unique", struct.pack("<dd", 0.01, 0.05)),
            527: ("matched_id", "node115-fp-foundation-bucket-run-4780430"),
            574: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            610: ("rel_slot_for_id", "node115-held-identity-1680ba0"),
            624: ("rel_slot_lock_slow",),
            652: ("plt", "_Unwind_Resume"),
            663: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            671: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        {13, 604},  # GOTTPOFF TLS offset + multi-CGU tokio current.rs:41:53
    ),
    (
        "node115-fp-channels-2ced6b0",
        "metered_channel",
        {
            27: ("blind_jt8", 0),
            82: ("blind_jt8_add", 1, 12),
            164: ("matched_id", "node115-tcp-26a05f0"),
            170: ("rel_slot_for_id", "node115-held-lifecycle-5ca0d20"),
            255: ("matched_id", "node115-channels-2ccf230"),
            277: ("rel_slot_for_id", "node115-tokio-builder-5ce91b0"),
            292: ("matched_id", "node115-channels-2ccf230"),
            413: ("matched_id", "node115-receive-select-5cdf410"),
            424: ("rel_slot_for_id", "node115-held-lifecycle-5ca0d20"),
            450: ("loc_unique", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/task/coop/mod.rs:397:13"),
            459: ("rel_slot_for_id", "node115-rust-tls-rt-vendored-crates-5cf3b90"),
            493: ("rel_slot_for_id", "node115-reserve-failure-5c9b050"),
            500: ("loc_cgu", "net_utils/src/channel.rs:97:47", "min"),
            506: ("rel_slot_for_id", "node115-std-1681e80"),
            513: ("loc_cgu", "net_utils/src/channel.rs:97:47", "min"),
            519: ("rel_slot_for_id", "node115-float-core-1681e60"),
            526: ("loc_before", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/mpsc/unbounded.rs:167:47", "net_utils/src/channel.rs:97:47", "min"),
            532: ("rel_slot_for_id", "node115-std-1681e80"),
            541: ("loc_before", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/sync/mpsc/unbounded.rs:167:47", "net_utils/src/channel.rs:97:47", "min"),
            547: ("rel_slot_for_id", "node115-float-core-1681e60"),
            569: ("plt", "_Unwind_Resume"),
            583: ("rel_slot_for_id", "node115-rust-tls-rt-vendored-crates-5cf2ff0"),
            603: ("plt", "_Unwind_Resume"),
            609: ("rel_slot_for_id", "node115-std-1680cab"),
        },
        {112, 390},  # 2x GOTTPOFF TLS offsets
    ),
    (
        "node115-fp-frame-read-582a1a0",
        "frame_read_diag",
        {
            26: ("matched_id", "node115-w20-unattributed-b-5615db0"),
            45: ("ro_unique", b"\xc0\x00$min > max"),
            61: ("rel_slot_for_id", "node115-std-1680500"),
            103: ("ro_unique", b"[...]CommittedBlocks"),
        },
        {38},  # unmatched vtable
    ),
    (
        "node115-fp-frame-read-2600090",
        "frame_read_diag",
        {
            26: ("matched_id", "node115-re008-referenced-24a6610"),
            45: ("ro_unique", b"\xc0\x00$min > max"),
            61: ("rel_slot_for_id", "node115-std-1680500"),
            103: ("ro_unique", b"[...]jsonrpcidresult"),
        },
        {38},  # unmatched vtable
    ),
    (
        "node115-fp-greeting-write-58238a0",
        "greeting_write",
        {
            87: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            106: ("rel_slot_for_id", "node115-std-141e264"),
            256: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            284: ("rel_slot_for_id", "node115-std-141e264"),
            310: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            318: ("plt", "_Unwind_Resume"),
        },
        {55, 180},  # 2x unmatched bincode Encode callees
    ),
    (
        "node115-fp-greeting-write-232b860",
        "greeting_write",
        {
            94: ("rel_slot_for_id", "node115-native-w3-tls-0315"),
            113: ("rel_slot_for_id", "node115-std-141e264"),
            263: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            291: ("rel_slot_for_id", "node115-std-141e264"),
            317: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            325: ("plt", "_Unwind_Resume"),
        },
        {62, 187},  # 2x unmatched bincode Encode callees
    ),
]


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def cstring(buf: bytes, start: int) -> str:
    return buf[start : buf.index(0, start)].decode("utf-8", errors="replace")


class ElfOracle:
    """Independent ELF index built solely from .rodata, .data.rel.ro, .rela.dyn, .rela.plt, and matched registry IDs."""

    def __init__(self, elf_path: Path, registry: dict) -> None:
        self.blob = elf_path.read_bytes()
        if sha256_bytes(self.blob) != TARGET_SHA256:
            raise ValueError("Target ELF SHA-256 mismatch")
        self.secs = {s["name"]: s for s in sections(self.blob)}
        self.text = self.secs[".text"]
        self.ro = self.secs[".rodata"]
        self.relro = self.secs[".data.rel.ro"]
        self.got = self.secs[".got"]
        self.ro_bytes = self.blob[self.ro["offset"] : self.ro["offset"] + self.ro["size"]]
        self.by_id = {w["id"]: w for w in registry["windows"]}

        dynsym, dynstr = self.secs[".dynsym"], self.secs[".dynstr"]
        dynstr_bytes = self.blob[dynstr["offset"] : dynstr["offset"] + dynstr["size"]]
        self.dynsyms = []
        for off in range(dynsym["offset"], dynsym["offset"] + dynsym["size"], 24):
            st_name, *_ = struct.unpack_from("<IBBHQQ", self.blob, off)
            self.dynsyms.append(cstring(dynstr_bytes, st_name))

        self.rel_dyn: dict[int, int] = {}
        self.got_by_target: dict[int, list[int]] = {}
        self.glob_dat: dict[str, int] = {}
        rela_dyn = self.secs[".rela.dyn"]
        for off in range(rela_dyn["offset"], rela_dyn["offset"] + rela_dyn["size"], 24):
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", self.blob, off)
            rtype = r_info & 0xFFFFFFFF
            sym_idx = r_info >> 32
            if rtype == 8:
                self.rel_dyn[r_offset] = r_addend
                self.got_by_target.setdefault(r_addend, []).append(r_offset)
            elif rtype == 6:
                self.glob_dat[self.dynsyms[sym_idx]] = r_offset
        for k in self.got_by_target:
            self.got_by_target[k].sort()

        self.plt_by_sym: dict[str, int] = {}
        rela_plt = self.secs[".rela.plt"]
        plt_base = self.secs[".plt"]["address"]
        for idx, off in enumerate(range(rela_plt["offset"], rela_plt["offset"] + rela_plt["size"], 24)):
            _, r_info, _ = struct.unpack_from("<QQq", self.blob, off)
            self.plt_by_sym[self.dynsyms[r_info >> 32]] = plt_base + 16 * (idx + 1)

        # Index core::panic::Location in .data.rel.ro
        self.locations: dict[str, list[int]] = {}
        for va, ptr in self.rel_dyn.items():
            if not (self.relro["address"] <= va < self.relro["address"] + self.relro["size"]):
                continue
            if not (self.ro["address"] <= ptr < self.ro["address"] + self.ro["size"]):
                continue
            off = self.relro["offset"] + (va - self.relro["address"])
            if off + 24 > len(self.blob):
                continue
            _, length, line, col = struct.unpack_from("<QQII", self.blob, off)
            if 1 <= length <= 200 and 1 <= line <= 50000:
                ro_off = self.ro["offset"] + (ptr - self.ro["address"])
                s = self.blob[ro_off : ro_off + length].decode("ascii", "ignore")
                if ".rs" in s:
                    self.locations.setdefault(f"{s}:{line}:{col}", []).append(va)
        for key in self.locations:
            self.locations[key].sort()

        # Index all (&"Ip", 2) slices in .data.rel.ro (exact 3 CGUs)
        self.ip_slices: list[tuple[int, int]] = []
        for va, ptr in sorted(self.rel_dyn.items()):
            if (
                self.relro["address"] <= va < self.relro["address"] + self.relro["size"] - 16
                and self.ro["address"] <= ptr < self.ro["address"] + self.ro["size"] - 2
            ):
                o = self.relro["offset"] + (va - self.relro["address"])
                if struct.unpack_from("<Q", self.blob, o + 8)[0] == 2:
                    ro_o = self.ro["offset"] + (ptr - self.ro["address"])
                    if self.blob[ro_o : ro_o + 2] == b"Ip":
                        self.ip_slices.append((va, ptr))
        if len(self.ip_slices) != 3:
            raise ValueError(f"Expected 3 (&'Ip', 2) slices in .data.rel.ro, got {len(self.ip_slices)}")

        # Recover parking_lot::RawMutex::lock_slow GOT slot independently from 0x4770f40 witness
        # (0x4770f40 is NOT in Wave 2; its slow-lock call at 0x4771093 passes 0x3b9aca00)
        w_off = self.text["offset"] + (0x4771093 - self.text["address"])
        w_bytes = self.blob[w_off - 5 : w_off + 6]
        if w_bytes[:5] != b"\xba\x00\xca\x9a\x3b" or w_bytes[5:7] != b"\xff\x15":
            raise ValueError("Independent RawMutex::lock_slow witness at 0x4771093 failed")
        w_disp = struct.unpack_from("<i", w_bytes, 7)[0]
        self.lock_slow_slot = 0x4771093 + 6 + w_disp

    def read_text(self, start: int, end: int) -> bytes:
        off = self.text["offset"] + (start - self.text["address"])
        return self.blob[off : off + (end - start)]

    def find_ro_all(self, pat: bytes) -> list[int]:
        hits = []
        idx = 0
        while True:
            idx = self.ro_bytes.find(pat, idx)
            if idx == -1:
                break
            hits.append(self.ro["address"] + idx)
            idx += 1
        return hits

    def find_ro_unique(self, pat: bytes) -> int:
        hits = self.find_ro_all(pat)
        if len(hits) != 1:
            raise ValueError(f"Expected unique .rodata hit for {pat!r}, got {len(hits)}: {[hex(h) for h in hits[:5]]}")
        return hits[0]

    def find_cst8_f64(self, value: float) -> int:
        pat = struct.pack("<d", value)
        hits = []
        for addr in range(0x458000, 0x45A000, 8):
            off = self.ro["offset"] + (addr - self.ro["address"])
            if self.blob[off : off + 8] == pat:
                hits.append(addr)
        if len(hits) != 1:
            raise ValueError(f"Expected unique cst8 hit for {value}, got {hits}")
        return hits[0]

    def find_vtable_for_id(self, wid: str, size_val: int, align_val: int, idx: int) -> int:
        tva = self.by_id[wid]["start"]
        hits = []
        for slot in self.got_by_target.get(tva, []):
            vt_va = slot - 24
            if not (self.relro["address"] <= vt_va < self.relro["address"] + self.relro["size"] - 32):
                continue
            o = self.relro["offset"] + (vt_va - self.relro["address"])
            drop_p, sz, al = struct.unpack_from("<QQQ", self.blob, o)
            if drop_p == 0 and sz == size_val and al == align_val:
                hits.append(vt_va)
        hits.sort()
        if not hits or idx >= len(hits):
            raise ValueError(f"Vtable not found for {wid} (size={size_val}, align={align_val}), got {[hex(h) for h in hits]}")
        return hits[idx]

    def find_blind_jt(self, start: int, end: int, n_cells: int, min_unique: int) -> int:
        hits = []
        for off in range(0, len(self.ro_bytes) - 4 * n_cells, 4):
            addr = self.ro["address"] + off
            vals = struct.unpack_from(f"<{n_cells}i", self.ro_bytes, off)
            dests = [addr + d for d in vals]
            if all(start < d < end for d in dests) and len(set(dests)) >= min_unique:
                hits.append(addr)
        if len(hits) != 1:
            raise ValueError(f"Expected unique {n_cells}-cell JT for {start:#x}..{end:#x}, got {[hex(h) for h in hits[:5]]}")
        return hits[0]

    def find_blind_jt8_pair(self, start: int, end: int) -> tuple[int, int]:
        hits = []
        for off in range(0, len(self.ro_bytes) - 32, 4):
            addr = self.ro["address"] + off
            vals = struct.unpack_from("<8i", self.ro_bytes, off)
            dests = [addr + d for d in vals]
            if all(start < d < end for d in dests) and len(set(dests[:4])) >= 3 and len(set(dests[4:])) >= 3:
                hits.append(addr)
        if len(hits) != 1:
            raise ValueError(f"Expected unique 8-cell JT block for {start:#x}..{end:#x}, got {[hex(h) for h in hits]}")
        return hits[0], hits[0] + 16

    def resolve_rule(self, rule: tuple, start: int, end: int) -> tuple[int, str, int]:
        """Returns (dest_va, basis_str, expected_addend)."""
        kind = rule[0]
        if kind == "matched_id":
            return self.by_id[rule[1]]["start"], f"matched_fde:{rule[1]}", -4
        if kind == "plt":
            return self.plt_by_sym[rule[1]], f"plt:{rule[1]}", -4
        if kind == "glob_dat":
            return self.glob_dat[rule[1]], f"glob_dat:{rule[1]}", -4
        if kind == "rel_slot_for_id":
            wid = rule[1]
            tva = self.by_id[wid]["start"]
            g0, g1 = self.got["address"], self.got["address"] + self.got["size"]
            slots = [s for s in self.got_by_target.get(tva, []) if g0 <= s < g1]
            if len(slots) != 1:
                raise ValueError(f"Expected unique GOT slot for {wid} ({tva:#x}), got {[hex(s) for s in slots]}")
            return slots[0], f"got_relative:{wid}", -4
        if kind == "rel_slot_idx_off":
            wid, idx, byte_off, exp_add = rule[1], rule[2], rule[3], rule[4]
            tva = self.by_id[wid]["start"]
            slots = self.got_by_target.get(tva, [])
            if not slots:
                raise ValueError(f"No REL slots for {wid}")
            return slots[idx] + byte_off, f"data_relative:{wid}[{idx}]{byte_off:+d}", exp_add
        if kind == "rel_slot_lock_slow":
            return self.lock_slow_slot, "got_relative:parking_lot_lock_slow_witness_0x4770f40", -4
        if kind == "ro_unique":
            return self.find_ro_unique(rule[1]), f"rodata_unique:{rule[1][:24]!r}", -4
        if kind == "ro_unique_off":
            return self.find_ro_unique(rule[1]) + rule[2], f"rodata_unique:{rule[1][:24]!r}+{rule[2]}", -4
        if kind == "ro_unique_add":
            return self.find_ro_unique(rule[1]), f"rodata_unique:{rule[1][:24]!r}", rule[2]
        if kind == "ro_cgu_off":
            hits = self.find_ro_all(rule[1])
            if not hits:
                raise ValueError(f"No rodata hits for {rule[1]!r}")
            return hits[rule[2]] + rule[3], f"rodata_cgu:{rule[1][:24]!r}[{rule[2]}]+{rule[3]}", -4
        if kind == "ip_relro_slice":
            return self.ip_slices[rule[1]][0], f"relro_ip_slice[{rule[1]}]", -4
        if kind == "ip_ro_str":
            return self.ip_slices[rule[1]][1], f"rodata_ip_str[{rule[1]}]", -4
        if kind == "cst8_f64":
            return self.find_cst8_f64(rule[1]), f"rodata_cst8_f64:{rule[1]}", -4
        if kind == "vtable_for_id":
            vt = self.find_vtable_for_id(rule[1], rule[2], rule[3], rule[4])
            return vt, f"relro_vtable:{rule[1]}[{rule[4]}]", -4
        if kind == "loc_unique":
            locs = self.locations.get(rule[1], [])
            if len(locs) != 1:
                raise ValueError(f"Expected unique Location for {rule[1]}, got {[hex(x) for x in locs]}")
            return locs[0], f"location_unique:{rule[1]}", -4
        if kind == "loc_cgu":
            loc_key, mode = rule[1], rule[2]
            locs = self.locations.get(loc_key, [])
            if not locs:
                raise ValueError(f"Missing Location {loc_key}")
            return (locs[0] if mode == "min" else locs[-1]), f"location_cgu_{mode}:{loc_key}", -4
        if kind == "loc_before":
            loc_key, anchor_key, mode = rule[1], rule[2], rule[3]
            anchors = self.locations.get(anchor_key, [])
            locs = self.locations.get(loc_key, [])
            anchor = anchors[0] if mode == "min" else anchors[-1]
            prior = [x for x in locs if x < anchor]
            if not prior:
                raise ValueError(f"No {loc_key} before {anchor_key}")
            return prior[-1], f"location_before:{loc_key}<{anchor_key}[{mode}]", -4
        if kind == "loc_before_vtable":
            loc_key, vt_wid = rule[1], rule[2]
            vt = self.find_vtable_for_id(vt_wid, 8, 8, 0)
            locs = self.locations.get(loc_key, [])
            prior = [x for x in locs if x < vt]
            if not prior or vt - prior[-1] != 0x18:
                raise ValueError(f"Expected {loc_key} immediately before vtable {vt:#x}, got {[hex(x) for x in prior[-2:]]}")
            return prior[-1], f"location_before_vtable:{loc_key}@{vt_wid}-0x18", -4
        if kind == "blind_jt":
            n_cells, min_u, byte_off = rule[1], rule[2], rule[3]
            return self.find_blind_jt(start, end, n_cells, min_u) + byte_off, f"blind_rodata_jt{n_cells}+{byte_off}", -4
        if kind == "blind_jt_add":
            n_cells, min_u, byte_off, exp_add = rule[1], rule[2], rule[3], rule[4]
            return self.find_blind_jt(start, end, n_cells, min_u) + byte_off, f"blind_rodata_jt{n_cells}+{byte_off}", exp_add
        if kind == "blind_jt8":
            pair = self.find_blind_jt8_pair(start, end)
            return pair[rule[1]], f"blind_rodata_jt8[{rule[1]}]", -4
        if kind == "blind_jt8_add":
            pair = self.find_blind_jt8_pair(start, end)
            return pair[rule[1]], f"blind_rodata_jt8[{rule[1]}]", rule[2]
        raise ValueError(f"Unknown rule {rule}")


def load_source_bytes(win: dict) -> bytes:
    src_path = REPO_ROOT / win["source"]["path"]
    data = src_path.read_bytes()
    if win["source"]["encoding"] == "hex":
        data = bytes.fromhex(data.decode("ascii"))
    off = win["source"].get("offset", 0)
    length = win["source"].get("length", win["end"] - win["start"])
    body = data[off : off + length]
    if sha256_bytes(body) != win["source"]["body_sha256"]:
        raise ValueError(f"Unlinked source digest mismatch for {win['id']}")
    return body


def load_relocs(win: dict) -> list[dict]:
    rel_ref = win["relocations"]
    obj = json.loads((REPO_ROOT / rel_ref["path"]).read_text(encoding="utf-8"))
    for key in rel_ref["pointer"]:
        obj = obj[key]
    return obj


def get_unlinked_window(win: dict) -> dict:
    cur = dict(win)
    while "prior_candidate" in cur and isinstance(cur["prior_candidate"], dict) and "source" in cur["prior_candidate"]:
        prior = cur["prior_candidate"]
        merged = {k: v for k, v in cur.items() if k != "prior_candidate"}
        merged.update(prior)
        cur = merged
    return cur


def build_all(registry: dict):
    oracle = ElfOracle(REPO_ROOT / TARGET_REL, registry)

    placed_buf = bytearray()
    previous_entries = []
    records = []
    delta_windows = []

    jt_shifts_tested = jt_shifts_failed = 0
    plus8_tested = plus8_failed = 0
    bitflip_tested = bitflip_failed = 0
    reversibility_ok = 0

    for idx, (wid, family, rule_map, open_offs) in enumerate(SPECS):
        orig_win = get_unlinked_window(oracle.by_id[wid])
        start, end = orig_win["start"], orig_win["end"]
        length = end - start
        raw_src = load_source_bytes(orig_win)
        rels = load_relocs(orig_win)
        rel_offs = {r["offset"] for r in rels}
        if set(rule_map.keys()) | open_offs != rel_offs or (set(rule_map.keys()) & open_offs):
            raise ValueError(
                f"Reloc offset partition mismatch for {wid}: "
                f"rules={sorted(rule_map)}, open={sorted(open_offs)}, actual={sorted(rel_offs)}"
            )

        target_bytes = oracle.read_text(start, end)
        if sha256_bytes(target_bytes) != orig_win["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")
        before_raw_eq = sum(a == b for a, b in zip(raw_src, target_bytes))

        placed = bytearray(raw_src)
        placements = []
        remaining_relocs = []
        for r in rels:
            off = r["offset"]
            kind = r.get("kind", r.get("type"))
            addend = r["addend"]
            if off in open_offs:
                remaining_relocs.append(dict(r))
                continue
            rule = rule_map[off]
            dest, basis, exp_add = oracle.resolve_rule(rule, start, end)
            if addend != exp_add:
                raise ValueError(f"Unexpected addend {addend} (expected {exp_add}) in {wid} off={off} rule={rule}")
            disp = dest - (start + off + 4)
            struct.pack_into("<i", placed, off, disp)
            placements.append(
                {
                    "offset": off,
                    "kind": kind,
                    "addend": addend,
                    "dest": f"{dest:#x}",
                    "disp": disp,
                    "basis": basis,
                }
            )

        placed_bytes = bytes(placed)
        open_mask: set[int] = set()
        for r in remaining_relocs:
            o = r["offset"]
            k = r.get("kind", r.get("type"))
            for x in range(o, o + 4):
                open_mask.add(x)
            if k == 22:
                # x86-64 GOTTPOFF IE->LE linker relaxation rewrites the 3 opcode bytes before disp32
                for x in range(max(0, o - 3), o):
                    open_mask.add(x)
        non_open_diffs = [i for i in range(length) if i not in open_mask and placed_bytes[i] != target_bytes[i]]
        if non_open_diffs:
            raise ValueError(f"Placement mismatch for {wid}: {len(non_open_diffs)} byte diffs at {non_open_diffs[:10]}")
        after_raw_eq = sum(a == b for a, b in zip(placed_bytes, target_bytes))
        is_raw_equal = placed_bytes == target_bytes
        if not remaining_relocs and not is_raw_equal:
            raise ValueError(f"Expected 100% raw-equal for {wid}")

        # Control 1: Reversibility back to raw_src
        restored = bytearray(placed_bytes)
        for p in placements:
            off = p["offset"]
            restored[off : off + 4] = raw_src[off : off + 4]
        if bytes(restored) != raw_src:
            raise ValueError(f"Reversibility failed for {wid}")
        reversibility_ok += 1

        # Control 2: +8 shift on every placed relocation must break equality on that slot
        for p in placements:
            plus8_tested += 1
            bad = bytearray(placed_bytes)
            struct.pack_into("<i", bad, p["offset"], p["disp"] + 8)
            if bad[p["offset"] : p["offset"] + 4] != target_bytes[p["offset"] : p["offset"] + 4]:
                plus8_failed += 1
            if p["basis"].startswith("blind_rodata_jt"):
                jt_shifts_tested += 1
                bad_jt = bytearray(placed_bytes)
                struct.pack_into("<i", bad_jt, p["offset"], p["disp"] + 4)
                if bad_jt[p["offset"] : p["offset"] + 4] != target_bytes[p["offset"] : p["offset"] + 4]:
                    jt_shifts_failed += 1

        # Control 3: 1-bit flip on byte 0 (guaranteed unmasked)
        bitflip_tested += 1
        assert 0 not in open_mask
        if (placed_bytes[0] ^ 1) != target_bytes[0]:
            bitflip_failed += 1

        buf_off = len(placed_buf)
        placed_buf.extend(placed_bytes)
        previous_entries.append(orig_win)
        records.append(
            {
                "id": wid,
                "family": family,
                "start": start,
                "end": end,
                "start_hex": f"{start:#x}",
                "end_hex": f"{end:#x}",
                "length": length,
                "placed_offset": buf_off,
                "prior_source_sha256": orig_win["source"]["body_sha256"],
                "placed_sha256": sha256_bytes(placed_bytes),
                "target_body_sha256": orig_win["target_body_sha256"],
                "raw_equal": is_raw_equal,
                "raw_equal_before": before_raw_eq,
                "raw_equal_after": after_raw_eq,
                "relocations_placed": len(placements),
                "remaining_relocations_count": len(remaining_relocs),
                "placements": placements,
                "remaining_relocations": remaining_relocs,
            }
        )
        delta_windows.append(
            {
                "id": wid,
                "label": orig_win["label"],
                "component": "transport",
                "target": "node115",
                "start": start,
                "end": end,
                "target_body_sha256": orig_win["target_body_sha256"],
                "source": {
                    "path": f"{PACKET_REL}/placed.bin",
                    "encoding": "binary",
                    "offset": buf_off,
                    "length": length,
                    "body_sha256": sha256_bytes(placed_bytes),
                },
                "source_kind": "placed first-party clean-room rebuild",
                "boundary_basis": (
                    orig_win["boundary_basis"]
                    + (
                        " All compiler relocation fields independently placed from ELF metadata/witnesses."
                        if not remaining_relocs
                        else f" {len(placements)}/{len(rels)} compiler relocation fields independently placed from ELF metadata/witnesses; {len(remaining_relocs)} ambiguous/TLS/unmatched-callee fields retained masked."
                    )
                ),
                "evidence": f"{PACKET_REL}/comparison.json",
                "relocations": None
                if not remaining_relocs
                else {
                    "path": f"{PACKET_REL}/comparison.json",
                    "pointer": ["records", idx, "remaining_relocations"],
                },
                "prior_candidate": orig_win,
            }
        )

    summary = {
        "windows": len(records),
        "raw_equal_windows": sum(1 for r in records if r["raw_equal"]),
        "partial_windows": sum(1 for r in records if not r["raw_equal"]),
        "total_bytes": sum(r["length"] for r in records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "raw_equal_bytes_gain": sum(r["raw_equal_after"] - r["raw_equal_before"] for r in records),
        "relocations_placed": sum(r["relocations_placed"] for r in records),
        "remaining_relocations": sum(r["remaining_relocations_count"] for r in records),
        "controls": {
            "reversibility_ok": reversibility_ok,
            "plus8_tested": plus8_tested,
            "plus8_rejected": plus8_failed,
            "jt_plus4_tested": jt_shifts_tested,
            "jt_plus4_rejected": jt_shifts_failed,
            "bitflip_tested": bitflip_tested,
            "bitflip_rejected": bitflip_failed,
        },
    }
    return bytes(placed_buf), previous_entries, records, summary, delta_windows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--generate", action="store_true")
    ap.add_argument("--check", action="store_true")
    ap.add_argument(
        "--delta-out",
        type=Path,
        default=REPO_ROOT / "work/i3911/delta-batch3-transport-fp-relocations-wave2.json",
    )
    args = ap.parse_args()

    registry = bp.load_registry(REPO_ROOT)
    placed_bin, prev_entries, records, summary, delta_windows = build_all(registry)

    comp_doc = {
        "work_item": "RE-012-i3911-transport-fp-relocations-wave2",
        "issue": 3911,
        "component": "transport",
        "target": {"path": TARGET_REL, "sha256": TARGET_SHA256},
        "summary": summary,
        "records": records,
    }

    if args.generate:
        (HERE / "placed.bin").write_bytes(placed_bin)
        (HERE / "previous.json").write_text(json.dumps(prev_entries, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        (HERE / "comparison.json").write_text(json.dumps(comp_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        delta = {
            "evidence_sha256": {
                f"{PACKET_REL}/placed.bin": sha256_bytes(placed_bin),
                f"{PACKET_REL}/comparison.json": sha256_bytes((HERE / "comparison.json").read_bytes()),
            },
            "windows": delta_windows,
        }
        args.delta_out.parent.mkdir(parents=True, exist_ok=True)
        args.delta_out.write_text(json.dumps(delta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(
            f"GENERATED: {summary['windows']} windows ({summary['total_bytes']} B), "
            f"{summary['relocations_placed']} relocs placed ({summary['remaining_relocations']} open) -> "
            f"{summary['raw_equal_windows']} newly 100% raw-equal (+{summary['raw_equal_bytes_gain']} raw-equal B)"
        )
        return 0

    if args.check:
        if (HERE / "placed.bin").read_bytes() != placed_bin:
            raise ValueError("placed.bin drift detected")
        if json.loads((HERE / "comparison.json").read_text(encoding="utf-8")) != comp_doc:
            raise ValueError("comparison.json drift detected")
        c = summary["controls"]
        if not (
            c["reversibility_ok"] == summary["windows"]
            and c["plus8_tested"] == c["plus8_rejected"]
            and c["jt_plus4_tested"] == c["jt_plus4_rejected"]
            and c["bitflip_tested"] == c["bitflip_rejected"]
        ):
            raise ValueError(f"Control failure: {c}")
        print(
            f"CHECK PASS: {summary['windows']} transport FDEs upgraded "
            f"({summary['raw_equal_windows']} newly 100% raw-equal, {summary['partial_windows']} partial; "
            f"{summary['total_bytes']} B, {summary['relocations_placed']} relocs placed, "
            f"{summary['remaining_relocations']} open, +{summary['raw_equal_bytes_gain']} raw-equal B; "
            f"{c['plus8_rejected']}/{c['plus8_tested']} +8 shifts, "
            f"{c['jt_plus4_rejected']}/{c['jt_plus4_tested']} +4 JT shifts, "
            f"{c['bitflip_rejected']}/{c['bitflip_tested']} bit-flips, "
            f"{c['reversibility_ok']}/{summary['windows']} reversible)"
        )
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
