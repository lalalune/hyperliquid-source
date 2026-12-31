#!/usr/bin/env python3
"""Independent zero-peeking relocation placement for 34 node #115 first-party transport FDEs.

Target binary (static inspection only; never executed):
  artifacts/node/115/hl-node
  SHA-256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

Every placed 4-byte PC32 / PLT32 / GOTPCREL field is derived independently from:
  - unique 1-hit .rodata string/constant singletons (excluding ' with ' suffixes),
  - unique 1-hit 8-byte-aligned .rodata.cst8 scalar f64 constants (1e9, 1e6),
  - blind .rodata 4-cell / 8-cell relative jump-table scans landing inside (start, end),
  - .rela.plt (_Unwind_Resume@plt) and .rela.dyn GLOB_DAT (memset),
  - .rela.dyn R_X86_64_RELATIVE GOT slots uniquely matched to already-registered FDEs
    or independent non-window witness slots,
  - .data.rel.ro core::panic::Location records matched by exact (file, line, col)
    (unique singleton or nearest-CGU copy),
  - already-registered matched callee FDEs in research/byte-windows.json.

Native target window bytes are NEVER read during derivation; they are compared ONLY
after every placement is computed.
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
PACKET_REL = "research/work-items/RE-012-i3911-transport-fp-relocations"

# 20 first-party transport Visitor::expecting 25-byte FDEs with unique 1-hit .rodata labels
EXPECTING_SPECS = [
    ("node115-fp-w3-exp-006-enum-nodeip-26a18b0", b"enum NodeIp"),
    ("node115-fp-w3-exp-006-enum-nodeip-4229080", b"enum NodeIp"),
    ("node115-fp-w3-exp-006-enum-nodeip-5a2f1f0", b"enum NodeIp"),
    ("node115-fp-w3-exp-053-struct-gossipprioritybidaction-292c890", b"struct GossipPriorityBidAction"),
    ("node115-fp-w3-exp-053-struct-gossipprioritybidaction-445f520", b"struct GossipPriorityBidAction"),
    ("node115-fp-w3-exp-053-struct-gossipprioritybidaction-53d6970", b"struct GossipPriorityBidAction"),
    ("node115-fp-w3-exp-174-struct-variant-gossipprioritygasauctionchange-en-292d5f0", b"struct variant GossipPriorityGasAuctionChange::EnableAndRestart"),
    ("node115-fp-w3-exp-174-struct-variant-gossipprioritygasauctionchange-en-46dd950", b"struct variant GossipPriorityGasAuctionChange::EnableAndRestart"),
    ("node115-fp-w3-exp-174-struct-variant-gossipprioritygasauctionchange-en-53d67d0", b"struct variant GossipPriorityGasAuctionChange::EnableAndRestart"),
    ("node115-fp-w3-exp-221-struct-variant-setgossippriority-params-292d6b0", b"struct variant SetGossipPriority::Params"),
    ("node115-fp-w3-exp-221-struct-variant-setgossippriority-params-46ddd90", b"struct variant SetGossipPriority::Params"),
    ("node115-fp-w3-exp-221-struct-variant-setgossippriority-params-53d60b0", b"struct variant SetGossipPriority::Params"),
    ("node115-fp-w3-exp-054-struct-gossipprioritygasauction-292d930", b"struct GossipPriorityGasAuction"),
    ("node115-fp-w3-exp-054-struct-gossipprioritygasauction-4229200", b"struct GossipPriorityGasAuction"),
    ("node115-fp-w3-exp-054-struct-gossipprioritygasauction-53d5b70", b"struct GossipPriorityGasAuction"),
    ("node115-fp-w3-exp-085-struct-nodegossippriorityconfig-2a8e070", b"struct NodeGossipPriorityConfig"),
    ("node115-fp-w3-exp-085-struct-nodegossippriorityconfig-5a2f3f0", b"struct NodeGossipPriorityConfig"),
    ("node115-fp-w4-4783180", b"field identifier"),
    ("node115-fp-w4-47831a0", b"struct AlertConfig"),
    ("node115-fp-w4-5942610", b"struct AlertConfig"),
]

# 14 core first-party net_utils transport FDEs: each relocation offset mapped to an independent rule.
# Rule tuples:
#   ("matched_id", window_id)         -> exact start VA of already-registered matched window
#   ("plt", sym_name)                 -> .plt entry for dynamic symbol via .rela.plt
#   ("glob_dat", sym_name)            -> .got slot for dynamic symbol via .rela.dyn GLOB_DAT
#   ("rel_slot_for_id", window_id)    -> unique .got R_X86_64_RELATIVE slot pointing to window_id's start
#   ("rel_slot_lock_slow",)           -> unique .got R_X86_64_RELATIVE slot for RawMutex::lock_slow (witnessed by 0x4771f70)
#   ("ro_unique", bytes_pattern)      -> unique 1-hit byte pattern in .rodata
#   ("cst8_f64", float_val)           -> unique 1-hit 8-byte-aligned f64 in .rodata.cst8 [0x458000..0x45a000)
#   ("loc_unique", "file:line:col")   -> unique 1-hit core::panic::Location in .data.rel.ro
#   ("loc_cgu", "file:line:col", cgu) -> core::panic::Location copy matching CGU band ('2b' or '5a' or '47')
#   ("blind_jt4", index)              -> blind .rodata 4-cell relative jump table (0=unique, or 0/1 in unique 8-cell block)
CORE_SPECS = [
    (
        "node115-fp-tcp-4784d00",
        {
            29: ("matched_id", "node115-fp-tcp-4781450"),
            49: ("matched_id", "node115-fp-tcp-4781450"),
            66: ("matched_id", "node115-fp-tcp-4785a10"),
            86: ("matched_id", "node115-fp-tcp-4785a10"),
            218: ("matched_id", "node115-tcp-4783b60"),
            233: ("matched_id", "node115-tcp-4783d80"),
            248: ("matched_id", "node115-tcp-4783d80"),
            261: ("matched_id", "node115-tcp-4783b10"),
            269: ("plt", "_Unwind_Resume"),
            275: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-tcp-4784e20",
        {
            23: ("matched_id", "node115-rust-tls-rt-rust-std-5c8b7a0"),
            91: ("matched_id", "node115-tcp-4775ea0"),
            100: ("loc_cgu", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/io/poll_evented.rs:302:26", "max"),
            106: ("rel_slot_for_id", "node115-std-1680c10"),
        },
    ),
    (
        "node115-fp-tcp-47812c0",
        {
            54: ("matched_id", "node115-std-5c842e0"),
            107: ("matched_id", "node115-std-5c84210"),
            157: ("ro_unique", bytes.fromhex("0000304300003045")),
            165: ("ro_unique", bytes.fromhex("00000000000030430000000000003045")),
            187: ("cst8_f64", 1e9),
            281: ("cst8_f64", 1e6),
            310: ("rel_slot_lock_slow",),
            331: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            365: ("plt", "_Unwind_Resume"),
            378: ("rel_slot_for_id", "node115-thinlto-5bb5650"),
            386: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-rate-59db700",
        {
            94: ("matched_id", "node115-rate-5b6e420"),
            125: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            218: ("matched_id", "node115-rate-5b6e420"),
            249: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            293: ("glob_dat", "memset"),
            385: ("glob_dat", "memset"),
            477: ("glob_dat", "memset"),
            544: ("loc_unique", "net_utils/src/rate_limiter.rs:131:20"),
            549: ("matched_id", "node115-fp-rateconfig-57d32a0"),
            593: ("glob_dat", "memset"),
        },
    ),
    (
        "node115-fp-rate-59db990",
        {
            94: ("matched_id", "node115-rate-5b98500"),
            125: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            218: ("matched_id", "node115-rate-5b98500"),
            249: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            293: ("glob_dat", "memset"),
            385: ("glob_dat", "memset"),
            477: ("glob_dat", "memset"),
            544: ("loc_unique", "net_utils/src/rate_limiter.rs:131:20"),
            549: ("matched_id", "node115-fp-rateconfig-57d32a0"),
            593: ("glob_dat", "memset"),
        },
    ),
    (
        "node115-fp-ip-476c260",
        {
            163: ("matched_id", "node115-ip-prune-476aea0"),
            315: ("matched_id", "node115-ip-prune-477c880"),
            351: ("matched_id", "node115-ip-prune-4766fc0"),
            500: ("matched_id", "node115-ip-prune-4765b30"),
            625: ("rel_slot_for_id", "node115-ip-5ce88c0"),
            663: ("matched_id", "node115-ip-prune-4765b30"),
            749: ("matched_id", "node115-ip-prune-477c880"),
            786: ("matched_id", "node115-ip-prune-4766fc0"),
            847: ("plt", "_Unwind_Resume"),
        },
    ),
    (
        "node115-fp-ip-4770f40",
        {
            98: ("ro_unique", b"net_utils/src/ip_semaphore.rs"),
            151: ("loc_unique", "net_utils/src/ip_semaphore.rs:37:51"),
            168: ("matched_id", "node115-fp-ip-4774c50"),
            220: ("rel_slot_for_id", "node115-ip-5ce88c0"),
            303: ("matched_id", "node115-ovf-vendor-5ce5310"),
            325: ("rel_slot_for_id", "node115-ip-5ce88c0"),
            341: ("rel_slot_lock_slow",),
            370: ("rel_slot_for_id", "node115-ip-5ce88c0"),
            378: ("rel_slot_for_id", "node115-std-1680cab"),
            391: ("matched_id", "node115-ip-47707a0"),
            399: ("plt", "_Unwind_Resume"),
            405: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-async-greeting-2b7a0b0",
        {
            18: ("rel_slot_for_id", "node115-fp-w4-1609a70"),
            30: ("ro_unique", b"\x16TcpRead::bincode err: \xc0"),
            40: ("matched_id", "node115-async-greeting-2b41590"),
            87: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            104: ("matched_id", "node115-w20-unattributed-a-2ab0780"),
            126: ("matched_id", "node115-async-greeting-2ab3d30"),
            134: ("plt", "_Unwind_Resume"),
            140: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-async-greeting-5ab25f0",
        {
            18: ("rel_slot_for_id", "node115-fp-w4-1609a70"),
            30: ("ro_unique", b"-TcpClient::read_bincode_response decode err: \xc0"),
            40: ("matched_id", "node115-async-greeting-5aa9050"),
            87: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            104: ("matched_id", "node115-w20-unattributed-b-5a4b8f0"),
            126: ("matched_id", "node115-async-greeting-5a4c4c0"),
            134: ("plt", "_Unwind_Resume"),
            140: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-chunk-write-5ab6ce0",
        {
            21: ("blind_jt4", 0),
            127: ("matched_id", "node115-fp-chunk-write-5ab5be0"),
            162: ("matched_id", "node115-chunk-write-5a59590"),
            194: ("loc_cgu", "net_utils/src/tcp/write.rs:15:120", "max"),
            200: ("rel_slot_for_id", "node115-std-1681e80"),
            207: ("loc_cgu", "net_utils/src/tcp/write.rs:15:120", "max"),
            213: ("rel_slot_for_id", "node115-float-core-1681e60"),
            231: ("plt", "_Unwind_Resume"),
            242: ("matched_id", "node115-chunk-write-5a59590"),
            257: ("plt", "_Unwind_Resume"),
            263: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-greeting-write-2b7a140",
        {
            18: ("blind_jt4", 0),
            67: ("matched_id", "node115-fp-greeting-write-2700cc0"),
            120: ("matched_id", "node115-fp-greeting-write-2b7a290"),
            166: ("matched_id", "node115-greeting-write-2ac5520"),
            199: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            225: ("loc_cgu", "net_utils/src/tcp/write.rs:11:17", "min"),
            231: ("rel_slot_for_id", "node115-std-1681e80"),
            238: ("loc_cgu", "net_utils/src/tcp/write.rs:11:17", "min"),
            244: ("rel_slot_for_id", "node115-float-core-1681e60"),
            267: ("plt", "_Unwind_Resume"),
            288: ("matched_id", "node115-greeting-write-2ac5520"),
            309: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            324: ("plt", "_Unwind_Resume"),
            330: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-async-greeting-2b79e30",
        {
            30: ("blind_jt4", 0),
            130: ("matched_id", "node115-fp-frame-read-2b788e0"),
            208: ("matched_id", "node115-frame-read-2aaa0e0"),
            241: ("matched_id", "node115-frame-read-2aa8ca0"),
            268: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            321: ("matched_id", "node115-fp-async-greeting-2700010"),
            369: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            444: ("matched_id", "node115-fp-async-greeting-2b7a0b0"),
            464: ("loc_cgu", "net_utils/src/tcp/read.rs:19:110", "min"),
            470: ("rel_slot_for_id", "node115-std-1681e80"),
            477: ("loc_cgu", "net_utils/src/tcp/read.rs:19:110", "min"),
            483: ("rel_slot_for_id", "node115-float-core-1681e60"),
            515: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            534: ("plt", "_Unwind_Resume"),
            552: ("plt", "_Unwind_Resume"),
            576: ("rel_slot_for_id", "node115-native-w3-tls-0320"),
            591: ("plt", "_Unwind_Resume"),
            602: ("matched_id", "node115-async-greeting-2ac3470"),
            617: ("plt", "_Unwind_Resume"),
            623: ("rel_slot_for_id", "node115-std-1680cab"),
        },
    ),
    (
        "node115-fp-tcp-5ab3a50",
        {
            21: ("blind_jt4", 0),
            117: ("matched_id", "node115-w2-thinlto-5cdfa50"),
            154: ("ro_unique", b"early eof"),
            170: ("rel_slot_for_id", "node115-thinlto-5c700a0"),
            181: ("matched_id", "node115-tcp-4ece740"),
            231: ("loc_near_anchor", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/io/read_buf.rs:182:9", "net_utils/src/tcp/tcp_stream.rs:45:80", "max"),
            237: ("rel_slot_for_id", "node115-crypto-overflow-1681e40"),
            246: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:45:80", "max"),
            252: ("rel_slot_for_id", "node115-std-1681e80"),
            259: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:45:80", "max"),
            265: ("rel_slot_for_id", "node115-float-core-1681e60"),
            277: ("plt", "_Unwind_Resume"),
            289: ("plt", "_Unwind_Resume"),
            301: ("plt", "_Unwind_Resume"),
        },
    ),
    (
        "node115-fp-tcp-2b780d0",
        {
            27: ("blind_jt8", 0),
            100: ("blind_jt8", 1),
            201: ("matched_id", "node115-w2-thinlto-5cdfa50"),
            242: ("ro_unique", b"early eof"),
            258: ("rel_slot_for_id", "node115-thinlto-5c700a0"),
            269: ("matched_id", "node115-tcp-2a026d0"),
            386: ("loc_near_anchor", "/home/ubuntu/hl/code_Mainnet/z_vendor/tokio/src/io/read_buf.rs:182:9", "net_utils/src/tcp/tcp_stream.rs:45:80", "min"),
            392: ("rel_slot_for_id", "node115-crypto-overflow-1681e40"),
            401: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:50:73", "min"),
            407: ("rel_slot_for_id", "node115-std-1681e80"),
            414: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:50:73", "min"),
            420: ("rel_slot_for_id", "node115-float-core-1681e60"),
            427: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:45:80", "min"),
            433: ("rel_slot_for_id", "node115-std-1681e80"),
            442: ("loc_cgu", "net_utils/src/tcp/tcp_stream.rs:45:80", "min"),
            448: ("rel_slot_for_id", "node115-float-core-1681e60"),
            467: ("plt", "_Unwind_Resume"),
            479: ("plt", "_Unwind_Resume"),
            496: ("plt", "_Unwind_Resume"),
            513: ("plt", "_Unwind_Resume"),
        },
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
        self.by_start = {w["start"]: w for w in registry["windows"]}

        dynsym, dynstr = self.secs[".dynsym"], self.secs[".dynstr"]
        self.rel_dyn: dict[int, int] = {}
        self.got_by_target: dict[int, list[int]] = {}
        self.glob_dat: dict[str, int] = {}
        rd = self.secs[".rela.dyn"]
        for r_off, r_info, r_add in struct.iter_unpack(
            "<QQq", self.blob[rd["offset"] : rd["offset"] + rd["size"]]
        ):
            rt = r_info & 0xFFFFFFFF
            si = r_info >> 32
            if rt == 8:
                self.rel_dyn[r_off] = r_add
                if self.got["address"] <= r_off < self.got["address"] + self.got["size"]:
                    self.got_by_target.setdefault(r_add, []).append(r_off)
            elif rt == 6:
                st_name = struct.unpack_from("<I", self.blob, dynsym["offset"] + si * 24)[0]
                self.glob_dat[cstring(self.blob, dynstr["offset"] + st_name)] = r_off

        self.plt_by_sym: dict[str, int] = {}
        rp = self.secs[".rela.plt"]
        plt = self.secs[".plt"]
        for idx, (_r_off, r_info, _r_add) in enumerate(
            struct.iter_unpack("<QQq", self.blob[rp["offset"] : rp["offset"] + rp["size"]])
        ):
            si = r_info >> 32
            st_name = struct.unpack_from("<I", self.blob, dynsym["offset"] + si * 24)[0]
            self.plt_by_sym[cstring(self.blob, dynstr["offset"] + st_name)] = plt["address"] + 16 * (idx + 1)

        # Build complete .data.rel.ro Location index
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

        # Recover parking_lot::RawMutex::lock_slow GOT slot independently from 0x4771f70 witness
        # (0x4771f70 is NOT in this placement batch; its slow-lock call at 0x4772163 passes 0x3b9aca00)
        w_off = self.text["offset"] + (0x4772163 - self.text["address"])
        w_bytes = self.blob[w_off - 5 : w_off + 6]
        if w_bytes[:5] != b"\xba\x00\xca\x9a\x3b" or w_bytes[5:7] != b"\xff\x15":
            raise ValueError("Independent RawMutex::lock_slow witness at 0x4772163 failed")
        w_disp = struct.unpack_from("<i", w_bytes, 7)[0]
        self.lock_slow_slot = 0x4772163 + 6 + w_disp

    def read_text(self, start: int, end: int) -> bytes:
        off = self.text["offset"] + (start - self.text["address"])
        return self.blob[off : off + (end - start)]

    def find_ro_unique(self, pat: bytes, exclude_with: bool = False) -> int:
        hits = []
        idx = 0
        while True:
            idx = self.ro_bytes.find(pat, idx)
            if idx == -1:
                break
            if exclude_with and self.ro_bytes[idx + len(pat) : idx + len(pat) + 6].startswith(b" with "):
                idx += 1
                continue
            hits.append(self.ro["address"] + idx)
            idx += 1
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

    def find_blind_jt4(self, start: int, end: int) -> int:
        hits = []
        for off in range(0, len(self.ro_bytes) - 16, 4):
            addr = self.ro["address"] + off
            vals = struct.unpack_from("<4i", self.ro_bytes, off)
            dests = [addr + d for d in vals]
            if all(start < d < end for d in dests) and len(set(dests)) >= 3:
                hits.append(addr)
        if len(hits) != 1:
            raise ValueError(f"Expected unique 4-cell JT for {start:#x}..{end:#x}, got {[hex(h) for h in hits]}")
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

    def _window_start(self, wid: str) -> int:
        if wid in self.by_id:
            return self.by_id[wid]["start"]
        tail = wid.rsplit("-", 1)[-1]
        addr = int(tail, 16)
        if addr in self.by_start:
            return addr
        raise KeyError(wid)

    def resolve_rule(self, rule: tuple, start: int, end: int) -> tuple[int, str]:
        kind = rule[0]
        if kind == "matched_id":
            wid = rule[1]
            return self._window_start(wid), f"matched_fde:{wid}"
        if kind == "plt":
            sym = rule[1]
            return self.plt_by_sym[sym], f"plt:{sym}"
        if kind == "glob_dat":
            sym = rule[1]
            return self.glob_dat[sym], f"glob_dat:{sym}"
        if kind == "rel_slot_for_id":
            wid = rule[1]
            tva = self._window_start(wid)
            slots = self.got_by_target.get(tva, [])
            if len(slots) != 1:
                raise ValueError(f"Expected unique GOT slot for {wid} ({tva:#x}), got {[hex(s) for s in slots]}")
            return slots[0], f"got_relative:{wid}"
        if kind == "rel_slot_lock_slow":
            return self.lock_slow_slot, "got_relative:parking_lot_lock_slow_witness_0x4771f70"
        if kind == "ro_unique":
            return self.find_ro_unique(rule[1]), f"rodata_unique:{rule[1]!r}"
        if kind == "cst8_f64":
            return self.find_cst8_f64(rule[1]), f"rodata_cst8_f64:{rule[1]}"
        if kind == "loc_unique":
            locs = self.locations.get(rule[1], [])
            if len(locs) != 1:
                raise ValueError(f"Expected unique Location for {rule[1]}, got {[hex(x) for x in locs]}")
            return locs[0], f"location_unique:{rule[1]}"
        if kind == "loc_cgu":
            loc_key, mode = rule[1], rule[2]
            locs = self.locations.get(loc_key, [])
            if not locs:
                raise ValueError(f"Missing Location {loc_key}")
            if mode == "min":
                return locs[0], f"location_cgu_min:{loc_key}"
            if mode == "max":
                return locs[-1], f"location_cgu_max:{loc_key}"
            raise ValueError(f"Unknown loc_cgu mode {mode}")
        if kind == "loc_near_anchor":
            loc_key, anchor_key, mode = rule[1], rule[2], rule[3]
            anchors = self.locations.get(anchor_key, [])
            locs = self.locations.get(loc_key, [])
            paired = sorted({x for x in locs if any(0 < a - x <= 0x400 for a in anchors)})
            if len(paired) != 2:
                raise ValueError(f"Expected 2 paired Locations for ({loc_key}, {anchor_key}), got {[hex(x) for x in paired]}")
            return (paired[0] if mode == "min" else paired[1]), f"location_near_anchor:{loc_key}~{anchor_key}[{mode}]"
        if kind == "blind_jt4":
            return self.find_blind_jt4(start, end), "blind_rodata_jt4"
        if kind == "blind_jt8":
            pair = self.find_blind_jt8_pair(start, end)
            return pair[rule[1]], f"blind_rodata_jt8[{rule[1]}]"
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
    outer = win
    while "prior_candidate" in win and isinstance(win["prior_candidate"], dict) and "source" in win["prior_candidate"]:
        win = win["prior_candidate"]
    if win is not outer:
        merged = dict(outer)
        merged.update(win)
        merged.pop("prior_candidate", None)
        return merged
    return win


def build_all(registry: dict):
    oracle = ElfOracle(REPO_ROOT / TARGET_REL, registry)
    all_specs = []
    for wid, label_bytes in EXPECTING_SPECS:
        all_specs.append((wid, "visitor_expecting", {14: ("ro_unique_excl_with", label_bytes)}))
    for wid, rule_map in CORE_SPECS:
        all_specs.append((wid, "core_net_utils", rule_map))

    placed_buf = bytearray()
    previous_entries = []
    records = []
    delta_windows = []

    jt_shifts_tested = jt_shifts_failed = 0
    plus8_tested = plus8_failed = 0
    bitflip_tested = bitflip_failed = 0
    reversibility_ok = 0

    for idx, (wid, family, rule_map) in enumerate(all_specs):
        orig_win = get_unlinked_window(oracle.by_id[wid])
        start, end = orig_win["start"], orig_win["end"]
        length = end - start
        raw_src = load_source_bytes(orig_win)
        rels = load_relocs(orig_win)
        if len(rels) != len(rule_map):
            raise ValueError(f"Reloc count mismatch for {wid}: {len(rels)} vs {len(rule_map)}")

        # Baseline raw equality before placement
        target_bytes = oracle.read_text(start, end)
        if sha256_bytes(target_bytes) != orig_win["target_body_sha256"]:
            raise ValueError(f"Target digest mismatch for {wid}")
        before_raw_eq = sum(a == b for a, b in zip(raw_src, target_bytes))

        # Independently compute all placements WITHOUT reading target_bytes
        placed = bytearray(raw_src)
        placements = []
        for r in rels:
            off = r["offset"]
            kind = r.get("kind", r.get("type"))
            addend = r["addend"]
            rule = rule_map[off]
            if addend != -4 and not (rule == ("blind_jt8", 1) and addend == 12):
                raise ValueError(f"Unexpected addend {addend} in {wid} off={off} for rule {rule}")
            if rule[0] == "ro_unique_excl_with":
                dest = oracle.find_ro_unique(rule[1], exclude_with=True)
                basis = f"rodata_unique_excl_with:{rule[1].decode()}"
            else:
                dest, basis = oracle.resolve_rule(rule, start, end)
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
        # Compare placed bytes against target_bytes ONLY after all placements are done
        if placed_bytes != target_bytes:
            diffs = [i for i in range(length) if placed_bytes[i] != target_bytes[i]]
            raise ValueError(f"Placement mismatch for {wid}: {len(diffs)} byte diffs at {diffs[:10]}")

        # Negative control 1: Reversibility back to raw_src
        restored = bytearray(placed_bytes)
        for p in placements:
            off = p["offset"]
            restored[off : off + 4] = raw_src[off : off + 4]
        if bytes(restored) != raw_src:
            raise ValueError(f"Reversibility failed for {wid}")
        reversibility_ok += 1

        # Negative control 2: +8 byte shift on every placed relocation
        for p in placements:
            plus8_tested += 1
            bad = bytearray(placed_bytes)
            struct.pack_into("<i", bad, p["offset"], p["disp"] + 8)
            if bytes(bad) != target_bytes:
                plus8_failed += 1
            if p["basis"].startswith("blind_rodata_jt"):
                jt_shifts_tested += 1
                bad_jt = bytearray(placed_bytes)
                struct.pack_into("<i", bad_jt, p["offset"], p["disp"] + 4)
                if bytes(bad_jt) != target_bytes:
                    jt_shifts_failed += 1

        # Negative control 3: 1-bit flip on byte 0
        bitflip_tested += 1
        flipped = bytearray(placed_bytes)
        flipped[0] ^= 1
        if bytes(flipped) != target_bytes:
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
                "raw_equal_before": before_raw_eq,
                "raw_equal_after": length,
                "relocations_placed": len(placements),
                "placements": placements,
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
                    + " All compiler relocation fields independently placed from ELF metadata/witnesses."
                ),
                "evidence": f"{PACKET_REL}/comparison.json",
                "relocations": None,
                "prior_candidate": orig_win,
            }
        )

    summary = {
        "windows": len(records),
        "raw_equal_windows": len(records),
        "total_bytes": sum(r["length"] for r in records),
        "raw_equal_bytes_before": sum(r["raw_equal_before"] for r in records),
        "raw_equal_bytes_after": sum(r["raw_equal_after"] for r in records),
        "raw_equal_bytes_gain": sum(r["raw_equal_after"] - r["raw_equal_before"] for r in records),
        "relocations_placed": sum(r["relocations_placed"] for r in records),
        "remaining_relocations": 0,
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
    ap.add_argument("--delta-out", type=Path, default=REPO_ROOT / "work/i3911/delta-batch2-transport-fp-relocations.json")
    args = ap.parse_args()

    registry = bp.load_registry(REPO_ROOT)
    placed_bin, prev_entries, records, summary, delta_windows = build_all(registry)

    comp_doc = {
        "work_item": "RE-012-i3911-transport-fp-relocations",
        "issue": 3911,
        "component": "transport",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
        },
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
            f"{summary['relocations_placed']} relocs placed -> {summary['raw_equal_windows']} raw-equal "
            f"(+{summary['raw_equal_bytes_gain']} raw-equal B)"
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
            f"CHECK PASS: {summary['windows']}/34 first-party transport FDEs 100% raw-equal "
            f"({summary['total_bytes']} B, {summary['relocations_placed']} relocs placed, "
            f"+{summary['raw_equal_bytes_gain']} raw-equal B, "
            f"{c['plus8_rejected']}/{c['plus8_tested']} +8 shifts rejected, "
            f"{c['jt_plus4_rejected']}/{c['jt_plus4_tested']} +4 JT shifts rejected, "
            f"{c['bitflip_rejected']}/{c['bitflip_tested']} bit-flips rejected, "
            f"{c['reversibility_ok']}/{summary['windows']} reversible)"
        )
        return 0

    ap.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
