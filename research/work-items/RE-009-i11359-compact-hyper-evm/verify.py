#!/usr/bin/env python3
"""Bind the hl-node reader of Exchange root slot 31 (hyper_evm) to pinned node #115 bytes.

Static analysis and offline x86-64 interpretation only (Python stdlib plus
repo-local tools/x86_115.py, tools/abci_hash_slots_115.py, and
tools/freeze_snapshot_115.py; no third-party Python packages required):
- authenticates artifacts/node/115/hl-node (SHA-256), binds slot 31 via
  tools/abci_hash_slots_115.py (Exchange +0x1108, 0x26d8 B, desc 0x64a8520),
  and verifies exact .eh_frame FDE ranges across the full hyper_evm graph
  including OnceCell::initialize, futex::Once::call, Header::hash_slow,
  all 5 arms of Tx::hash_slow, SignedAuthorization/AccessList RLP helpers,
  and OpenSSL Keccak-256;
- verifies all 52 descriptors, 6 OnceCell/OnceLock closure vtables, 3 BufMut
  vtables, 21 hash_slow/OnceLock/Keccak GOT slots via R_X86_64_RELATIVE
  relocations, the option tag tuples (0x648e5d8, 0x648e5e8), the 5-arm Tx
  jump table 0x7bec2c in 0x3ef3bd0, OnceCell/futex jump tables 0x93f738 /
  0x947eac, and the static descriptors of the 2048-byte array helper 0x3716040;
- executes #115 0x566fe80 + 0x566ff20 end-to-end (with ZERO hooks on OnceCell,
  OnceLock, Header::hash_slow, Tx::hash_slow, or Keccak-256!) across:
    * raw all-zero 0x26d8-byte hyper_evm image (proving unsealed [1], [2.2],
      [3.2] compute Header::hash_slow -> 59/59 Exchange slots, exact BLAKE3
      reduction root);
    * sealed empty, populated 15-child ring, and populated 15-child tree
      fixtures (height-1 B-trees on [0.1] and [8], leaf B-trees on [2.0.0]
      and [9]);
    * full unsealed hash_slow fixture (23-field Header with all 8 optionals +
      60B extra_data, Option::Some tag 0/1 Headers with 1B <0x80 and >=0x80
      extra_data, and 8 unsealed Tx rows covering all 5 arms Legacy/EIP-2930/
      EIP-1559/EIP-4844/EIP-7702 including Legacy u64::MAX chain_id 128-bit v
      carry, Create/Call, AccessList, blobs, and SignedAuthorization with
      y_parity >= 0x80), plus pre-sealed vs unsealed parity and unread-gap
      invariance;
- binds all Rust constants and wiring in
  src/hl-node/src/checkpoint_root/hyper_evm.rs and checkpoint_root.rs, and
  pins all 32 bytes (head+tail) of every #115 hash/root constant in
  src/hl-node/tests/checkpoint_hyper_evm.rs;
- rejects 60/60 mutation controls (16 relocation, 20 executed ELF, 24 Rust).

With --cargo it also runs the hl-node checkpoint_hyper_evm and checkpoint_*
tests. The target binary is never executed natively.
"""

import argparse
import hashlib
import re
import struct
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("assertions required")

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))

import abci_hash_slots_115 as slots_115  # noqa: E402
import x86_115 as X  # noqa: E402
from freeze_snapshot_115 import read_va  # noqa: E402

TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET_SIZE = 105_896_032
RUST_HYPER_EVM = ROOT / "src/hl-node/src/checkpoint_root/hyper_evm.rs"
RUST_ROOT = ROOT / "src/hl-node/src/checkpoint_root.rs"
RUST_TEST = ROOT / "src/hl-node/tests/checkpoint_hyper_evm.rs"

H = X.HEAP_BASE
UNCREATED = 0x8000000000000001
ALLOC_SLOT = 0x64DF480
OOM_SLOT = 0x64DF498
FREE_SLOT = 0x64DF4A0
MEMCPY_SLOT = 0x64DF508
MEMSET_SLOT = 0x64DF750
GROW_SLOT = 0x64E4D40
DROP_FN = 0x41C70D0

# Exact .eh_frame FDE half-open [start, end) bounds verified against #115 (138 FDEs).
FDE_RANGES = {
    0x566FE80: 0x566FF1C,  # hyper_evm create (15 children, 0x168 B)
    0x566FF20: 0x5670341,  # hyper_evm visit (15-child loop)
    0x52090B0: 0x52090FD,  # [0] state create
    0x5209100: 0x520925A,  # [0] state visit
    0x4D3E4A0: 0x4D3E4ED,  # [0.0] Option<Triple> create
    0x4D3E890: 0x4D3E9A2,  # [0.0] Option<Triple> visit
    0x3916870: 0x39168C1,  # [0.0.0] Triple create
    0x39168D0: 0x3916955,  # [0.0.0] Triple visit
    0x3714D00: 0x3714D51,  # LtHash record create
    0x3714D60: 0x3714DEC,  # LtHash record visit
    0x3715FF0: 0x371603D,  # 2048B array create
    0x3716040: 0x3716277,  # 2048B array visit (RE-009-node115-abci-root-array2048)
    0x4D9DB00: 0x4D9DB51,  # [0.1] & [9] map create
    0x4DA08E0: 0x4DA0C97,  # [0.1] B256->B256 map visit
    0x513EE80: 0x513F0A5,  # [0.1] B256->B256 tree iterator
    0x4305840: 0x4305846,  # [1] SealedHeader leaf create thunk
    0x4305850: 0x4305955,  # [1] SealedHeader leaf visit
    0x43CCD70: 0x43CCDB7,  # [1] SealedHeader lazy OnceCell trampoline
    0x5BAAFE0: 0x5BAB294,  # once_cell::imp::OnceCell::initialize
    0x5BAAEF0: 0x5BAAFDD,  # once_cell::imp::Finish::drop
    0x43CCDC0: 0x43CCE01,  # SealedHeader OnceCell FnMut closure (+0x20)
    0x4354360: 0x435439E,  # SealedHeader OnceCell FnOnce closure (+0x18)
    0x1426DC0: 0x1426F96,  # Header::hash_slow (RLP + Keccak-256)
    0x14268E0: 0x1426C3C,  # Header RLP payload length (15 required + 8 optional)
    0x1427910: 0x1427E74,  # Header RLP encode (15 required + 8 optional)
    0x14275E0: 0x142772B,  # Header U256 RLP encode
    0x14272B0: 0x14272FA,  # Header BufMut::put_u8
    0x14278A0: 0x142790A,  # Header BufMut::put_slice
    0x43CA200: 0x43CA251,  # [2],[3] block queue create
    0x43CA260: 0x43CA2F3,  # [2],[3] block queue visit
    0x43056C0: 0x430570D,  # [2.0] tx-map group create
    0x4305710: 0x4305775,  # [2.0] tx-map group visit
    0x3C4D910: 0x3C4D961,  # [2.0.0] Address->Vec<Tx> map create
    0x3C53740: 0x3C53AF7,  # [2.0.0] Address->Vec<Tx> map visit
    0x37C3960: 0x37C3B7A,  # [2.0.0] Address->Vec<Tx> tree iterator
    0x3D66DE0: 0x3D66E2D,  # [2.0.0.1] Vec<0x160B> create
    0x3D679D0: 0x3D67B68,  # [2.0.0.1] Vec<0x160B> visit
    0x3D3BC00: 0x3D3BC4D,  # Tx row create
    0x3D3BCC0: 0x3D3BD25,  # Tx row visit (Time + Tx enum)
    0x43087B0: 0x43087B6,  # Tx enum leaf create thunk
    0x43087C0: 0x430888A,  # Tx enum leaf visit
    0x3EF3BD0: 0x3EF3CBB,  # Tx 5-arm cache selector (jump table 0x7bec2c)
    0x5C87D50: 0x5C87F6C,  # std::sys::sync::once::futex::Once::call
    0x43504C1: 0x435050A,  # Tx tag 0 (Legacy) OnceLock slow thunk
    0x4354310: 0x4354360,  # Tx tag 0 closure (+0x18)
    0x434FD80: 0x434FDD0,  # Tx tag 0 closure (+0x20)
    0x43503E6: 0x435042F,  # Tx tag 1 (EIP-2930) OnceLock slow thunk
    0x4354480: 0x43544D2,  # Tx tag 1 closure (+0x18)
    0x434FC70: 0x434FCC2,  # Tx tag 1 closure (+0x20)
    0x435042F: 0x4350478,  # Tx tag 2 (EIP-1559) OnceLock slow thunk
    0x4354420: 0x4354472,  # Tx tag 2 closure (+0x18)
    0x434FDD0: 0x434FE22,  # Tx tag 2 closure (+0x20)
    0x4350553: 0x435059C,  # Tx tag 3 (EIP-4844) OnceLock slow thunk
    0x4354220: 0x4354272,  # Tx tag 3 closure (+0x18)
    0x434FD20: 0x434FD72,  # Tx tag 3 closure (+0x20)
    0x435050A: 0x4350553,  # Tx tag 4 (EIP-7702) OnceLock slow thunk
    0x43543C0: 0x4354412,  # Tx tag 4 closure (+0x18)
    0x4350270: 0x43502C2,  # Tx tag 4 closure (+0x20)
    0x14326A0: 0x14328B3,  # Legacy Tx::hash_slow
    0x1432A30: 0x1432BC7,  # Legacy RLP encoded length with sig
    0x14328C0: 0x1432A21,  # Legacy RLP fields length
    0x14323D0: 0x14326A0,  # Legacy RLP encode with sig (128-bit EIP-155 v)
    0x1432060: 0x14323CE,  # Legacy RLP encode fields
    0x1433260: 0x14332AA,  # Legacy BufMut::put_u8
    0x1433700: 0x143376A,  # Legacy BufMut::put_slice
    0x432A100: 0x432A467,  # EIP-2930 Tx::hash_slow
    0x14301F0: 0x14304B0,  # EIP-2930 RLP fields length
    0x43290B0: 0x43292A7,  # EIP-2930 RLP encode with sig
    0x142FAA0: 0x14301E4,  # EIP-2930 RLP encode fields + AccessList
    0x4329D90: 0x432A0F7,  # EIP-1559 Tx::hash_slow
    0x142DC20: 0x142DF30,  # EIP-1559 RLP fields length
    0x43294B0: 0x43296A7,  # EIP-1559 RLP encode with sig
    0x142D420: 0x142DC14,  # EIP-1559 RLP encode fields + AccessList
    0x43296B0: 0x4329A18,  # EIP-4844 Tx::hash_slow
    0x142B800: 0x142BBDD,  # EIP-4844 RLP fields length
    0x432A470: 0x432A674,  # EIP-4844 RLP encode with sig + type prefix
    0x142AEE0: 0x142B7FE,  # EIP-4844 RLP encode fields + AccessList + blobs
    0x4329A20: 0x4329D87,  # EIP-7702 Tx::hash_slow
    0x1428D10: 0x14290B3,  # EIP-7702 RLP fields length
    0x43292B0: 0x43294A7,  # EIP-7702 RLP encode with sig
    0x1428460: 0x1428D04,  # EIP-7702 RLP encode fields + AccessList + auth list
    0x143B2E0: 0x143B499,  # SignedAuthorization RLP length (y_parity < 0x100)
    0x143CF80: 0x143D107,  # SignedAuthorization RLP encode
    0x143C430: 0x143C57B,  # SignedAuthorization U256 RLP encode
    0x144F4E0: 0x144F62B,  # Signature r/s U256 RLP encode
    0x43BDC90: 0x43BDCDA,  # Typed Tx BufMut::put_u8
    0x43C6790: 0x43C67FA,  # Typed Tx BufMut::put_slice
    0x633A380: 0x633A460,  # OpenSSL SHA3_absorb (Keccak-256)
    0x633A460: 0x633A4D2,  # OpenSSL SHA3_squeeze (Keccak-256)
    0x633A000: 0x633A2D8,  # Keccak-f[1600] permutation
    0x633A2E0: 0x633A363,  # Keccak-f[1600] lane helper
    0x46F4510: 0x46F455D,  # [2.1] reversed qword pair create
    0x46F4560: 0x46F4611,  # [2.1] reversed qword pair visit
    0x45129B0: 0x45129FD,  # [2.2] & [6.5] Option create
    0x45141F0: 0x4514262,  # [2.2] Option<SealedHeader> visit (tag 2 = None)
    0x5AB9DC0: 0x5AB9E0D,  # [5],[6] Vec create
    0x5ABA2A0: 0x5ABA4B3,  # [5] Vec<(B256, Address)> visit
    0x37C29D0: 0x37C2A1D,  # [5] elem create
    0x37C2A20: 0x37C2A85,  # [5] elem visit
    0x5ABA4C0: 0x5ABA6D3,  # [6] Vec<0xc0B> visit
    0x37BECE0: 0x37BED3D,  # [6],[12] 0xc0B event record create
    0x37BED40: 0x37BEE61,  # [6],[12] 0xc0B event record visit (6 lanes)
    0x4514B70: 0x4514BE3,  # [6.5] Option<0x58B> visit (qword == 0 -> None)
    0x44FE290: 0x44FE2E9,  # [6.5.0] 0x58B payload create
    0x44FE2F0: 0x44FE3E2,  # [6.5.0] 0x58B payload visit (5 lanes)
    0x141BEC0: 0x141BEC6,  # Bytes create thunk
    0x141BED0: 0x141BEF3,  # Bytes visit (-> 0x141a8c0)
    0x141A8C0: 0x141A9F7,  # LE64-length + raw bytes writer
    0x5330220: 0x533026D,  # [8] BTreeSet<(u8, u64)> create
    0x53306B0: 0x5330B15,  # [8] BTreeSet<(u8, u64)> visit
    0x586A060: 0x586A0AD,  # [8] (u8, u64) elem create
    0x586A0B0: 0x586A156,  # [8] (u8, u64) elem visit
    0x4DA2E60: 0x4DA3217,  # [9] Address->qword-and-unit map visit
    0x5133940: 0x5133B54,  # [9] Address->qword-and-unit tree iterator
    0x43C6A00: 0x43C6A4D,  # [9] qword-and-unit create
    0x43C6A50: 0x43C6AB5,  # [9] qword-and-unit visit
    0x430B920: 0x430B92C,  # unit zero-byte visitor
    0x41AD060: 0x41AD066,  # unit create thunk
    0x141B7B0: 0x141B7B6,  # [11] 32B leaf create thunk
    0x141B7C0: 0x141B886,  # [11] 32B raw leaf visit
    0x57B9920: 0x57B996D,  # [12] VecDeque<0xc0B> create
    0x57B9C00: 0x57B9E96,  # [12] VecDeque<0xc0B> visit
    0x4D3E540: 0x4D3E58D,  # [13] Option<u64> create
    0x4D3EBE0: 0x4D3ECF2,  # [13] Option<u64> visit
    0x14199B0: 0x1419A59,  # qword leaf writer
    0x141B3C0: 0x141B469,  # qword leaf writer (pair [1])
    0x1419C90: 0x1419D36,  # 4-byte leaf writer
    0x1419620: 0x14196CB,  # 1-byte leaf writer
    0x1419D40: 0x1419DEB,  # bool byte leaf writer
    0x141B530: 0x141B5F6,  # 32-byte leaf writer
    0x141B9B0: 0x141BA72,  # 20-byte Address leaf writer
    0x3D5E950: 0x3D5E956,  # clock thunk -> 0x141b1e0
    0x141B1E0: 0x141B3A3,  # PackedDateTime leaf writer
    0x41AE280: 0x41AE3DB,  # 2-lane runner
    0x41ADC70: 0x41ADE81,  # 3-lane runner
    0x41AD070: 0x41AD3BF,  # 5-lane runner
    0x41ADE90: 0x41AE279,  # 6-lane runner
    0x4E1BEA0: 0x4E1C06A,  # 3-lane runner (maps [0.1], [9])
}

# Descriptor table: va -> (drop, size, align, visit, create).
DESCRIPTORS = {
    0x64A8520: (0x5635BB0, 0x26D8, 8, 0x566FF20, 0x566FE80),  # slot 31 hyper_evm
    0x64AB728: (0x56359D0, 0x1B40, 8, 0x5209100, 0x52090B0),  # [0] state
    0x646ECB0: (0x0, 0x810, 8, 0x3714D60, 0x3714D00),         # LtHash record
    0x64652C8: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # LtHash trailing qword
    0x6469120: (0x0, 0x800, 1, 0x3716040, 0x3715FF0),         # LtHash 2048B array
    0x647AD28: (0x0, 0x1, 1, 0x1419620, 0x14193F0),           # array byte leaf
    0x6488138: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # array length leaf
    0x649C998: (0x0, 0x20, 8, 0x141B7C0, 0x141B7B0),          # [0.1] B256 key
    0x649C9C0: (0x0, 0x20, 1, 0x141B530, 0x141B520),          # [0.1] B256 value
    0x649A6F0: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # [0.1] & [9] count
    0x64AB750: (0x5635980, 0x378, 8, 0x4305850, 0x4305840),   # [1] SealedHeader
    0x64AB778: (0x5638A00, 0x3B0, 8, 0x43CA260, 0x43CA200),   # [2],[3] block queue
    0x6487CB8: (0x4355CD0, 0x28, 8, 0x4305710, 0x43056C0),    # [2.0] tx-map + qword
    0x6484830: (0x4231C20, 0x20, 8, 0x3C53740, 0x3C4D910),    # [2.0.0] Address->Vec<Tx>
    0x6477070: (0x0, 0x14, 1, 0x141B9B0, 0x141B9A0),          # Address key
    0x6477098: (0x3CEF090, 0x18, 8, 0x3D679D0, 0x3D66DE0),    # Vec<0x160B>
    0x647A060: (0x3D95580, 0x160, 16, 0x3D3BCC0, 0x3D3BC00),  # Tx row
    0x64798B0: (0x0, 0xC, 4, 0x3D5E950, 0x3D5E820),           # Tx clock
    0x6479900: (0x3D59810, 0x150, 16, 0x43087C0, 0x43087B0),  # Tx 5-arm enum
    0x6479F20: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # Vec len
    0x6473FF8: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # map count / qword
    0x6482968: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # [2.0.1] qword
    0x6487CE0: (0x0, 0x10, 8, 0x46F4560, 0x46F4510),          # [2.1] reversed pair
    0x6487D08: (0x4357500, 0x378, 8, 0x45141F0, 0x45129B0),   # [2.2] Option<SealedHeader>
    0x648EB98: (0x4534290, 0x378, 8, 0x4305850, 0x4305840),   # [2.2.0] SealedHeader
    0x648E1F0: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # Option tag qword
    0x64A8458: (0x0, 0x1, 1, 0x1419D40, 0x14193F0),           # [4,7,10,14] bool
    0x64AB7A0: (0x5644420, 0x18, 8, 0x5ABA2A0, 0x5AB9DC0),    # [5] Vec<(B256, Address)>
    0x64BB300: (0x0, 0x38, 8, 0x37C2A20, 0x37C29D0),          # [5] elem
    0x646A998: (0x0, 0x20, 8, 0x141B7C0, 0x141B7B0),          # 32B field
    0x646A970: (0x0, 0x14, 1, 0x141B9B0, 0x141B9A0),          # Address field
    0x64AB7C8: (0x5641F90, 0x18, 8, 0x5ABA4C0, 0x5AB9DC0),    # [6] Vec<0xc0B>
    0x64BB328: (0x5B24640, 0xC0, 8, 0x37BED40, 0x37BECE0),    # [6] elem
    0x64B02E8: (0x57E4080, 0xC0, 8, 0x37BED40, 0x37BECE0),    # [12] elem
    0x646A948: (0x0, 0x8, 8, 0x4302E70, 0x4302E60),           # qword thunk
    0x646A9C0: (0x38FF030, 0x58, 8, 0x4514B70, 0x45129B0),    # [6.5] Option<0x58B>
    0x648EDF0: (0x4534DE0, 0x58, 8, 0x44FE2F0, 0x44FE290),    # [6.5.0] 0x58B payload
    0x648DD80: (0x0, 0x20, 1, 0x141B530, 0x141B520),          # 32B
    0x648A248: (0x0, 0x4, 4, 0x43D5B50, 0x43D5B40),           # 4B thunk
    0x648CB38: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # 8B
    0x6488520: (0x0, 0x8, 8, 0x44E99F0, 0x44E99E0),           # 8B thunk
    0x648DDA8: (0x44E1AB0, 0x20, 8, 0x141BED0, 0x141BEC0),    # Bytes
    0x64AB7F0: (0x5640C90, 0x18, 8, 0x53306B0, 0x5330220),    # [8] BTreeSet<(u8, u64)>
    0x64A4788: (0x0, 0x10, 8, 0x586A0B0, 0x586A060),          # [8] elem
    0x64A8728: (0x5643B50, 0x20, 8, 0x4DA2E60, 0x4D9DB00),    # [9] wei map
    0x649A790: (0x0, 0x14, 1, 0x41F8050, 0x43025F0),          # [9] Address thunk
    0x649CBA0: (0x0, 0x8, 8, 0x43C6A50, 0x43C6A00),           # [9] qword-and-unit
    0x6487B08: (0x0, 0x8, 8, 0x14199B0, 0x14196D0),           # [9] qword
    0x6487B30: (0x0, 0x0, 1, 0x430B920, 0x41AD060),           # [9] unit
    0x64AB818: (0x0, 0x20, 8, 0x141B7C0, 0x141B7B0),          # [11] 32B raw leaf
    0x64AB840: (0x5623D30, 0x20, 8, 0x57B9C00, 0x57B9920),    # [12] VecDeque<0xc0B>
    0x64A8340: (0x0, 0x10, 8, 0x4D3EBE0, 0x4D3E540),          # [13] Option<u64>
}

# OnceCell / OnceLock closure vtables: va -> (fn_once +0x18, fn_mut +0x20).
ONCE_VTABLES = {
    0x6487DF8: (0x4354360, 0x43CCDC0),  # OnceCell<Header>
    0x6487610: (0x4354310, 0x434FD80),  # Tx0 Legacy
    0x64874D0: (0x4354480, 0x434FC70),  # Tx1 EIP-2930
    0x64874F8: (0x4354420, 0x434FDD0),  # Tx2 EIP-1559
    0x6487638: (0x4354220, 0x434FD20),  # Tx3 EIP-4844
    0x6487660: (0x43543C0, 0x4350270),  # Tx4 EIP-7702
}

# BufMut vtables for Header/Legacy/Typed RLP encoders: va -> (put_slice +0x38, put_u8 +0x48).
BUFMUT_VTABLES = {
    0x63F44F0: (0x14278A0, 0x14272B0),  # Header RLP BufMut
    0x63F4AD0: (0x1433700, 0x1433260),  # Legacy Tx RLP BufMut
    0x64851B8: (0x43C6790, 0x43BDC90),  # Typed Tx RLP BufMut
}

# Relocated GOT slots for OnceCell, futex::Once, Header/Tx hash_slow, and Keccak-256.
HASH_GOT_REL = {
    0x64E2260: 0x5BAAFE0,  # OnceCell::initialize
    0x64EC008: 0x5BAAEF0,  # Finish::drop
    0x64DF9F0: 0x5C87D50,  # std::sys::sync::once::futex::Once::call
    0x64DF7C8: 0x633A380,  # SHA3_absorb
    0x64DF7D0: 0x633A460,  # SHA3_squeeze
    0x64DF880: 0x1426DC0,  # Header::hash_slow
    0x64DF888: 0x1427910,  # Header RLP encode
    0x64DF970: 0x14326A0,  # Legacy Tx::hash_slow
    0x64DF978: 0x1432A30,  # Legacy RLP len with sig
    0x64DF968: 0x14328C0,  # Legacy RLP fields len
    0x64DF960: 0x14323D0,  # Legacy RLP encode with sig
    0x64DF958: 0x1432060,  # Legacy RLP encode fields
    0x64DF938: 0x14301F0,  # EIP-2930 RLP fields len
    0x64DF930: 0x142FAA0,  # EIP-2930 RLP encode fields
    0x64DF920: 0x142DC20,  # EIP-1559 RLP fields len
    0x64DF918: 0x142D420,  # EIP-1559 RLP encode fields
    0x64DF900: 0x142B800,  # EIP-4844 RLP fields len
    0x64DF8F8: 0x142AEE0,  # EIP-4844 RLP encode fields
    0x64DF8B8: 0x1428D10,  # EIP-7702 RLP fields len
    0x64DF8B0: 0x143CF80,  # SignedAuthorization RLP encode
    0x64DF8A8: 0x1428460,  # EIP-7702 RLP encode fields
}

# Exact #115 jump table 0x7bec2c targets for 0x3ef3bd0 (tags 0..=4) -> (arm_va, cache_off, slow_init_va).
TX_ARMS = {
    0: (0x3EF3BE4, 0x0E8, 0x43504C1),
    1: (0x3EF3C76, 0x0F8, 0x43503E6),
    2: (0x3EF3C24, 0x108, 0x435042F),
    3: (0x3EF3C4D, 0x128, 0x4350553),
    4: (0x3EF3BFB, 0x118, 0x435050A),
}

REAL_EXEC_FNS = frozenset(
    set(FDE_RANGES)
    - {
        0x3716040,  # 2048B array helper uses SSE2 paddq (verified statically + RE-009-node115-abci-root-array2048)
        0x4305840, 0x43087B0, 0x141BEC0, 0x141B7B0, 0x41AD060,  # leaf create thunks
    }
    | {0x4302E70, 0x43D5B50, 0x44E99F0, 0x41F8050}
)

LEAF_CREATES = {
    0x14196D0, 0x14193F0, 0x141B7B0, 0x141B520, 0x141B9A0, 0x141BEC0,
    0x141A020, 0x3D5E820, 0x4305840, 0x43087B0, 0x43025F0, 0x4302E60,
    0x43D5B40, 0x44E99E0, 0x41AD060,
}

GOT_SLOTS = [
    ALLOC_SLOT, OOM_SLOT, FREE_SLOT, MEMCPY_SLOT, GROW_SLOT,
    0x64DF4A8, 0x64DF4E8, 0x64DF4F8, 0x64DF528, 0x64DF530, 0x64DF538,
    0x64DF540, 0x64DF550, 0x64DF560, 0x64DF5A0, 0x64DF5D0, 0x64DF600,
    0x64DF6B8, 0x64E4D48, 0x64E4D50,
    0x648E5D8, 0x648E5E0, 0x648E5E8, 0x648E5F0,
] + list(HASH_GOT_REL)

# Pure-Python Keccak-256 (independent reference oracle for cross-checking #115 OpenSSL Keccak).
_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
_KECCAK_RHO = (
    0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
    25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14,
)
_KECCAK_PI = (
    0, 10, 20, 5, 15, 16, 1, 11, 21, 6, 7, 17, 2,
    12, 22, 23, 8, 18, 3, 13, 14, 24, 9, 19, 4,
)
_M64 = 0xFFFFFFFFFFFFFFFF


def _rotl64(x, n):
    return ((x << n) | (x >> (64 - n))) & _M64


def keccak256(data):
    rate = 136
    pad_len = rate - (len(data) % rate)
    padded = bytearray(data) + bytearray(pad_len)
    padded[len(data)] ^= 0x01
    padded[-1] ^= 0x80
    st = [0] * 25
    for off in range(0, len(padded), rate):
        block = struct.unpack_from("<17Q", padded, off)
        for i in range(17):
            st[i] ^= block[i]
        for rc in _KECCAK_RC:
            c = [st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
            st = [st[i] ^ d[i % 5] for i in range(25)]
            b = [0] * 25
            for i in range(25):
                b[_KECCAK_PI[i]] = _rotl64(st[i], _KECCAK_RHO[i])
            st = [
                b[i] ^ ((~b[i - (i % 5) + ((i + 1) % 5)] & _M64) & b[i - (i % 5) + ((i + 2) % 5)])
                for i in range(25)
            ]
            st[0] ^= rc
    return struct.pack("<4Q", *st[:4])


def rlp_bytes(b):
    n = len(b)
    if n == 1 and b[0] < 0x80:
        return b
    if n < 56:
        return bytes([0x80 + n]) + b
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0xB7 + len(lb)]) + lb + b


def rlp_uint(v):
    if v == 0:
        return b"\x80"
    if v < 0x80:
        return bytes([v])
    b = v.to_bytes((v.bit_length() + 7) // 8, "big")
    return bytes([0x80 + len(b)]) + b


def rlp_list(items):
    body = b"".join(items)
    n = len(body)
    if n < 56:
        return bytes([0xC0 + n]) + body
    lb = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0xF7 + len(lb)]) + lb + body


# Pure-Python BLAKE3 + MessagePack reduction encoder matching node115-abci::abci_hash.
_B3_IV = (
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
    0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
)
_B3_PERM = (2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8)


def _rotr32(x, n):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _b3_g(s, a, b, c, d, mx, my):
    s[a] = (s[a] + s[b] + mx) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b] + my) & 0xFFFFFFFF
    s[d] = _rotr32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotr32(s[b] ^ s[c], 7)


def _b3_compress(cv, block, counter, blen, flags):
    m = list(struct.unpack("<16I", block))
    s = list(cv) + list(_B3_IV[:4]) + [counter & 0xFFFFFFFF, counter >> 32, blen, flags]
    for _ in range(7):
        _b3_g(s, 0, 4, 8, 12, m[0], m[1]); _b3_g(s, 1, 5, 9, 13, m[2], m[3])
        _b3_g(s, 2, 6, 10, 14, m[4], m[5]); _b3_g(s, 3, 7, 11, 15, m[6], m[7])
        _b3_g(s, 0, 5, 10, 15, m[8], m[9]); _b3_g(s, 1, 6, 11, 12, m[10], m[11])
        _b3_g(s, 2, 7, 8, 13, m[12], m[13]); _b3_g(s, 3, 4, 9, 14, m[14], m[15])
        m = [m[i] for i in _B3_PERM]
    return [(s[i] ^ s[i + 8]) & 0xFFFFFFFF for i in range(8)]


def _b3_chunk(data, counter, is_root):
    cv = list(_B3_IV)
    if not data:
        return _b3_compress(cv, b"\x00" * 64, counter, 0, 1 | 2 | (8 if is_root else 0))
    nblocks = (len(data) + 63) // 64
    for i in range(nblocks):
        chunk = data[i * 64:(i + 1) * 64]
        fl = (1 if i == 0 else 0) | (2 if i == nblocks - 1 else 0) | (8 if is_root and i == nblocks - 1 else 0)
        cv = _b3_compress(cv, chunk + b"\x00" * (64 - len(chunk)), counter, len(chunk), fl)
    return cv


def blake3(data):
    if len(data) <= 1024:
        return struct.pack("<8I", *_b3_chunk(data, 0, True))
    stack = []
    nchunks = (len(data) + 1023) // 1024
    for idx in range(nchunks):
        cv = _b3_chunk(data[idx * 1024:(idx + 1) * 1024], idx, False)
        total = idx + 1
        if idx < nchunks - 1:
            while total % 2 == 0:
                left = stack.pop()
                cv = _b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4)
                total //= 2
            stack.append(cv)
        else:
            while len(stack) > 1:
                left = stack.pop()
                cv = _b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4)
            left = stack.pop()
            return struct.pack("<8I", *_b3_compress(_B3_IV, struct.pack("<8I8I", *(left + cv)), 0, 64, 4 | 8))


def encode_reduction_tree(rows):
    out = bytearray()
    n = len(rows)
    if n < 16:
        out.append(0x90 | n)
    else:
        out.extend(struct.pack(">BH", 0xDC, n))
    for idx, val in rows:
        out.append(0x92)
        out.append(idx)
        if isinstance(val, bytes):
            out.extend(b"\xd9\x420x" + blake3(val).hex().encode("ascii"))
        else:
            out.extend(encode_reduction_tree(val))
    return bytes(out)


def reduction_root(tree):
    return blake3(encode_reduction_tree(tree))


def decode_ext(read, va):
    """Extend tools/x86_115.py decode locally for 6 ops used by OnceCell + RLP + OpenSSL Keccak."""
    w = read(va, 16)
    if w[0] == 0xF3 and w[1] == 0xA4:
        return X.Insn(va, 2, "rep_movsb", width=1)
    if w[:9] == b"\x64\x48\x8b\x04\x25\x00\x00\x00\x00":
        return X.Insn(va, 9, "mov_fs0_rax", width=8)
    pref = w[0]
    if pref in (0x66, 0xF3):
        pos = 1
        rex = 0
        if 0x40 <= w[pos] <= 0x4F:
            rex = w[pos]
            pos += 1
        if w[pos] == 0x0F:
            two = w[pos + 1]
            if pref == 0x66 and two in (0x60, 0x67, 0x68):
                modrm = w[pos + 2]
                assert (modrm >> 6) == 3, f"mem modrm at {va:#x}"
                reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
                rm = (modrm & 7) | ((rex & 1) << 3)
                op = {0x60: "punpcklbw", 0x67: "packuswb", 0x68: "punpckhbw"}[two]
                return X.Insn(va, pos + 3, op, ("x", reg), ("x", rm), width=16)
            if pref == 0xF3 and two == 0x70:
                modrm = w[pos + 2]
                assert (modrm >> 6) == 3, f"mem modrm at {va:#x}"
                reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
                rm = (modrm & 7) | ((rex & 1) << 3)
                imm8 = w[pos + 3]
                return X.Insn(va, pos + 4, "pshufhw", ("x", reg), ("x", rm), width=16, target=imm8)
    return X.decode(read, va)


class HashMachine(X.Machine):
    """Subclass of tools/x86_115.py Machine supporting architectural bsr(0), rep movsb, fs:0, and 4 SSE2 byte ops."""

    def run(self, entry, args, stack=()):
        self.regs = [X.POISON] * 16
        for reg in X.CALLEE_SAVED:
            self.regs[reg] = 0x1111111111111100 + reg
        for reg, value in args.items():
            self.regs[reg] = value
        self.regs[X.RSP] = X.STACK_TOP - 0x100
        for value in reversed(stack):
            self.push(value)
        self.push(X.RETURN_SENTINEL)
        saved = {reg: self.regs[reg] for reg in X.CALLEE_SAVED}
        top = self.regs[X.RSP]
        pc = entry
        limit = self.step_limit
        cache = self.cache
        while pc != X.RETURN_SENTINEL:
            limit -= 1
            if limit < 0:
                raise X.Halt("step limit")
            row = cache.get(pc)
            if row is None:
                row = decode_ext(self.read_code, pc)
                cache[pc] = row
            self.seen.add(pc)
            self.steps += 1
            pc = self.step_ext(row)
        if self.regs[X.RSP] != top + 8:
            raise X.Halt("unbalanced stack")
        for reg, value in saved.items():
            if self.regs[reg] != value:
                raise X.Halt("callee-saved register changed")
        return self.regs[X.RAX]

    def step_ext(self, row):
        op = row.op
        if op == "mov_fs0_rax":
            self.regs[X.RAX] = H + 0x50000
            return row.next
        if op == "bsr":
            val = self.get(row.b, row.width)
            self.zf = val == 0
            self.unsupported_flags.discard("zf")
            self.unsupported_flags.update(("cf", "of", "sf", "pf"))
            if val != 0:
                self.put(row.a, row.width, val.bit_length() - 1)
            return row.next
        if op == "rep_movsb":
            cnt = self.regs[X.RCX]
            if cnt:
                src = self.regs[X.RSI]
                dst = self.regs[X.RDI]
                self.memory.put_bytes(dst, self.memory.bytes_at(src, cnt))
                self.regs[X.RSI] = (src + cnt) & X.MASK[8]
                self.regs[X.RDI] = (dst + cnt) & X.MASK[8]
                self.regs[X.RCX] = 0
            return row.next
        if op == "punpcklbw":
            a = self.xmm[row.a[1]].to_bytes(16, "little")
            b = self.xmm[row.b[1]].to_bytes(16, "little")
            out = bytearray(16)
            for i in range(8):
                out[2 * i] = a[i]
                out[2 * i + 1] = b[i]
            self.xmm[row.a[1]] = int.from_bytes(out, "little")
            return row.next
        if op == "punpckhbw":
            a = self.xmm[row.a[1]].to_bytes(16, "little")
            b = self.xmm[row.b[1]].to_bytes(16, "little")
            out = bytearray(16)
            for i in range(8):
                out[2 * i] = a[8 + i]
                out[2 * i + 1] = b[8 + i]
            self.xmm[row.a[1]] = int.from_bytes(out, "little")
            return row.next
        if op == "pshufhw":
            src = self.xmm[row.b[1]].to_bytes(16, "little")
            imm = row.target
            words = [src[8 + 2 * i:10 + 2 * i] for i in range(4)]
            out = bytearray(src[:8])
            for i in range(4):
                out.extend(words[(imm >> (2 * i)) & 3])
            self.xmm[row.a[1]] = int.from_bytes(out, "little")
            return row.next
        if op == "packuswb":
            a = self.xmm[row.a[1]].to_bytes(16, "little")
            b = self.xmm[row.b[1]].to_bytes(16, "little")
            vals = list(struct.unpack("<8h", a)) + list(struct.unpack("<8h", b))
            out = bytes(0 if v < 0 else (255 if v > 255 else v) for v in vals)
            self.xmm[row.a[1]] = int.from_bytes(out, "little")
            return row.next
        return self.step(row)


def packed_clock_bytes(raw12):
    date, secs, frac = struct.unpack("<iII", raw12)
    year = date >> 13
    ordinal = (date >> 4) & 0x1FF
    y = year - 1
    days = 0
    if year <= 0:
        cycles = (1 - year) // 400 + 1
        y += cycles * 400
        days -= cycles * 146_097
    hundreds = y // 100
    days += ordinal + ((y * 1461) >> 2) - hundreds + (hundreds >> 2) - 719_163
    return struct.pack("<qI", days * 86_400 + secs, frac)


def check_binary_static(xi, rel):
    """Verify slot 31 binding, 138 FDEs, 52 descriptors, 9 vtables, 21 hash GOT slots, jump tables, 0x3716040."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    slot31 = slots_115.bind(xi.blob)["slots"][31]
    expect(
        slot31["slot"] == 31
        and slot31["box_field"] == "0x1108"
        and slot31["vtable"] == "0x64a8520"
        and slot31["type_size"] == 0x26D8
        and slot31["method_0"] == "0x566ff20"
        and slot31["method_1"] == "0x566fe80",
        f"slot 31 binding mismatch: {slot31}",
    )

    for va, want_end in FDE_RANGES.items():
        s, e = xi.exact_fde(va)
        expect((s, e) == (va, want_end), f"FDE {va:#x}: [{s:#x}, {e:#x}) != [{va:#x}, {want_end:#x})")

    for desc, (drop, size, align, visit, create) in DESCRIPTORS.items():
        got_drop = rel.get(desc, int.from_bytes(read_va(xi.blob, desc, 8), "little"))
        got_size = int.from_bytes(read_va(xi.blob, desc + 8, 8), "little")
        got_align = int.from_bytes(read_va(xi.blob, desc + 16, 8), "little")
        expect(got_drop == drop, f"desc {desc:#x} drop {got_drop:#x} != {drop:#x}")
        expect(got_size == size, f"desc {desc:#x} size {got_size:#x} != {size:#x}")
        expect(got_align == align, f"desc {desc:#x} align {got_align} != {align}")
        expect(rel.get(desc + 24) == visit, f"desc {desc:#x} visit {rel.get(desc + 24)} != {visit:#x}")
        expect(rel.get(desc + 32) == create, f"desc {desc:#x} create {rel.get(desc + 32)} != {create:#x}")

    for vt, (fn_once, fn_mut) in ONCE_VTABLES.items():
        expect(rel.get(vt + 0x18) == fn_once, f"once vtable {vt:#x}+0x18 {rel.get(vt + 0x18)} != {fn_once:#x}")
        expect(rel.get(vt + 0x20) == fn_mut, f"once vtable {vt:#x}+0x20 {rel.get(vt + 0x20)} != {fn_mut:#x}")

    for vt, (put_slice, put_u8) in BUFMUT_VTABLES.items():
        expect(rel.get(vt + 0x38) == put_slice, f"bufmut {vt:#x}+0x38 {rel.get(vt + 0x38)} != {put_slice:#x}")
        expect(rel.get(vt + 0x48) == put_u8, f"bufmut {vt:#x}+0x48 {rel.get(vt + 0x48)} != {put_u8:#x}")

    for slot, want in HASH_GOT_REL.items():
        expect(rel.get(slot) == want, f"GOT {slot:#x} {rel.get(slot)} != {want:#x}")

    # Static Option tag tuples 0x648e5d8 (1) and 0x648e5e8 (0).
    for tup, want_val in ((0x648E5D8, 1), (0x648E5E8, 0)):
        val_va = rel.get(tup)
        desc_va = rel.get(tup + 8)
        got_val = int.from_bytes(read_va(xi.blob, val_va, 8), "little") if val_va else None
        expect(got_val == want_val and desc_va == 0x648E1F0, f"option tuple {tup:#x}: {got_val}, {desc_va}")

    # 0x3ef3bd0 jump table 0x7bec2c (tags 0..=4).
    jt = 0x7BEC2C
    for tag, (want_arm, _, _) in TX_ARMS.items():
        off = struct.unpack("<i", read_va(xi.blob, jt + 4 * tag, 4))[0]
        expect(jt + off == want_arm, f"0x7bec2c[{tag}] -> {jt + off:#x} != {want_arm:#x}")

    # 0x5baafe0 OnceCell::initialize jump table 0x93f738 (state 0 = INCOMPLETE -> 0x5bab033).
    off0 = struct.unpack("<i", read_va(xi.blob, 0x93F738, 4))[0]
    expect(0x93F738 + off0 == 0x5BAB033, f"0x93f738[0] -> {0x93F738 + off0:#x} != 0x5bab033")

    # 0x5c87d50 futex::Once::call jump table 0x947eac (state 0=COMPLETE -> 0x5c87e6a, 3=INCOMPLETE -> 0x5c87e82).
    for state, want_t in ((0, 0x5C87E6A), (1, 0x5C87EA6), (2, 0x5C87F27), (3, 0x5C87E82)):
        off = struct.unpack("<i", read_va(xi.blob, 0x947EAC + 4 * state, 4))[0]
        expect(0x947EAC + off == want_t, f"0x947eac[{state}] -> {0x947EAC + off:#x} != {want_t:#x}")

    # 0x3716040 (2048B array helper): check descriptors 0x647ad28 & 0x6488138, count 0x800, runner 0x41ae280.
    def read_code(va, n):
        o = xi.offset(va)
        return xi.blob[o:o + n]

    ins_byte = X.decode(read_code, 0x3716181)
    ins_cnt = X.decode(read_code, 0x371620E)
    ins_len_desc = X.decode(read_code, 0x3716221)
    ins_call = X.decode(read_code, 0x3716265)
    expect(ins_byte.op == "lea" and ins_byte.b[4] == 0x647AD28, "0x3716040 byte desc 0x647ad28")
    expect(ins_cnt.op == "mov" and ins_cnt.b == ("i", 0x800), "0x3716040 count 0x800")
    expect(ins_len_desc.op == "lea" and ins_len_desc.b[4] == 0x6488138, "0x3716040 len desc 0x6488138")
    expect(ins_call.op == "call" and ins_call.target == 0x41AE280, "0x3716040 2-lane runner 0x41ae280")

    return fails


def execute_hyper_evm(xi, raw_field, heap_blobs=None, patches=None, return_mem=False):
    """Execute #115 0x566fe80 + 0x566ff20 end-to-end with real OnceLock + hash_slow + Keccak-256.

    Returns (ret_code, tree_or_None, steps[, mem_after]).
    """
    assert len(raw_field) == 0x26D8
    rel = xi.relative()
    m = HashMachine(xi, patches)
    m.real = REAL_EXEC_FNS
    m.step_limit = 2_000_000
    m.memory.reset(0x300000)

    arena = [H + 0x100000]

    def bump(size):
        p = arena[0]
        arena[0] = (p + max(size, 16) + 15) & ~15
        return p

    for s in GOT_SLOTS:
        if s in rel:
            m.memory.statics[s] = rel[s]
    for d in DESCRIPTORS:
        for off in (0, 24, 32):
            if d + off in rel:
                m.memory.statics[d + off] = rel[d + off]
    for vt in list(ONCE_VTABLES) + list(BUFMUT_VTABLES):
        for off in range(0, 0x58, 8):
            if vt + off in rel:
                m.memory.statics[vt + off] = rel[vt + off]

    def malloc_hook(cpu):
        cpu.regs[X.RAX] = bump(cpu.regs[X.RDI])

    def free_hook(cpu):
        pass

    def oom_hook(cpu):
        raise X.Halt("oom")

    def memcpy_hook(cpu):
        dst, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, n))
        cpu.regs[X.RAX] = dst

    def memset_hook(cpu):
        dst, val, n = cpu.regs[X.RDI], cpu.regs[X.RSI] & 0xFF, cpu.regs[X.RDX]
        if n:
            m.memory.put_bytes(dst, bytes([val]) * n)
        cpu.regs[X.RAX] = dst

    def grow_vec_hook(cpu):
        vec = cpu.regs[X.RDI]
        old_cap = m.memory.read(vec, 8)
        old_ptr = m.memory.read(vec + 8, 8)
        old_len = m.memory.read(vec + 16, 8)
        new_cap = max(4, old_cap * 2)
        new_ptr = bump(new_cap * 16)
        if old_len:
            m.memory.put_bytes(new_ptr, m.memory.bytes_at(old_ptr, old_len * 16))
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new_ptr)

    def grow_u8_hook(cpu):
        vec, ln, add = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        old_cap = m.memory.read(vec, 8)
        old_ptr = m.memory.read(vec + 8, 8)
        new_cap = max(old_cap * 2, ln + add + 64)
        new_ptr = bump(new_cap)
        if ln:
            m.memory.put_bytes(new_ptr, m.memory.bytes_at(old_ptr, ln))
        m.memory.write(vec, 8, new_cap)
        m.memory.write(vec + 8, 8, new_ptr)

    def leaf_extend_hook(cpu):
        vec, src, n = cpu.regs[X.RDI], cpu.regs[X.RSI], cpu.regs[X.RDX]
        cap = m.memory.read(vec, 8)
        buf = m.memory.read(vec + 8, 8)
        ln = m.memory.read(vec + 16, 8)
        if ln + n > cap:
            new_cap = max(cap * 2, ln + n + 64)
            new_buf = bump(new_cap)
            if ln:
                m.memory.put_bytes(new_buf, m.memory.bytes_at(buf, ln))
            buf = new_buf
            m.memory.write(vec, 8, new_cap)
            m.memory.write(vec + 8, 8, buf)
        if n:
            m.memory.put_bytes(buf + ln, m.memory.bytes_at(src, n))
        m.memory.write(vec + 16, 8, ln + n)
        cpu.regs[X.RAX] = 0

    def drop_hook(cpu):
        tag = m.memory.read(cpu.regs[X.RDI], 8)
        assert tag == UNCREATED, f"dropped non-placeholder: {tag:#x}"

    def make_leaf_hook(cpu):
        out = cpu.regs[X.RDI]
        vec = bump(24)
        buf = bump(4096)
        m.memory.write(vec, 8, 4096)
        m.memory.write(vec + 8, 8, buf)
        m.memory.write(vec + 16, 8, 0)
        m.memory.write(out, 8, 1 << 63)
        m.memory.write(out + 8, 8, vec)
        m.memory.write(out + 16, 8, 0)
        cpu.regs[X.RAX] = out

    def array2048_hook(cpu):
        src, node = cpu.regs[X.RDI], cpu.regs[X.RSI]
        assert m.memory.read(node + 16, 8) == 2
        children = m.memory.read(node + 8, 8)
        for idx, payload in ((0, m.memory.bytes_at(src, 0x800)), (1, struct.pack("<Q", 0x800))):
            ch = children + 24 * idx
            if m.memory.read(ch, 8) == UNCREATED:
                vec = bump(24)
                buf = bump(max(len(payload) + 64, 4096))
                m.memory.write(vec, 8, max(len(payload) + 64, 4096))
                m.memory.write(vec + 8, 8, buf)
                m.memory.write(vec + 16, 8, 0)
                m.memory.write(ch, 8, 1 << 63)
                m.memory.write(ch + 8, 8, vec)
                m.memory.write(ch + 16, 8, 0)
            vec = m.memory.read(ch + 8, 8)
            buf = m.memory.read(vec + 8, 8)
            ln = m.memory.read(vec + 16, 8)
            m.memory.put_bytes(buf + ln, payload)
            m.memory.write(vec + 16, 8, ln + len(payload))
        cpu.regs[X.RAX] = 4

    m.memory.statics[MEMCPY_SLOT] = 0x7200000000
    m.memory.statics[MEMSET_SLOT] = 0x7200000008
    m.slots[rel[ALLOC_SLOT]] = malloc_hook
    m.slots[rel[FREE_SLOT]] = free_hook
    m.slots[rel[OOM_SLOT]] = oom_hook
    m.slots[0x7200000000] = memcpy_hook
    m.slots[0x7200000008] = memset_hook
    m.slots[rel[GROW_SLOT]] = grow_vec_hook
    m.slots[rel[0x64DF4A8]] = leaf_extend_hook
    m.calls[DROP_FN] = drop_hook
    m.calls[0x1437340] = grow_u8_hook
    m.calls[0x43BD910] = grow_u8_hook
    m.slots[0x3716040] = array2048_hook
    for lc in LEAF_CREATES:
        m.slots[lc] = make_leaf_hook

    if heap_blobs:
        for addr, data in heap_blobs.items():
            m.memory.put_bytes(addr, data)

    field_va = H + 0x1000
    root_va = H + 0x4000
    m.memory.put_bytes(field_va, raw_field)

    assert m.run(0x566FE80, {X.RDI: root_va}) == root_va
    ret = m.run(0x566FF20, {X.RDI: field_va, X.RSI: root_va}) & 0xFF
    if ret != 4:
        return (ret, None, m.steps, m.memory) if return_mem else (ret, None, m.steps)

    def walk(node):
        w0 = m.memory.read(node, 8)
        w1 = m.memory.read(node + 8, 8)
        w2 = m.memory.read(node + 16, 8)
        if w0 == UNCREATED:
            return None
        if w0 == (1 << 63):
            buf_ptr = m.memory.read(w1 + 8, 8)
            ln = m.memory.read(w1 + 16, 8)
            return m.memory.bytes_at(buf_ptr, ln)
        rows = []
        for i in range(w2):
            child = walk(w1 + 24 * i)
            if child is not None:
                rows.append((i, child))
        return rows

    tree = walk(root_va)
    return (ret, tree, m.steps, m.memory) if return_mem else (ret, tree, m.steps)


def p64(v):
    return struct.pack("<Q", v)


def p32(v):
    return struct.pack("<I", v)


def make_sealed_empty():
    buf = bytearray(0x26D8)
    struct.pack_into("<Q", buf, 0x1B40 + 0x300, 2)  # [1] SealedHeader ready
    struct.pack_into("<I", buf, 0x1EC8, 2)          # [2.2] Option::None
    struct.pack_into("<I", buf, 0x2278, 2)          # [3.2] Option::None
    return bytes(buf)


def spec_empty_tree(latest_hash=bytes(32), q0_hdr=None, q1_hdr=None):
    rec = [
        (0, p64(0)),
        (1, p64(0)),
        (2, [(0, bytes(0x800)), (1, p64(0x800))]),
    ]
    state = [
        (0, [(0, [(0, rec), (1, rec), (2, rec)]), (1, p64(1))]),
        (1, [(2, p64(0))]),
    ]

    def make_q(hdr_hash):
        opt = [(1, p64(0))] if hdr_hash is None else [(0, hdr_hash), (1, p64(1))]
        return [
            (0, [(0, [(2, p64(0))]), (1, p64(0))]),
            (1, [(0, p64(0)), (1, p64(0))]),
            (2, opt),
        ]

    empty_vec = [(1, p64(0))]
    return [
        (0, state),
        (1, latest_hash),
        (2, make_q(q0_hdr)),
        (3, make_q(q1_hdr)),
        (4, b"\x00"),
        (5, empty_vec),
        (6, empty_vec),
        (7, b"\x00"),
        (8, empty_vec),
        (9, [(2, p64(0))]),
        (10, b"\x00"),
        (11, bytes(32)),
        (12, empty_vec),
        (13, [(1, p64(0))]),
        (14, b"\x00"),
    ]


def make_event_row(q0, a1, a2, h3, a4, opt=None):
    row = bytearray(0xC0)
    row[0:32] = h3
    struct.pack_into("<Q", row, 0x20, q0)
    row[0x80:0x94] = a1
    row[0x94:0xA8] = a2
    row[0xA8:0xBC] = a4
    if opt is not None:
        b32, u4, q2, q3, ptr, ln = opt
        base = 0x28
        struct.pack_into("<Q", row, base, 1)
        struct.pack_into("<Q", row, base + 0x8, ptr)
        struct.pack_into("<Q", row, base + 0x10, ln)
        row[base + 0x20:base + 0x40] = b32
        struct.pack_into("<Q", row, base + 0x40, q2)
        struct.pack_into("<Q", row, base + 0x48, q3)
        struct.pack_into("<I", row, base + 0x50, u4)
    return bytes(row)


def make_populated_fixture(tree_maps=False):
    """Build a fully populated 0x26d8-byte cached hyper_evm fixture + heap blobs + independent spec."""
    buf = bytearray(make_sealed_empty())
    heap = {}

    # Unread gap noise in [0] state & [1] header prefix.
    buf[0x00:0xF8] = b"\xaa" * 0xF8
    buf[0x908:0xA00] = b"\xbb" * 0xF8
    buf[0x1210:0x1308] = b"\xcc" * 0xF8
    buf[0x1B18:0x1B20] = b"\xdd" * 8
    buf[0x1B40:0x1B40 + 0x300] = b"\xee" * 0x300

    # [0.0] Three distinct LtHash records.
    lt_spec = []
    for idx, off in enumerate((0xF8, 0xA00, 0x1308)):
        arr = bytes(((idx + 1) * 37 + j) & 0xFF for j in range(0x800))
        w0 = 0x1000000000000001 + idx * 0x111
        w1 = 0x2000000000000002 + idx * 0x222
        buf[off:off + 0x800] = arr
        struct.pack_into("<QQ", buf, off + 0x800, w0, w1)
        lt_spec.append((idx, [(0, p64(w0)), (1, p64(w1)), (2, [(0, arr), (1, p64(0x800))])]))

    # [0.1] B256 -> B256 map (3 entries: ring wrapped OR height-1 3-node B-tree).
    sk = [bytes([0x11 + i]) * 32 for i in range(3)]
    sv = [bytes([0x21 + i]) * 32 for i in range(3)]
    if not tree_maps:
        ring_va = H + 0x10000
        ring = bytearray(4 * 0x40)
        for slot, i in ((3, 0), (0, 1), (1, 2)):
            ring[slot * 0x40:slot * 0x40 + 32] = sk[i]
            ring[slot * 0x40 + 0x20:slot * 0x40 + 0x40] = sv[i]
        heap[ring_va] = bytes(ring)
        struct.pack_into("<QQQQ", buf, 0x1B20, 4, ring_va, 3, 3)
    else:
        root_va, left_va, right_va = H + 0x10000, H + 0x10400, H + 0x10800
        left = bytearray(0x2D0)
        left[0:32], left[0x160:0x180] = sk[0], sv[0]
        struct.pack_into("<QHH", left, 0x2C0, root_va, 0, 1)
        right = bytearray(0x2D0)
        right[0:32], right[0x160:0x180] = sk[2], sv[2]
        struct.pack_into("<QHH", right, 0x2C0, root_va, 1, 1)
        root = bytearray(0x2E0)
        root[0:32], root[0x160:0x180] = sk[1], sv[1]
        struct.pack_into("<QHH4xQQ", root, 0x2C0, 0, 0, 1, left_va, right_va)
        heap[root_va], heap[left_va], heap[right_va] = bytes(root), bytes(left), bytes(right)
        struct.pack_into("<QQQQ", buf, 0x1B20, 1 << 63, root_va, 1, 3)

    state_spec = [
        (0, [(0, lt_spec), (1, p64(1))]),
        (1, [(0, b"".join(sk)), (1, b"".join(sv)), (2, p64(3))]),
    ]

    # [1] SealedHeader (+0x1b40): state=2, cached hash at +0x309.
    latest_hash = b"\x33" * 32
    struct.pack_into("<Q", buf, 0x1B40 + 0x300, 2)
    buf[0x1B40 + 0x309:0x1B40 + 0x329] = latest_hash

    # [2] Queue 0 (+0x1ec8): Address -> Vec<0x160B> with 2 users (empty vec + 5 cached txs 0..=4).
    u0, u1 = b"\x41" * 20, b"\x42" * 20
    tx_vec_va = H + 0x12000
    tx_rows = bytearray()
    exp_clocks, exp_hashes = bytearray(), bytearray()
    tx_cases = [
        (0, 0xE8, (2000 << 13) | (60 << 4) | 0xF, 10, 100, b"\x50" * 32),
        (1, 0xF8, (1970 << 13) | (1 << 4) | 0xA, 20, 200, b"\x51" * 32),
        (2, 0x108, (1969 << 13) | (365 << 4) | 0x5, 1, 300, b"\x52" * 32),
        (3, 0x128, (2000 << 13) | (60 << 4) | 0x3, 86399, 400, b"\x53" * 32),
        (4, 0x118, (1970 << 13) | (1 << 4) | 0x1, 0, 500, b"\x54" * 32),
    ]
    for tag, coff, date, secs, frac, thash in tx_cases:
        row = bytearray(0x160)
        raw_clk = struct.pack("<iII", date, secs, frac)
        row[0:12] = raw_clk
        row[12:16] = b"\xde\xad\xbe\xef"
        struct.pack_into("<Q", row, 0x10, tag)
        row[0x10 + coff:0x10 + coff + 32] = thash
        struct.pack_into("<I", row, 0x10 + coff + 0x20, 0)
        tx_rows += row
        exp_clocks += packed_clock_bytes(raw_clk)
        exp_hashes += thash
    heap[tx_vec_va] = bytes(tx_rows)

    q0 = 0x1EC8
    if not tree_maps:
        tx_map_va = H + 0x14000
        tm = bytearray(2 * 0x30)
        tm[0:20] = u0
        tm[0x30:0x30 + 20] = u1
        struct.pack_into("<QQQ", tm, 0x30 + 0x18, 5, tx_vec_va, 5)
        heap[tx_map_va] = bytes(tm)
        struct.pack_into("<QQQQ", buf, q0 + 0x378, 2, tx_map_va, 0, 2)
    else:
        tx_node_va = H + 0x14000
        tn = bytearray(0x1F0)
        tn[0x110:0x110 + 20], tn[0x110 + 20:0x110 + 40] = u0, u1
        struct.pack_into("<QQQ", tn, 0x8 + 24, 5, tx_vec_va, 5)
        struct.pack_into("<H", tn, 0x1EE, 2)
        heap[tx_node_va] = bytes(tn)
        struct.pack_into("<QQQQ", buf, q0 + 0x378, 1 << 63, tx_node_va, 0, 2)
    struct.pack_into("<Q", buf, q0 + 0x398, 0x7777)
    struct.pack_into("<QQ", buf, q0 + 0x3A0, 0xAAAA1111, 0xBBBB2222)
    q0_hdr = b"\x66" * 32
    struct.pack_into("<I", buf, q0, 0)
    struct.pack_into("<Q", buf, q0 + 0x300, 2)
    buf[q0 + 0x309:q0 + 0x329] = q0_hdr
    q0_spec = [
        (0, [
            (0, [
                (0, u0 + u1),
                (1, [(0, [(0, bytes(exp_clocks)), (1, bytes(exp_hashes))]), (1, p64(0) + p64(5))]),
                (2, p64(2)),
            ]),
            (1, p64(0x7777)),
        ]),
        (1, [(0, p64(0xBBBB2222)), (1, p64(0xAAAA1111))]),
        (2, [(0, q0_hdr), (1, p64(1))]),
    ]

    # [3] Queue 1 (+0x2278): empty map, Option::None (tag 2).
    q1 = 0x2278
    struct.pack_into("<Q", buf, q1 + 0x398, 0x8888)
    struct.pack_into("<QQ", buf, q1 + 0x3A0, 0xCCCC3333, 0xDDDD4444)
    q1_spec = [
        (0, [(0, [(2, p64(0))]), (1, p64(0x8888))]),
        (1, [(0, p64(0xDDDD4444)), (1, p64(0xCCCC3333))]),
        (2, [(1, p64(0))]),
    ]

    buf[0x26D0], buf[0x26D1], buf[0x26D2], buf[0x26D3] = 1, 0, 1, 0

    pv_va = H + 0x16000
    pv = bytearray(b"\x99" * (2 * 0x38))
    h5_0, a5_0, h5_1, a5_1 = b"\x71" * 32, b"\x72" * 20, b"\x73" * 32, b"\x74" * 20
    pv[0:32], pv[0x20:0x34] = h5_0, a5_0
    pv[0x38:0x58], pv[0x58:0x6C] = h5_1, a5_1
    heap[pv_va] = bytes(pv)
    struct.pack_into("<QQQ", buf, 0x2628, 2, pv_va, 2)
    pv_spec = [(0, [(0, h5_0 + h5_1), (1, a5_0 + a5_1)]), (1, p64(2))]

    ev_va, ev_bytes_va = H + 0x18000, H + 0x18400
    ev_bin = b"\xff\x00\xfe\xab"
    heap[ev_bytes_va] = ev_bin
    r6_0 = make_event_row(10, b"\x81" * 20, b"\x82" * 20, b"\x83" * 32, b"\x84" * 20, None)
    r6_1 = make_event_row(
        20, b"\x85" * 20, b"\x86" * 20, b"\x87" * 32, b"\x88" * 20,
        (b"\x89" * 32, 0x12345678, 30, 40, ev_bytes_va, len(ev_bin)),
    )
    heap[ev_va] = r6_0 + r6_1
    struct.pack_into("<QQQ", buf, 0x2640, 2, ev_va, 2)
    ev_spec = [
        (0, [
            (0, p64(10) + p64(20)),
            (1, b"\x81" * 20 + b"\x85" * 20),
            (2, b"\x82" * 20 + b"\x86" * 20),
            (3, b"\x83" * 32 + b"\x87" * 32),
            (4, b"\x84" * 20 + b"\x88" * 20),
            (5, [
                (0, [
                    (0, b"\x89" * 32),
                    (1, p32(0x12345678)),
                    (2, p64(30)),
                    (3, p64(40)),
                    (4, p64(len(ev_bin)) + ev_bin),
                ]),
                (1, p64(0) + p64(1)),
            ]),
        ]),
        (1, p64(2)),
    ]

    s_root_va, s_left_va, s_right_va = H + 0x1A000, H + 0x1A200, H + 0x1A400
    s_left = bytearray(b"\x55" * 0xC0)
    s_left[0] = 1
    struct.pack_into("<Q", s_left, 8, 100)
    struct.pack_into("<QHH", s_left, 0xB0, s_root_va, 0, 1)
    s_right = bytearray(b"\x66" * 0xC0)
    s_right[0] = 3
    struct.pack_into("<Q", s_right, 8, 300)
    struct.pack_into("<QHH", s_right, 0xB0, s_root_va, 1, 1)
    s_root = bytearray(b"\x77" * 0xD0)
    s_root[0] = 2
    struct.pack_into("<Q", s_root, 8, 200)
    struct.pack_into("<QHH4xQQ", s_root, 0xB0, 0, 0, 1, s_left_va, s_right_va)
    heap[s_root_va], heap[s_left_va], heap[s_right_va] = bytes(s_root), bytes(s_left), bytes(s_right)
    struct.pack_into("<QQQ", buf, 0x2698, s_root_va, 1, 3)
    set_spec = [(0, [(0, b"\x01\x02\x03"), (1, p64(100) + p64(200) + p64(300))]), (1, p64(3))]

    wa0, wa1, wv0, wv1 = b"\x91" * 20, b"\x92" * 20, 1111, 2222
    if not tree_maps:
        wei_va = H + 0x1C000
        wb = bytearray(4 * 0x20)
        wb[3 * 0x20:3 * 0x20 + 20] = wa0
        struct.pack_into("<Q", wb, 3 * 0x20 + 0x18, wv0)
        wb[0:20] = wa1
        struct.pack_into("<Q", wb, 0x18, wv1)
        heap[wei_va] = bytes(wb)
        struct.pack_into("<QQQQ", buf, 0x2678, 4, wei_va, 3, 2)
    else:
        wei_node_va = H + 0x1C000
        wn = bytearray(0x140)
        wn[0x60:0x60 + 20], wn[0x60 + 20:0x60 + 40] = wa0, wa1
        struct.pack_into("<QQ", wn, 0x8, wv0, wv1)
        struct.pack_into("<H", wn, 0x13E, 2)
        heap[wei_node_va] = bytes(wn)
        struct.pack_into("<QQQQ", buf, 0x2678, 1 << 63, wei_node_va, 0, 2)
    wei_spec = [(0, wa0 + wa1), (1, [(0, p64(wv0) + p64(wv1)), (1, b"")]), (2, p64(2))]

    hash32 = b"\xb5" * 32
    buf[0x26B0:0x26D0] = hash32

    dq_va, dq_bin_va = H + 0x1E000, H + 0x1E800
    dq_bin = b"\x01\x02\x03"
    heap[dq_bin_va] = dq_bin
    d0 = make_event_row(50, b"\xc1" * 20, b"\xc2" * 20, b"\xc3" * 32, b"\xc4" * 20, (b"\xc5" * 32, 1, 51, 52, 0, 0))
    d1 = make_event_row(60, b"\xd1" * 20, b"\xd2" * 20, b"\xd3" * 32, b"\xd4" * 20, (b"\xd5" * 32, 2, 61, 62, dq_bin_va, 3))
    dq = bytearray(4 * 0xC0)
    dq[3 * 0xC0:4 * 0xC0] = d0
    dq[0:0xC0] = d1
    heap[dq_va] = bytes(dq)
    struct.pack_into("<QQQQ", buf, 0x2658, 4, dq_va, 3, 2)
    dq_spec = [
        (0, [
            (0, p64(50) + p64(60)),
            (1, b"\xc1" * 20 + b"\xd1" * 20),
            (2, b"\xc2" * 20 + b"\xd2" * 20),
            (3, b"\xc3" * 32 + b"\xd3" * 32),
            (4, b"\xc4" * 20 + b"\xd4" * 20),
            (5, [
                (0, [
                    (0, b"\xc5" * 32 + b"\xd5" * 32),
                    (1, p32(1) + p32(2)),
                    (2, p64(51) + p64(61)),
                    (3, p64(52) + p64(62)),
                    (4, p64(0) + p64(3) + dq_bin),
                ]),
                (1, p64(1) + p64(1)),
            ]),
        ]),
        (1, p64(2)),
    ]

    struct.pack_into("<I4xQ", buf, 0x1EB8, 1, 0xDEADBEEFCAFEBABE)
    opt_spec = [(0, p64(0xDEADBEEFCAFEBABE)), (1, p64(1))]

    spec = [
        (0, state_spec),
        (1, latest_hash),
        (2, q0_spec),
        (3, q1_spec),
        (4, b"\x01"),
        (5, pv_spec),
        (6, ev_spec),
        (7, b"\x00"),
        (8, set_spec),
        (9, wei_spec),
        (10, b"\x01"),
        (11, hash32),
        (12, dq_spec),
        (13, opt_spec),
        (14, b"\x00"),
    ]
    return bytes(buf), heap, spec


def make_unsealed_hash_slow_fixture(presealed=False):
    """Build the full unsealed Header::hash_slow + 5-arm Tx::hash_slow fixture.

    Exercises:
    - [1] unsealed 23-field Header (all 8 optionals + 256-bit difficulty + 60B extra_data);
    - [2.2] unsealed Option::Some (tag=1, base_fee=Some) Header with 1B <0x80 extra_data;
    - [3.2] unsealed Option::Some (tag=0, base_fee=None) Header with 1B >=0x80 extra_data;
    - [2.0.0] 8 unsealed (state=3) Txs covering all 5 arms (Legacy cid=Some(999) Call,
      Legacy cid=None Create, Legacy cid=Some(u64::MAX) Create, EIP-2930, EIP-1559 Call,
      EIP-1559 Create, EIP-4844, EIP-7702 with SignedAuthorization y_parity=0x85 >= 0x80).
    """
    buf = bytearray(0x26D8)
    heap = {}

    # [1] Full 23-field Header at +0x1b40.
    extra_full = bytes((i * 7 + 3) & 0xFF for i in range(60))
    extra_full_va = H + 0x20000
    heap[extra_full_va] = extra_full
    diff = (
        (0x0123456789ABCDEF << 192)
        | (0xFEDCBA9876543210 << 128)
        | (0x1122334455667788 << 64)
        | 0x99AABBCCDDEEFF01
    )
    parent, ommers, benef = b"\x11" * 32, b"\x22" * 32, b"\x33" * 20
    state_r, tx_r, rcpt_r = b"\x44" * 32, b"\x55" * 32, b"\x66" * 32
    bloom = bytes((i * 13) & 0xFF for i in range(256))
    mix, nonce = b"\x77" * 32, b"\x88" * 8
    w_root, b_root, req_h, bal_h = b"\x99" * 32, b"\xaa" * 32, b"\xbb" * 32, b"\xcc" * 32
    base_fee, blob_used, excess_blob, slot_num = 1_000_000_007, 131_072, 393_216, 42_000_001
    number, gas_lim, gas_used, ts = 12_345_678, 30_000_000, 15_000_000, 1_700_000_000

    h1 = 0x1B40
    struct.pack_into("<I4xQ", buf, h1 + 0x00, 1, base_fee)
    struct.pack_into("<I4xQ", buf, h1 + 0x10, 1, blob_used)
    struct.pack_into("<I4xQ", buf, h1 + 0x20, 1, excess_blob)
    struct.pack_into("<I4xQ", buf, h1 + 0x30, 1, slot_num)
    struct.pack_into("<QQ", buf, h1 + 0x48, extra_full_va, len(extra_full))
    buf[h1 + 0x60:h1 + 0x80] = parent
    buf[h1 + 0x80:h1 + 0xA0] = ommers
    buf[h1 + 0xA0:h1 + 0xC0] = state_r
    buf[h1 + 0xC0:h1 + 0xE0] = tx_r
    buf[h1 + 0xE0:h1 + 0x100] = rcpt_r
    buf[h1 + 0x100:h1 + 0x200] = bloom
    buf[h1 + 0x200:h1 + 0x220] = diff.to_bytes(32, "little")
    struct.pack_into("<QQQQ", buf, h1 + 0x220, number, gas_lim, gas_used, ts)
    buf[h1 + 0x240:h1 + 0x260] = mix
    buf[h1 + 0x260:h1 + 0x268] = nonce
    buf[h1 + 0x268:h1 + 0x27C] = benef
    buf[h1 + 0x27C] = 1; buf[h1 + 0x27D:h1 + 0x29D] = w_root
    buf[h1 + 0x29D] = 1; buf[h1 + 0x29E:h1 + 0x2BE] = b_root
    buf[h1 + 0x2BE] = 1; buf[h1 + 0x2BF:h1 + 0x2DF] = req_h
    buf[h1 + 0x2DF] = 1; buf[h1 + 0x2E0:h1 + 0x300] = bal_h

    full_hdr_hash = keccak256(rlp_list([
        rlp_bytes(parent), rlp_bytes(ommers), rlp_bytes(benef),
        rlp_bytes(state_r), rlp_bytes(tx_r), rlp_bytes(rcpt_r),
        rlp_bytes(bloom), rlp_uint(diff), rlp_uint(number), rlp_uint(gas_lim),
        rlp_uint(gas_used), rlp_uint(ts), rlp_bytes(extra_full), rlp_bytes(mix),
        rlp_bytes(nonce), rlp_uint(base_fee), rlp_bytes(w_root), rlp_uint(blob_used),
        rlp_uint(excess_blob), rlp_bytes(b_root), rlp_bytes(req_h), rlp_bytes(bal_h),
        rlp_uint(slot_num),
    ]))
    struct.pack_into("<Q", buf, h1 + 0x300, 2 if presealed else 0)
    buf[h1 + 0x309:h1 + 0x329] = full_hdr_hash if presealed else b"\xfe" * 32

    # [2.2] Option::Some (tag=1, base_fee=Some) with 1-byte <0x80 extra_data = [0x42].
    extra_lt80_va = H + 0x20200
    heap[extra_lt80_va] = b"\x42"
    q0 = 0x1EC8
    struct.pack_into("<I4xQ", buf, q0 + 0x00, 1, base_fee)
    struct.pack_into("<QQ", buf, q0 + 0x48, extra_lt80_va, 1)
    struct.pack_into("<QQQQ", buf, q0 + 0x220, 99, 1_000_000, 500_000, 1_700_000_099)
    q0_hdr_hash = keccak256(rlp_list([
        rlp_bytes(bytes(32)), rlp_bytes(bytes(32)), rlp_bytes(bytes(20)),
        rlp_bytes(bytes(32)), rlp_bytes(bytes(32)), rlp_bytes(bytes(32)),
        rlp_bytes(bytes(256)), rlp_uint(0), rlp_uint(99), rlp_uint(1_000_000),
        rlp_uint(500_000), rlp_uint(1_700_000_099), rlp_bytes(b"\x42"),
        rlp_bytes(bytes(32)), rlp_bytes(bytes(8)), rlp_uint(base_fee),
    ]))
    struct.pack_into("<Q", buf, q0 + 0x300, 2 if presealed else 0)
    buf[q0 + 0x309:q0 + 0x329] = q0_hdr_hash if presealed else b"\xfe" * 32

    # [3.2] Option::Some (tag=0, base_fee=None) with 1-byte >=0x80 extra_data = [0x80].
    extra_ge80_va = H + 0x20300
    heap[extra_ge80_va] = b"\x80"
    q1 = 0x2278
    struct.pack_into("<QQ", buf, q1 + 0x48, extra_ge80_va, 1)
    q1_hdr_hash = keccak256(rlp_list([
        rlp_bytes(bytes(32)), rlp_bytes(bytes(32)), rlp_bytes(bytes(20)),
        rlp_bytes(bytes(32)), rlp_bytes(bytes(32)), rlp_bytes(bytes(32)),
        rlp_bytes(bytes(256)), rlp_uint(0), rlp_uint(0), rlp_uint(0),
        rlp_uint(0), rlp_uint(0), rlp_bytes(b"\x80"),
        rlp_bytes(bytes(32)), rlp_bytes(bytes(8)),
    ]))
    struct.pack_into("<Q", buf, q1 + 0x300, 2 if presealed else 0)
    buf[q1 + 0x309:q1 + 0x329] = q1_hdr_hash if presealed else b"\xfe" * 32

    # Shared Tx payload buffers (input, AccessList, blobs, SignedAuthorization).
    sig_r = (0xABCDEF0123456789 << 192) | 0xDEADBEEFCAFEBABE
    sig_s = (0x1234567890ABCDEF << 128) | 0x13579BDF2468ACE0
    val256 = (0x55AA << 200) | 0x7777
    inp = bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE])
    inp_va = H + 0x21000
    heap[inp_va] = inp

    al_keys = [b"\xc1" * 32, b"\xc2" * 32]
    al_keys_va = H + 0x21100
    heap[al_keys_va] = b"".join(al_keys)
    al_addr0, al_addr1 = b"\xd0" * 20, b"\xd1" * 20
    al_buf = bytearray(2 * 0x30)
    struct.pack_into("<QQQ", al_buf, 0, 2, al_keys_va, 2)
    al_buf[0x18:0x2C] = al_addr0
    al_buf[0x30 + 0x18:0x30 + 0x2C] = al_addr1
    al_items_va = H + 0x21200
    heap[al_items_va] = bytes(al_buf)
    rlp_al = rlp_list([
        rlp_list([rlp_bytes(al_addr0), rlp_list([rlp_bytes(k) for k in al_keys])]),
        rlp_list([rlp_bytes(al_addr1), rlp_list([])]),
    ])

    blobs = [b"\x01" + b"\x48" * 31, b"\x01" + b"\x44" * 31]
    blobs_va = H + 0x21300
    heap[blobs_va] = b"".join(blobs)

    a0_cid = (1 << 100) + 999
    a0 = bytearray(0x88)
    a0[0x00:0x20] = a0_cid.to_bytes(32, "little")
    struct.pack_into("<Q", a0, 0x20, 42)
    a0[0x28:0x3C] = b"\x77" * 20
    a0[0x40:0x60] = sig_r.to_bytes(32, "little")
    a0[0x60:0x80] = sig_s.to_bytes(32, "little")
    struct.pack_into("<Q", a0, 0x80, 0x85)
    a1 = bytearray(0x88)
    a1[0x28:0x3C] = b"\x02" * 20
    a1[0x40:0x60] = (1).to_bytes(32, "little")
    a1[0x60:0x80] = (2).to_bytes(32, "little")
    auth_va = H + 0x21400
    heap[auth_va] = bytes(a0 + a1)
    rlp_auths = rlp_list([
        rlp_list([rlp_uint(a0_cid), rlp_bytes(b"\x77" * 20), rlp_uint(42), rlp_uint(0x85), rlp_uint(sig_r), rlp_uint(sig_s)]),
        rlp_list([rlp_uint(0), rlp_bytes(b"\x02" * 20), rlp_uint(0), rlp_uint(0), rlp_uint(1), rlp_uint(2)]),
    ])

    tx_rows = bytearray()
    exp_clocks = bytearray()
    exp_tx_hashes = []

    def add_tx(idx, tag, payload, expected_hash):
        coff = TX_ARMS[tag][1]
        row = bytearray(0x160)
        raw_clk = struct.pack("<iII", (2000 << 13) | (60 << 4) | 0xF, 10 + idx, 100 + idx)
        row[0:12] = raw_clk
        row[12:16] = b"\xde\xad\xbe\xef"
        struct.pack_into("<Q", row, 0x10, tag)
        row[0x20:0x20 + len(payload)] = payload
        row[0x10 + coff:0x10 + coff + 32] = expected_hash if presealed else b"\xfe" * 32
        struct.pack_into("<I", row, 0x10 + coff + 0x20, 0 if presealed else 3)
        tx_rows.extend(row)
        exp_clocks.extend(packed_clock_bytes(raw_clk))
        exp_tx_hashes.append(expected_hash)

    # 0: Legacy cid=Some(999) Call
    p = bytearray(0xD8)
    struct.pack_into("<I4xQ", p, 0x00, 1, 999)
    struct.pack_into("<QQ", p, 0x18, inp_va, len(inp))
    p[0x30:0x40] = (20_000_000_000).to_bytes(16, "little")
    p[0x40:0x60] = val256.to_bytes(32, "little")
    struct.pack_into("<QQ", p, 0x60, 7, 21_000)
    p[0x70] = 1; p[0x71:0x85] = b"\xee" * 20
    p[0x90:0xB0] = sig_r.to_bytes(32, "little")
    p[0xB0:0xD0] = sig_s.to_bytes(32, "little")
    p[0xD0] = 1
    add_tx(0, 0, p, keccak256(rlp_list([
        rlp_uint(7), rlp_uint(20_000_000_000), rlp_uint(21_000), rlp_bytes(b"\xee" * 20),
        rlp_uint(val256), rlp_bytes(inp), rlp_uint(999 * 2 + 35 + 1), rlp_uint(sig_r), rlp_uint(sig_s),
    ])))

    # 1: Legacy cid=None Create
    p = bytearray(0xD8)
    struct.pack_into("<QQ", p, 0x18, inp_va, len(inp))
    p[0x30:0x40] = (20_000_000_000).to_bytes(16, "little")
    p[0x40:0x60] = val256.to_bytes(32, "little")
    struct.pack_into("<QQ", p, 0x60, 7, 21_000)
    p[0x90:0xB0] = sig_r.to_bytes(32, "little")
    p[0xB0:0xD0] = sig_s.to_bytes(32, "little")
    p[0xD0] = 0
    add_tx(1, 0, p, keccak256(rlp_list([
        rlp_uint(7), rlp_uint(20_000_000_000), rlp_uint(21_000), rlp_bytes(b""),
        rlp_uint(val256), rlp_bytes(inp), rlp_uint(27), rlp_uint(sig_r), rlp_uint(sig_s),
    ])))

    # 2: Legacy cid=Some(u64::MAX) Create (128-bit v carry)
    p = bytearray(0xD8)
    struct.pack_into("<I4xQ", p, 0x00, 1, (1 << 64) - 1)
    struct.pack_into("<QQ", p, 0x60, 0, 21_000)
    p[0x90:0xB0] = (1).to_bytes(32, "little")
    p[0xB0:0xD0] = (2).to_bytes(32, "little")
    p[0xD0] = 1
    add_tx(2, 0, p, keccak256(rlp_list([
        rlp_uint(0), rlp_uint(0), rlp_uint(21_000), rlp_bytes(b""),
        rlp_uint(0), rlp_bytes(b""), rlp_uint(((1 << 64) - 1) * 2 + 35 + 1), rlp_uint(1), rlp_uint(2),
    ])))

    # 3: EIP-2930
    p = bytearray(0xE8)
    p[0x00:0x20] = val256.to_bytes(32, "little")
    struct.pack_into("<QQ", p, 0x28, inp_va, len(inp))
    p[0x40:0x50] = (15_000_000_000).to_bytes(16, "little")
    struct.pack_into("<QQQ", p, 0x50, 999, 8, 50_000)
    struct.pack_into("<QQQ", p, 0x68, 2, al_items_va, 2)
    p[0x80] = 1; p[0x81:0x95] = b"\x29" * 20
    p[0xA0:0xC0] = sig_r.to_bytes(32, "little")
    p[0xC0:0xE0] = sig_s.to_bytes(32, "little")
    p[0xE0] = 1
    add_tx(3, 1, p, keccak256(b"\x01" + rlp_list([
        rlp_uint(999), rlp_uint(8), rlp_uint(15_000_000_000), rlp_uint(50_000),
        rlp_bytes(b"\x29" * 20), rlp_uint(val256), rlp_bytes(inp), rlp_al,
        rlp_uint(1), rlp_uint(sig_r), rlp_uint(sig_s),
    ])))

    # 4: EIP-1559 Call
    p = bytearray(0xF8)
    p[0x00:0x20] = val256.to_bytes(32, "little")
    struct.pack_into("<QQ", p, 0x28, inp_va, len(inp))
    p[0x40:0x50] = (30_000_000_000).to_bytes(16, "little")
    p[0x50:0x60] = (2_000_000_000).to_bytes(16, "little")
    struct.pack_into("<QQQ", p, 0x60, 999, 9, 60_000)
    struct.pack_into("<QQQ", p, 0x78, 2, al_items_va, 2)
    p[0x90] = 1; p[0x91:0xA5] = b"\x59" * 20
    p[0xB0:0xD0] = sig_r.to_bytes(32, "little")
    p[0xD0:0xF0] = sig_s.to_bytes(32, "little")
    p[0xF0] = 0
    add_tx(4, 2, p, keccak256(b"\x02" + rlp_list([
        rlp_uint(999), rlp_uint(9), rlp_uint(2_000_000_000), rlp_uint(30_000_000_000),
        rlp_uint(60_000), rlp_bytes(b"\x59" * 20), rlp_uint(val256), rlp_bytes(inp),
        rlp_al, rlp_uint(0), rlp_uint(sig_r), rlp_uint(sig_s),
    ])))

    # 5: EIP-1559 Create (empty input & AccessList)
    p = bytearray(0xF8)
    p[0x40:0x50] = (1).to_bytes(16, "little")
    struct.pack_into("<QQQ", p, 0x60, 999, 0, 21_000)
    p[0xB0:0xD0] = (1).to_bytes(32, "little")
    p[0xD0:0xF0] = (2).to_bytes(32, "little")
    p[0xF0] = 0
    add_tx(5, 2, p, keccak256(b"\x02" + rlp_list([
        rlp_uint(999), rlp_uint(0), rlp_uint(0), rlp_uint(1),
        rlp_uint(21_000), rlp_bytes(b""), rlp_uint(0), rlp_bytes(b""),
        rlp_list([]), rlp_uint(0), rlp_uint(1), rlp_uint(2),
    ])))

    # 6: EIP-4844
    p = bytearray(0x118)
    p[0x00:0x20] = val256.to_bytes(32, "little")
    struct.pack_into("<QQ", p, 0x28, inp_va, len(inp))
    p[0x40:0x50] = (40_000_000_000).to_bytes(16, "little")
    p[0x50:0x60] = (3_000_000_000).to_bytes(16, "little")
    p[0x60:0x70] = (5_000_000_000).to_bytes(16, "little")
    struct.pack_into("<QQQ", p, 0x70, 999, 10, 70_000)
    struct.pack_into("<QQQ", p, 0x88, 2, al_items_va, 2)
    struct.pack_into("<QQQ", p, 0xA0, 2, blobs_va, 2)
    p[0xB8:0xCC] = b"\x44" * 20
    p[0xD0:0xF0] = sig_r.to_bytes(32, "little")
    p[0xF0:0x110] = sig_s.to_bytes(32, "little")
    p[0x110] = 1
    add_tx(6, 3, p, keccak256(b"\x03" + rlp_list([
        rlp_uint(999), rlp_uint(10), rlp_uint(3_000_000_000), rlp_uint(40_000_000_000),
        rlp_uint(70_000), rlp_bytes(b"\x44" * 20), rlp_uint(val256), rlp_bytes(inp),
        rlp_al, rlp_uint(5_000_000_000), rlp_list([rlp_bytes(b) for b in blobs]),
        rlp_uint(1), rlp_uint(sig_r), rlp_uint(sig_s),
    ])))

    # 7: EIP-7702
    p = bytearray(0x108)
    p[0x00:0x20] = val256.to_bytes(32, "little")
    struct.pack_into("<QQ", p, 0x28, inp_va, len(inp))
    p[0x40:0x50] = (50_000_000_000).to_bytes(16, "little")
    p[0x50:0x60] = (4_000_000_000).to_bytes(16, "little")
    struct.pack_into("<QQQ", p, 0x60, 999, 11, 80_000)
    struct.pack_into("<QQQ", p, 0x78, 2, al_items_va, 2)
    struct.pack_into("<QQQ", p, 0x90, 2, auth_va, 2)
    p[0xA8:0xBC] = b"\x72" * 20
    p[0xC0:0xE0] = sig_r.to_bytes(32, "little")
    p[0xE0:0x100] = sig_s.to_bytes(32, "little")
    p[0x100] = 0
    add_tx(7, 4, p, keccak256(b"\x04" + rlp_list([
        rlp_uint(999), rlp_uint(11), rlp_uint(4_000_000_000), rlp_uint(50_000_000_000),
        rlp_uint(80_000), rlp_bytes(b"\x72" * 20), rlp_uint(val256), rlp_bytes(inp),
        rlp_al, rlp_auths, rlp_uint(0), rlp_uint(sig_r), rlp_uint(sig_s),
    ])))

    u1 = b"\x42" * 20
    tx_vec_va = H + 0x22000
    tx_map_va = H + 0x24000
    heap[tx_vec_va] = bytes(tx_rows)
    tm = bytearray(0x30)
    tm[0:20] = u1
    struct.pack_into("<QQQ", tm, 0x18, 8, tx_vec_va, 8)
    heap[tx_map_va] = bytes(tm)
    struct.pack_into("<QQQQ", buf, q0 + 0x378, 1, tx_map_va, 0, 1)

    spec = spec_empty_tree(latest_hash=full_hdr_hash, q0_hdr=q0_hdr_hash, q1_hdr=q1_hdr_hash)
    spec[2] = (
        2,
        [
            (0, [
                (0, [
                    (0, u1),
                    (1, [(0, [(0, bytes(exp_clocks)), (1, b"".join(exp_tx_hashes))]), (1, p64(8))]),
                    (2, p64(1)),
                ]),
                (1, p64(0)),
            ]),
            (1, [(0, p64(0)), (1, p64(0))]),
            (2, [(0, q0_hdr_hash), (1, p64(1))]),
        ],
    )
    meta = {
        "full_hdr_hash": full_hdr_hash,
        "q0_hdr_hash": q0_hdr_hash,
        "q1_hdr_hash": q1_hdr_hash,
        "tx_hashes": exp_tx_hashes,
        "tx_vec_va": tx_vec_va,
    }
    return bytes(buf), heap, spec, meta


ZERO_HEADER_HASH = keccak256(rlp_list([
    rlp_bytes(bytes(32)), rlp_bytes(bytes(32)), rlp_bytes(bytes(20)),
    rlp_bytes(bytes(32)), rlp_bytes(bytes(32)), rlp_bytes(bytes(32)),
    rlp_bytes(bytes(256)), rlp_uint(0), rlp_uint(0), rlp_uint(0),
    rlp_uint(0), rlp_uint(0), rlp_bytes(b""), rlp_bytes(bytes(32)),
    rlp_bytes(bytes(8)),
]))


def verify_executed(xi):
    """Execute #115 0x566fe80 + 0x566ff20 end-to-end across raw zero, cached, and full unsealed fixtures."""
    # 1) Raw all-zero 0x26d8 image -> runs real OnceCell + Header::hash_slow + Keccak-256 on [1], [2.2], [3.2]!
    raw_spec = spec_empty_tree(latest_hash=ZERO_HEADER_HASH, q0_hdr=ZERO_HEADER_HASH, q1_hdr=ZERO_HEADER_HASH)
    ret_raw, tree_raw, steps_raw, mem_raw = execute_hyper_evm(xi, bytes(0x26D8), return_mem=True)
    assert ret_raw == 4 and tree_raw == raw_spec, "raw all-zero mismatch"
    for off in (0x1B40, 0x1EC8, 0x2278):
        assert mem_raw.read(H + 0x1000 + off + 0x300, 8) == 2, f"OnceCell state not finalized at {off:#x}"
        assert mem_raw.bytes_at(H + 0x1000 + off + 0x309, 32) == ZERO_HEADER_HASH
    raw_zero_root = reduction_root(tree_raw)

    # 2) Sealed empty fixture (cached zero).
    empty_buf = make_sealed_empty()
    ret_e, tree_e, steps_e = execute_hyper_evm(xi, empty_buf)
    assert ret_e == 4 and tree_e == spec_empty_tree(), "sealed empty mismatch"

    # 3) Populated cached ring and tree fixtures.
    pop_buf, pop_heap, pop_spec = make_populated_fixture(tree_maps=False)
    ret_r, tree_r, steps_r = execute_hyper_evm(xi, pop_buf, pop_heap)
    assert ret_r == 4 and tree_r == pop_spec, "populated ring mismatch"

    tree_buf, tree_heap, tree_spec = make_populated_fixture(tree_maps=True)
    ret_t, tree_t, steps_t = execute_hyper_evm(xi, tree_buf, tree_heap)
    assert ret_t == 4 and tree_t == tree_spec == pop_spec, "populated tree mismatch"

    # 4) Full unsealed Header::hash_slow + 5-arm Tx::hash_slow fixture.
    uns_buf, uns_heap, uns_spec, uns_meta = make_unsealed_hash_slow_fixture(presealed=False)
    ret_u, tree_u, steps_u, mem_u = execute_hyper_evm(xi, uns_buf, uns_heap, return_mem=True)
    assert ret_u == 4 and tree_u == uns_spec, "unsealed hash_slow fixture mismatch"
    assert mem_u.read(H + 0x1000 + 0x1B40 + 0x300, 8) == 2
    assert mem_u.bytes_at(H + 0x1000 + 0x1B40 + 0x309, 32) == uns_meta["full_hdr_hash"]
    for idx, tag in enumerate((0, 0, 0, 1, 2, 2, 3, 4)):
        coff = TX_ARMS[tag][1]
        base = uns_meta["tx_vec_va"] + idx * 0x160 + 0x10 + coff
        assert mem_u.read(base + 0x20, 4) == 0, f"Tx[{idx}] OnceLock not finalized"
        assert mem_u.bytes_at(base, 32) == uns_meta["tx_hashes"][idx], f"Tx[{idx}] cached hash mismatch"
    uns_root = reduction_root(tree_u)

    # 5) Pre-sealed vs unsealed parity on the exact same fixture.
    pre_buf, pre_heap, pre_spec, _ = make_unsealed_hash_slow_fixture(presealed=True)
    ret_p, tree_p, steps_p = execute_hyper_evm(xi, pre_buf, pre_heap)
    assert ret_p == 4 and tree_p == pre_spec == tree_u, "pre-sealed vs unsealed parity mismatch"
    assert reduction_root(tree_p) == uns_root

    # 6) Unread-gap invariance on both cached and unsealed fixtures.
    mut_c = bytearray(pop_buf)
    for off in (0x40, 0x950, 0x1250, 0x1B1A, 0x1B40 + 0x10):
        mut_c[off] ^= 0xFF
    ret_mc, tree_mc, _ = execute_hyper_evm(xi, bytes(mut_c), pop_heap)
    assert ret_mc == 4 and tree_mc == pop_spec, "cached unread-gap invariance failed"

    mut_u = bytearray(uns_buf)
    for off in (0x40, 0x950, 0x1250, 0x1B1A, 0x1B40 + 0x309, 0x1B40 + 0x328):
        mut_u[off] ^= 0xFF
    ret_mu, tree_mu, _ = execute_hyper_evm(xi, bytes(mut_u), uns_heap)
    assert ret_mu == 4 and tree_mu == uns_spec, "unsealed unread-gap invariance failed"

    return {
        "steps_raw": steps_raw,
        "steps_empty": steps_e,
        "steps_ring": steps_r,
        "steps_tree": steps_t,
        "steps_unsealed": steps_u,
        "steps_presealed": steps_p,
        "raw_zero_root": raw_zero_root,
        "unsealed_root": uns_root,
        "unsealed_meta": uns_meta,
    }


def parse_rust_bytes32(src, const_name):
    m = re.search(rf"const {const_name}: \[u8; 32\] = \[([^\]]+)\];", src)
    if not m:
        return None
    nums = [int(x.strip(), 0) for x in m.group(1).split(",") if x.strip()]
    return bytes(nums) if len(nums) == 32 else None


def check_rust_implementation(src, root_src, test_src, exec_info):
    """Bind hyper_evm.rs constants, checkpoint_root.rs slot-31 wiring, and all 32B test pins."""
    fails = []

    def expect(cond, msg):
        if not cond:
            fails.append(msg)

    def const_int(name):
        m = re.search(rf"const {name}: (?:usize|u64|u32) = (0x[0-9a-fA-F]+|\d+);", src)
        return int(m.group(1), 0) if m else None

    want_ints = {
        "SLOT": 31, "HYPER_EVM": 0x1108, "HYPER_EVM_LEN": 0x26D8,
        "STATE": 0x0, "STATE_LEN": 0x1B40, "LATEST_BLOCK": 0x1B40,
        "PAIR_VEC": 0x2628, "EVENT_VEC": 0x2640, "PAIR_SET": 0x2698,
        "WEI_MAP_OFF": 0x2678, "HASH32": 0x26B0, "EVENT_DEQUE": 0x2658,
        "OPT_WORD": 0x1EB8, "LTHASH_LEN": 0x810, "LTHASH_ARRAY_LEN": 0x800,
        "STATE_MAP_OFF": 0x1B20, "SEALED_HEADER_LEN": 0x378, "HEADER_LEN": 0x300,
        "SEALED_STATE_OFF": 0x300, "SEALED_STATE_UNINIT": 0, "SEALED_STATE_READY": 2,
        "SEALED_HASH_OFF": 0x309, "SEALED_OPT_NONE_TAG": 2,
        "HDR_BASE_FEE": 0x000, "HDR_BLOB_GAS_USED": 0x010, "HDR_EXCESS_BLOB_GAS": 0x020,
        "HDR_SLOT_NUMBER": 0x030, "HDR_EXTRA_DATA_PTR": 0x048, "HDR_EXTRA_DATA_LEN": 0x050,
        "HDR_PARENT_HASH": 0x060, "HDR_OMMERS_HASH": 0x080, "HDR_STATE_ROOT": 0x0A0,
        "HDR_TRANSACTIONS_ROOT": 0x0C0, "HDR_RECEIPTS_ROOT": 0x0E0, "HDR_LOGS_BLOOM": 0x100,
        "HDR_DIFFICULTY": 0x200, "HDR_NUMBER": 0x220, "HDR_GAS_LIMIT": 0x228,
        "HDR_GAS_USED": 0x230, "HDR_TIMESTAMP": 0x238, "HDR_MIX_HASH": 0x240,
        "HDR_NONCE": 0x260, "HDR_BENEFICIARY": 0x268, "HDR_WITHDRAWALS_ROOT": 0x27C,
        "HDR_PARENT_BEACON_ROOT": 0x29D, "HDR_REQUESTS_HASH": 0x2BE, "HDR_BAL_HASH": 0x2DF,
        "QUEUE_LEN": 0x3B0, "QUEUE_TX_GROUP": 0x378, "QUEUE_PAIR": 0x3A0,
        "TX_ROW_STRIDE": 0x160, "TX_ENUM_OFF": 0x10, "TX_ENUM_LEN": 0x150,
        "TX_PAYLOAD_OFF": 0x10, "TX_STATE_READY": 0, "TX_STATE_UNINIT": 3,
        "ACCESS_LIST_ITEM_STRIDE": 0x30, "ACCESS_LIST_KEYS_PTR": 0x08,
        "ACCESS_LIST_KEYS_LEN": 0x10, "ACCESS_LIST_ADDR_OFF": 0x18,
        "AUTH_ITEM_STRIDE": 0x88, "AUTH_CHAIN_ID_OFF": 0x00, "AUTH_NONCE_OFF": 0x20,
        "AUTH_ADDR_OFF": 0x28, "AUTH_R_OFF": 0x40, "AUTH_S_OFF": 0x60,
        "AUTH_Y_PARITY_OFF": 0x80, "AUTH_Y_PARITY_LIMIT": 0x100,
        "PAIR_VEC_STRIDE": 0x38, "EVENT_STRIDE": 0xC0,
        "EVENT_OPT_OFF": 0x28, "EVENT_OPT_LEN": 0x58,
        "PAIR_SET_KEY_STRIDE": 0x10, "PAIR_SET_PARENT": 0xB0,
        "PAIR_SET_PARENT_IDX": 0xB8, "PAIR_SET_LEN": 0xBA, "PAIR_SET_EDGES": 0xC0,
    }
    for name, want in want_ints.items():
        got = const_int(name)
        expect(got == want, f"{name}: {got} != {want:#x}")

    expect("const QUEUES: [(u64, usize); 2] = [(2, 0x1ec8), (3, 0x2278)];" in src, "QUEUES")
    expect("const BOOLS: [(u64, usize); 4] = [(4, 0x26d0), (7, 0x26d1), (10, 0x26d2), (14, 0x26d3)];" in src, "BOOLS")
    expect("const LTHASH_OFFSETS: [usize; 3] = [0xf8, 0xa00, 0x1308];" in src, "LTHASH_OFFSETS")
    expect("const TX_CACHE_OFFSETS: [usize; 5] = [0xe8, 0xf8, 0x108, 0x128, 0x118];" in src, "TX_CACHE_OFFSETS")
    expect("const TX_SIG_OFFSETS: [usize; 5] = [0x90, 0xa0, 0xb0, 0xd0, 0xc0];" in src, "TX_SIG_OFFSETS")
    expect("const TX_TYPE_PREFIXES: [Option<u8>; 5] = [None, Some(1), Some(2), Some(3), Some(4)];" in src, "TX_TYPE_PREFIXES")

    for name, want in (
        ("STATE_HASH_MAP", (0x40, 32, 0x20, 0x2C0, 0x0, 0x160, 0x20, 0x2CA, 0x2D0)),
        ("TX_MAP", (0x30, 20, 0x18, 0x0, 0x110, 0x8, 0x18, 0x1EE, 0x1F0)),
        ("WEI_MAP", (0x20, 20, 0x18, 0x0, 0x60, 0x8, 0x8, 0x13E, 0x140)),
    ):
        m = re.search(
            rf"const {name}: Map = Map \{{\s*stride: (\w+),\s*key: (\w+),\s*offset: (\w+),\s*"
            rf"slots: \((\w+), (\w+), (\w+), (\w+), (\w+), (\w+)\),?\s*\}};",
            src,
        )
        got = tuple(int(x, 0) for x in m.groups()) if m else None
        expect(got == want, f"{name}: {got} != {want}")

    expect("mod hyper_evm;" in root_src and ".chain(hyper_evm::rows(image, allocations))" in root_src, "checkpoint_root.rs wiring")

    # Verify all 32 bytes (head + middle + tail) of every #115-pinned root/hash in tests/checkpoint_hyper_evm.rs.
    meta = exec_info["unsealed_meta"]
    want_pins = {
        "ZERO_HEADER_HASH": ZERO_HEADER_HASH,
        "RAW_ZERO_SLOT31_ROOT": exec_info["raw_zero_root"],
        "FULL_23_HEADER_HASH": meta["full_hdr_hash"],
        "UNSEALED_FIXTURE_SLOT31_ROOT": exec_info["unsealed_root"],
    }
    for name, want in want_pins.items():
        got = parse_rust_bytes32(test_src, name)
        expect(got == want, f"test pin {name}: {got.hex() if got else None} != {want.hex()}")

    return fails


def run_mutation_controls(xi, rel, rust_src, root_src, test_src, exec_info):
    """Apply 60 non-vacuous mutation controls (16 relocation, 20 executed ELF, 24 Rust source/test)."""
    # 1) 16 relocation rebinding controls (10 descriptor visits + 6 OnceLock/hash_slow/Keccak vtables & GOT).
    rel_targets = [
        ("slot 31 hyper_evm visit", 0x64A8520 + 24),
        ("[0] state visit", 0x64AB728 + 24),
        ("[1] SealedHeader visit", 0x64AB750 + 24),
        ("[2,3] block queue visit", 0x64AB778 + 24),
        ("[5] pair vec visit", 0x64AB7A0 + 24),
        ("[6] event vec visit", 0x64AB7C8 + 24),
        ("[8] pair set visit", 0x64AB7F0 + 24),
        ("[9] wei map visit", 0x64A8728 + 24),
        ("[12] event deque visit", 0x64AB840 + 24),
        ("[13] Option<u64> visit", 0x64A8340 + 24),
        ("OnceCell<Header> closure +0x20", 0x6487DF8 + 0x20),
        ("Header::hash_slow GOT", 0x64DF880),
        ("Header RLP encode GOT", 0x64DF888),
        ("futex::Once::call GOT", 0x64DF9F0),
        ("Tx4 EIP-7702 closure +0x20", 0x6487660 + 0x20),
        ("Keccak SHA3_absorb GOT", 0x64DF7C8),
    ]
    for label, slot in rel_targets:
        mut_rel = dict(rel)
        mut_rel[slot] = rel[slot] + 0x10
        assert check_binary_static(xi, mut_rel), f"relocation control missed: {label}"

    # 2) 20 executed #115 ELF byte-mutation controls (12 layout/arity + 8 inside Header/Tx hash_slow).
    pop_buf, pop_heap, pop_spec = make_populated_fixture(tree_maps=False)
    tree_buf, tree_heap, tree_spec = make_populated_fixture(tree_maps=True)
    uns_buf, uns_heap, uns_spec, _ = make_unsealed_hash_slow_fixture(presealed=False)

    elf_mutations = [
        # (label, va, old_b, new_b, mode, want_ret)
        ("hyper_evm create len 15->14", 0x566FF03, 0x0F, 0x0E, "ring", 3),
        ("hyper_evm arity check 15->14", 0x56700BF, 0x0F, 0x0E, "ring", 3),
        ("[0] LtHash[0] offset 0xf8->0xf0", 0x520914D, 0xF8, 0xF0, "ring", 4),
        ("[0.1] ring value offset 0x20->0x18", 0x4DA0B05, 0x20, 0x18, "ring", 4),
        ("[0.1] tree value offset 0x160->0x150", 0x513F05F, 0x60, 0x50, "tree", 4),
        ("[1] SealedHeader hash offset 0x309->0x308", 0x430589A, 0x09, 0x08, "ring", 4),
        ("[2.1] pair qword offset 0x8->0x0", 0x46F4593, 0x08, 0x00, "ring", 4),
        ("[2.2] Option<SealedHeader> None tag 2->3", 0x45141F9, 0x02, 0x03, "ring", 4),
        ("[5] pair vec Address offset 0x20->0x18", 0x37C2A3B, 0x20, 0x18, "ring", 4),
        ("[6] event qword offset 0x20->0x28", 0x37BED4D, 0x20, 0x28, "ring", 4),
        ("[8] BTreeSet elem qword offset 8->0", 0x586A116, 0x08, 0x00, "ring", 4),
        ("[13] Option<u64> payload offset 8->0", 0x4D3EC1B, 0x08, 0x00, "ring", 4),
        ("Header RLP slot_number tag cmp 1->2", 0x1427E68, 0x01, 0x02, "unsealed", 4),
        ("Header::hash_slow Keccak pad 0x01->0x06", 0x1426F11, 0x01, 0x06, "unsealed", 4),
        ("Legacy Tx::hash_slow EIP-155 +35->+37", 0x14325DA, 0x23, 0x25, "unsealed", 4),
        ("EIP-2930 closure type prefix 1->5", 0x434FC96, 0x01, 0x05, "unsealed", 4),
        ("EIP-1559 closure type prefix 2->6", 0x434FDF6, 0x02, 0x06, "unsealed", 4),
        ("EIP-4844 closure type prefix 3->7", 0x434FD46, 0x03, 0x07, "unsealed", 4),
        ("EIP-7702 closure type prefix 4->8", 0x4350296, 0x04, 0x08, "unsealed", 4),
        ("SignedAuth RLP y_parity offset 0x80->0x20", 0x143D02F, 0x80, 0x20, "unsealed", 4),
    ]
    fixtures = {
        "ring": (pop_buf, pop_heap, pop_spec),
        "tree": (tree_buf, tree_heap, tree_spec),
        "unsealed": (uns_buf, uns_heap, uns_spec),
    }
    for label, va, old_b, new_b, mode, want_ret in elf_mutations:
        actual = xi.blob[xi.offset(va)]
        assert actual == old_b, f"{label}: byte at {va:#x} is {actual:#x}, expected {old_b:#x}"
        buf, hp, spec = fixtures[mode]
        ret, tree, _ = execute_hyper_evm(xi, buf, hp, patches={va: new_b})
        if want_ret == 4:
            assert ret == 4 and tree != spec, f"ELF control missed: {label}"
        else:
            assert ret == want_ret and tree is None, f"ELF arity control missed: {label}"

    # 3) 24 Rust source & test pin mutation controls (20 source + 4 head/tail 32-byte root pins).
    rust_mutations = [
        ("SLOT 31->30", "const SLOT: u64 = 31;", "const SLOT: u64 = 30;", "src"),
        ("HYPER_EVM offset", "const HYPER_EVM: usize = 0x1108;", "const HYPER_EVM: usize = 0x1110;", "src"),
        ("HYPER_EVM_LEN", "const HYPER_EVM_LEN: usize = 0x26d8;", "const HYPER_EVM_LEN: usize = 0x26d0;", "src"),
        ("LTHASH_OFFSETS", "[0xf8, 0xa00, 0x1308]", "[0xf0, 0xa00, 0x1308]", "src"),
        ("STATE_HASH_MAP slots", "(0x2c0, 0x0, 0x160, 0x20, 0x2ca, 0x2d0)", "(0x2c0, 0x0, 0x150, 0x20, 0x2ca, 0x2d0)", "src"),
        ("SEALED_HASH_OFF", "const SEALED_HASH_OFF: usize = 0x309;", "const SEALED_HASH_OFF: usize = 0x308;", "src"),
        ("SEALED_STATE_UNINIT", "const SEALED_STATE_UNINIT: u64 = 0;", "const SEALED_STATE_UNINIT: u64 = 1;", "src"),
        ("HDR_BAL_HASH", "const HDR_BAL_HASH: usize = 0x2df;", "const HDR_BAL_HASH: usize = 0x2de;", "src"),
        ("HDR_SLOT_NUMBER", "const HDR_SLOT_NUMBER: usize = 0x030;", "const HDR_SLOT_NUMBER: usize = 0x038;", "src"),
        ("TX_MAP slots", "(0x0, 0x110, 0x8, 0x18, 0x1ee, 0x1f0)", "(0x0, 0x100, 0x8, 0x18, 0x1ee, 0x1f0)", "src"),
        ("TX_CACHE_OFFSETS", "[0xe8, 0xf8, 0x108, 0x128, 0x118]", "[0xe8, 0xf8, 0x108, 0x118, 0x128]", "src"),
        ("TX_STATE_UNINIT", "const TX_STATE_UNINIT: u32 = 3;", "const TX_STATE_UNINIT: u32 = 1;", "src"),
        ("TX_SIG_OFFSETS", "[0x90, 0xa0, 0xb0, 0xd0, 0xc0]", "[0x90, 0xa0, 0xb0, 0xc0, 0xd0]", "src"),
        ("TX_TYPE_PREFIXES", "[None, Some(1), Some(2), Some(3), Some(4)]", "[None, Some(1), Some(2), Some(3), Some(5)]", "src"),
        ("AUTH_ITEM_STRIDE", "const AUTH_ITEM_STRIDE: usize = 0x88;", "const AUTH_ITEM_STRIDE: usize = 0x80;", "src"),
        ("AUTH_Y_PARITY_LIMIT", "const AUTH_Y_PARITY_LIMIT: u64 = 0x100;", "const AUTH_Y_PARITY_LIMIT: u64 = 2;", "src"),
        ("PAIR_VEC_STRIDE", "const PAIR_VEC_STRIDE: usize = 0x38;", "const PAIR_VEC_STRIDE: usize = 0x30;", "src"),
        ("EVENT_STRIDE", "const EVENT_STRIDE: usize = 0xc0;", "const EVENT_STRIDE: usize = 0xb8;", "src"),
        ("PAIR_SET_LEN", "const PAIR_SET_LEN: usize = 0xba;", "const PAIR_SET_LEN: usize = 0xb8;", "src"),
        ("checkpoint_root wiring", ".chain(hyper_evm::rows(image, allocations))", "", "root"),
    ]
    for label, old, new, target_kind in rust_mutations:
        target = root_src if target_kind == "root" else rust_src
        assert old in target, f"Rust control needle missing: {label}"
        mutated = target.replace(old, new, 1)
        fails = check_rust_implementation(
            mutated if target_kind == "src" else rust_src,
            mutated if target_kind == "root" else root_src,
            test_src,
            exec_info,
        )
        assert fails, f"Rust control missed: {label}"

    # Head + tail byte mutation controls on both 32-byte #115 BLAKE3 reduction root pins in tests/checkpoint_hyper_evm.rs.
    root_pin_controls = 0
    for const_name in ("RAW_ZERO_SLOT31_ROOT", "UNSEALED_FIXTURE_SLOT31_ROOT"):
        m = re.search(rf"(const {const_name}: \[u8; 32\] = \[)([^\]]+)(\];)", test_src)
        assert m, f"missing test root pin {const_name}"
        tokens = [t.strip() for t in m.group(2).split(",") if t.strip()]
        assert len(tokens) == 32
        for pos, edge in ((0, "head"), (31, "tail")):
            mut_tokens = list(tokens)
            mut_tokens[pos] = f"0x{(int(tokens[pos], 0) ^ 0x01):02x}"
            mut_test = test_src[:m.start(2)] + ", ".join(mut_tokens) + test_src[m.end(2):]
            fails = check_rust_implementation(rust_src, root_src, mut_test, exec_info)
            assert fails, f"Test pin {edge} control missed: {const_name}"
            root_pin_controls += 1

    return len(rel_targets), len(elf_mutations), len(rust_mutations) + root_pin_controls


def main():
    parser = argparse.ArgumentParser(description="Verify compact Exchange root slot 31 (hyper_evm) against node #115.")
    parser.add_argument("--check", action="store_true", help="Run all static, executed, and mutation checks (default).")
    parser.add_argument("--cargo", action="store_true", help="Also run cargo +1.95.0 hl-node checkpoint tests.")
    args = parser.parse_args()

    blob = X.BINARY.read_bytes()
    digest = hashlib.sha256(blob).hexdigest()
    assert len(blob) == TARGET_SIZE and digest == TARGET_SHA, f"target mismatch: {len(blob)} {digest}"
    print(f"PASS: authenticated node #115 ({len(blob)} bytes, SHA-256 {digest})")

    xi = X.Image(blob)
    rel = xi.relative()
    static_fails = check_binary_static(xi, rel)
    assert not static_fails, f"static binary check failed: {static_fails}"
    print(
        f"PASS: static #115 checks (slot 31 +0x1108/0x26d8, {len(FDE_RANGES)} exact FDEs, "
        f"{len(DESCRIPTORS)} descriptors, {len(ONCE_VTABLES)} OnceCell/OnceLock vtables, "
        f"{len(BUFMUT_VTABLES)} BufMut vtables, {len(HASH_GOT_REL)} hash_slow/Keccak GOT slots, "
        f"jump tables 0x7bec2c/0x93f738/0x947eac, 0x3716040 sites)"
    )

    exec_info = verify_executed(xi)
    print(
        f"PASS: executed full #115 hyper_evm graph end-to-end (0x566fe80 + 0x566ff20, all 15 children, "
        f"real OnceCell + futex::Once + Header::hash_slow + 5-arm Tx::hash_slow + OpenSSL Keccak-256): "
        f"raw zero ({exec_info['steps_raw']} steps, root {exec_info['raw_zero_root'].hex()}), "
        f"sealed empty ({exec_info['steps_empty']} steps), populated rings ({exec_info['steps_ring']} steps), "
        f"populated trees ({exec_info['steps_tree']} steps), full unsealed hash_slow "
        f"({exec_info['steps_unsealed']} steps, root {exec_info['unsealed_root'].hex()}), "
        f"pre-sealed parity ({exec_info['steps_presealed']} steps), unread-gap invariance"
    )

    rust_src = RUST_HYPER_EVM.read_text()
    root_src = RUST_ROOT.read_text()
    test_src = RUST_TEST.read_text()
    rust_fails = check_rust_implementation(rust_src, root_src, test_src, exec_info)
    assert not rust_fails, f"Rust binding check failed: {rust_fails}"
    print("PASS: Rust implementation constants, map layouts, checkpoint_root.rs wiring, and 32B test root pins match #115")

    n_rel, n_elf, n_rust = run_mutation_controls(xi, rel, rust_src, root_src, test_src, exec_info)
    total = n_rel + n_elf + n_rust
    print(f"PASS: mutation controls rejected {total}/{total} ({n_rel} relocation, {n_elf} executed ELF, {n_rust} Rust source/test)")

    if args.cargo:
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked",
             "--manifest-path", "src/hl-node/Cargo.toml", "--lib", "checkpoint_root::hyper_evm"],
            cwd=ROOT, check=True,
        )
        subprocess.run(
            ["cargo", "+1.95.0", "test", "--offline", "--locked",
             "--manifest-path", "src/hl-node/Cargo.toml",
             "--test", "checkpoint_hyper_evm", "--test", "checkpoint_root",
             "--test", "checkpoint_locus", "--test", "checkpoint_locus_scl"],
            cwd=ROOT, check=True,
        )
        print("PASS: cargo +1.95.0 offline-locked hyper_evm unit and integration tests")


if __name__ == "__main__":
    main()
