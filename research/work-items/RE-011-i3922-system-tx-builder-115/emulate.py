#!/usr/bin/env python3
"""RE-011 #3922: offline native #115 emulation of system transaction builder 0x232dff0.

Static and offline: tools/x86_115.py decodes and interprets the pinned Linux x86-64 node #115
ELF bytes (artifacts/node/115/hl-node); no captured binary is ever executed.

Target code runs natively (no semantic hooks) for:
  - 0x232dff0..0x232e7c5 (2,005 B): system transaction builder (evm_rpc/src/evm_store.rs:627:32)
  - 0x29ba3d0..0x29bad38 (2,408 B): profiled RwLock wrapper (fast path [rsi+0x20] == 0)
  - 0x2a35640..0x2a35dde (1,950 B): SpotMeta.token_infos linear scanner & 0x20/0x22/0x00 sender
  - 0x176d6c0..0x176ec94 (5,588 B): (TransactionWire, ZeroSignature) -> EthereumTxEnvelope
  - 0x22da790..0x22da87b (  235 B): TxEnvelope::tx_hash OnceLock reader
  - 0x14326a0 / 0x29886c0 / 0x2988bb0 / 0x2987e90 / 0x29890a0 + 0x633a380: RLP + Keccak-256
  - 0x16ef450..0x16ef624 (  468 B): alloy_rpc_types_eth::Transaction<TxEnvelope>::from_transaction
  - 0x16e0b70..0x16e0bd4 (  100 B): RawVec::grow_one (stride 0x230)
  - 0x2828870..0x2828933 (  195 B): vec::IntoIter<SystemTxWire> drop
  - 0x255bc60..0x255bd35 (  213 B): Vec<Transaction> JSON writer
  - 0x22e0590..0x22e084c (  700 B): Transaction serde adapter (gasPrice suppression rule)
  - 0x299df00..0x299e067 (  359 B): Transaction outer JSON object serializer
  - 0x22d9da0..0x22da78f (2,543 B): TxEnvelope inner JSON serializer (all 5 tx types)

Hooks serve only: jemalloc (malloc/sdallocx/realloc), memcpy/memmove/memset, Bytes clone/drop
vtable, Instant::now clock telemetry (0x5c842e0 -> 0), lazy Header::hash_slow (0x43ccd70),
optional Receipt drop (0x2310540), SealedBlock body drop (0x23046c0), and panic handlers.

    python3 -B emulate.py            # print all 25 vectors as JSON lines
    python3 -B emulate.py --check    # verify bytes, FDEs, vectors.jsonl, and 11 target mutations
"""

if not __debug__:
    raise SystemExit("emulate.py must run without -O so assertions stay active")

import argparse
import json
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x  # noqa: E402

GOT_SLOTS = {
    0x64DF480: (0x6355830, "malloc"),
    0x64DF4A0: (0x635DE30, "sdallocx"),
    0x64DF588: (0x635A7A0, "realloc"),
}
PANIC_SLOTS = {
    0x64DF498: "alloc-error",
    0x64DF490: "alloc-error",
    0x64DF4C0: "panic-in-cleanup",
    0x64DF520: "panic-bounds",
    0x64DF6B8: "panic-fmt",
    0x64DF770: "panic-message",
    0x64DF830: "panic-explicit",
    0x64DF870: "panic-const",
}
MEM_IMPORTS = {0x64DF508: "memcpy", 0x64DF568: "memmove"}
FEATURE_CACHE = 0x6500098

SYS_TX_BUILDER = 0x232DFF0
VEC_SER = 0x255BC60
CLOCK_NOW = 0x5C842E0
HEADER_HASH_INIT = 0x43CCD70
RECEIPT_DROP = 0x2310540
BLOCK_TAIL_DROP = 0x23046C0
BYTES_CLONE_MARK = 0xFEEA0000
BYTES_DROP_MARK = 0xFEEB0000
MEMSET_SLOT = 0x64DF750
MEMSET_MARK = 0xFEEE0000

EXPECTED_FDES = {
    0x232DFF0: 0x232E7C5,  # 2,005 B  system tx builder (evm_store.rs:627:32)
    0x2A0B970: 0x2A0BF44,  # 1,492 B  block_system_txs caller (calls 0x232dff0 at 0x2a0bdc8)
    0x29BA3D0: 0x29BAD38,  # 2,408 B  profiled RwLock wrapper
    0x2A35640: 0x2A35DDE,  # 1,950 B  SpotMeta.token_infos sender resolver
    0x176D6C0: 0x176EC94,  # 5,588 B  (TransactionWire, Signature) -> EthereumTxEnvelope
    0x22DA790: 0x22DA87B,  #   235 B  TxEnvelope::tx_hash
    0x14326A0: 0x14328B3,  #   531 B  Legacy signed tx hash
    0x29886C0: 0x2988BA5,  # 1,253 B  EIP-2930 signed tx hash
    0x2988BB0: 0x2989095,  # 1,253 B  EIP-1559 signed tx hash
    0x2987E90: 0x29883FA,  # 1,386 B  EIP-4844 signed tx hash
    0x29890A0: 0x298960D,  # 1,389 B  EIP-7702 signed tx hash
    0x16EF450: 0x16EF624,  #   468 B  Transaction<TxEnvelope>::from_transaction
    0x16E0B70: 0x16E0BD4,  #   100 B  RawVec::grow_one (stride 0x230)
    0x43CCD70: 0x43CCDB7,  #    71 B  lazy Header OnceCell<B256> init
    0x2828870: 0x2828933,  #   195 B  vec::IntoIter<SystemTxWire> drop
    0x255BC60: 0x255BD35,  #   213 B  Vec<Transaction> JSON serializer
    0x22E0590: 0x22E084C,  #   700 B  Transaction serde adapter
    0x299DF00: 0x299E067,  #   359 B  Transaction outer JSON object writer
    0x22D9DA0: 0x22DA78F,  # 2,543 B  TxEnvelope inner JSON writer
}

EXPECTED_BYTES = {
    0x2A0BDC8: "e8 23 22 92 ff",                    # call 0x232dff0 in block_system_txs
    0x4507F0: "05" + " 00" * 15,                    # (5, 0) loop stop sentinel
    0x450F20: " 22" * 16,                           # HYPE 0x22..22 first 16 bytes
    0x5EB259: "system_txs_by_block".encode().hex(), # lock context label (19 B)
    0x232E105: "49 ff c5",                          # inc r13 (tx_index++)
    0x232E11B: "66 0f 74 05 cd 26 12 fe",           # pcmpeqb xmm0, [0x4507f0]
    0x232E2BC: "40 f6 c5 01",                       # test bpl, 1 (from presence low bit)
    0x232E2F1: "4a 83 7c 32 30 00",                 # cmp qword ptr [rdx+r14+0x30], 0 (input.len)
    0x232E36D: "e8 5e c0 68 00",                    # call 0x29ba3d0 (lock-scoped token lookup)
    0x232E3CA: "c7 44 24 30 22 22 22 22",           # HYPE 0x22..22 tail 4 bytes
    0x232E3E3: "e8 a8 c3 fa ff",                    # call 0x22da790 (tx_hash)
    0x232E456: "48 c7 84 24 28 01 00 00 00 00 00 00",  # base_fee = None
    0x232E462: "48 c7 84 24 38 01 00 00 00 00 00 00",  # block_timestamp = None
    0x232E5E3: "e8 68 0e 3c ff",                    # call 0x16ef450 (from_transaction)
    0x232E6C5: "e8 a6 e6 09 02",                    # call 0x43ccd70 (lazy block hash)
    0x2A357E0: "0f 85 cc 02 00 00",                 # jne 0x2a35ab2 (native_token tag != 1)
    0x2A35AB2: "49 0f cc",                          # bswap r12 (token_index big-endian)
    0x2A35AC6: "b3 20",                             # mov bl, 0x20 (ERC-20 system address prefix)
}

MUTATIONS = {
    # Sentinel first byte 5 -> 6: (5, 0) row is not recognized as stop sentinel
    "sentinel-5-to-6": {0x4507F0: 0x06},
    # HYPE fallback head byte 0x22 -> 0x23
    "hype-fallback-head-22-to-23": {0x450F20: 0x23},
    # HYPE fallback tail imm32 final byte (byte 19 of [0x22; 20]) 0x22 -> 0x23
    "hype-fallback-tail-22-to-23": {0x232E3D1: 0x23},
    # Explicit-from presence bit mask 1 -> 2 (test bpl, 1 -> test bpl, 2)
    "from-flag-mask-1-to-2": {0x232E2BF: 0x02},
    # Empty-input check offset +0x30 -> +0x28 (reads Bytes.ptr instead of Bytes.len)
    "input-len-offset-30-to-28": {0x232E2F5: 0x28},
    # TransactionInfo.base_fee tag 0 (None) -> 1 (Some(garbage/0)), alters EIP-1559/4844/7702 gasPrice
    "base-fee-none-to-some": {0x232E45E: 0x01},
    # TransactionInfo.block_timestamp tag 0 (None) -> 1 (Some), emits blockTimestamp key
    "timestamp-none-to-some": {0x232E46A: 0x01},
    # ERC-20 system address prefix byte 0x20 -> 0x21 in 0x2a35640
    "erc20-prefix-20-to-21": {0x2A35AC7: 0x21},
    # Invert native_token tag check in 0x2a35640 (jne -> je at 0x2a357e0)
    "native-token-check-invert": {0x2A357E1: 0x84},
    # Freeze tx_index increment (inc r13 -> 3x nop at 0x232e105)
    "tx-index-inc-to-nop": {0x232E105: 0x90, 0x232E106: 0x90, 0x232E107: 0x90},
    # Drop big-endian byte swap on token_index (bswap r12 -> 3x nop at 0x2a35ab2)
    "token-index-bswap-to-nop": {0x2A35AB2: 0x90, 0x2A35AB3: 0x90, 0x2A35AB4: 0x90},
}

H = x.HEAP_BASE
BYTES_VTABLE_ADDR = H + 0x50
VEC_IN = H + 0x100
STATE_ARC = H + 0x180
OUT_VEC = H + 0x200
BLOCK = H + 0x400
WRITER = H + 0x800
SER = H + 0x840
ROWS = H + 0x2000
DATA_BUF = H + 0x10000
STATE_INNER = H + 0x20000
SPOT_META = H + 0x22000
TOKEN_INFOS = H + 0x24000
JSON_BUF = H + 0x40000
JSON_CAP = 0x40000
BUMP = H + 0x100000


class SysTxRunner:
    def __init__(self, image, patches=None):
        m = self.m = x.Machine(image, patches or {})
        rel = image.relative()
        m.memory.statics.update(rel)
        assert rel[0x64DFA60] == FEATURE_CACHE
        m.memory.statics[FEATURE_CACHE] = 1 << 63

        roles = {"malloc": self.malloc, "sdallocx": self.free, "realloc": self.realloc}
        for slot, (target, role) in GOT_SLOTS.items():
            assert rel[slot] == target, hex(slot)
            m.slots[target] = roles[role]
        for slot, label in PANIC_SLOTS.items():
            if slot in rel:
                m.slots[rel[slot]] = self.panic(label)
        for index, slot in enumerate(MEM_IMPORTS):
            mark = 0xFEED0000 + 0x100 * index
            m.memory.statics[slot] = mark
            m.slots[mark] = self.memcpy

        # Local decoder/stepper extensions for 4 instructions needed by alloy RLP & RwLock unlock:
        #   - bsr of 0 keeps destination and sets ZF=1 (AMD/Intel behavior; RLP length uses cmov)
        #   - pshufhw (F3 0F 70) and punpckhbw (66 0F 68): LLVM SSE2 U256::to_be_bytes shuffle
        #   - lock xadd [r/m64], r64 (F0 48 0F C1): RwLock release in 0x2a35640
        #   - 32-bit cvtsi2sd xmm, r/m32: lock telemetry nanosecond conversion in 0x2a35640
        orig_run = m.run
        orig_step = m.step

        def run_with_ext(entry, args, stack=()):
            orig_decode = x.decode

            def ext_decode(read, va):
                try:
                    return orig_decode(read, va)
                except x.EvidenceError:
                    w = read(va, 16)
                    if w[0] == 0xF3:
                        pos, rex = 1, 0
                        if 0x40 <= w[pos] <= 0x4F:
                            rex = w[pos]
                            pos += 1
                        if w[pos] == 0x0F and w[pos + 1] == 0x70:
                            modrm = w[pos + 2]
                            assert (modrm >> 6) == 3
                            reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
                            rm = (modrm & 7) | ((rex & 1) << 3)
                            return x.Insn(va, pos + 4, "pshufhw", ("x", reg), ("x", rm), 16, target=w[pos + 3])
                    if w[0] == 0x66:
                        pos, rex = 1, 0
                        if 0x40 <= w[pos] <= 0x4F:
                            rex = w[pos]
                            pos += 1
                        if w[pos] == 0x0F and w[pos + 1] == 0x68:
                            modrm = w[pos + 2]
                            assert (modrm >> 6) == 3
                            reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
                            rm = (modrm & 7) | ((rex & 1) << 3)
                            return x.Insn(va, pos + 3, "punpckhbw", ("x", reg), ("x", rm), 16)
                    pos = 1 if w[0] == 0xF0 else 0
                    if 0x40 <= w[pos] <= 0x4F and (w[pos] & 8) and w[pos + 1] == 0x0F and w[pos + 2] == 0xC1:
                        rex = w[pos]
                        modrm = w[pos + 3]
                        assert (modrm >> 6) == 0 and (modrm & 7) not in (4, 5)
                        reg = ((modrm >> 3) & 7) | ((rex & 4) << 1)
                        rm = (modrm & 7) | ((rex & 1) << 3)
                        return x.Insn(va, pos + 4, "xadd", ("m", rm, None, 1, 0, False), ("r", reg), 8)
                    raise

            x.decode = ext_decode
            try:
                return orig_run(entry, args, stack)
            finally:
                x.decode = orig_decode

        def step_with_ext(row):
            if row.op == "bsr" and m.get(row.b, row.width) == 0:
                m.zf = True
                m.unsupported_flags.update(("cf", "of", "sf", "pf"))
                return row.next
            if row.op == "pshufhw":
                src = m.vector(row.b)
                words = [(src >> (64 + 16 * i)) & 0xFFFF for i in range(4)]
                high = sum(words[(row.target >> (2 * i)) & 3] << (16 * i) for i in range(4))
                m.xmm[row.a[1]] = (src & x.MASK[8]) | (high << 64)
                return row.next
            if row.op == "punpckhbw":
                left = m.xmm[row.a[1]].to_bytes(16, "little")
                right = m.vector(row.b).to_bytes(16, "little")
                m.xmm[row.a[1]] = int.from_bytes(bytes(b for p in zip(left[8:], right[8:]) for b in p), "little")
                return row.next
            if row.op == "xadd":
                old = m.get(row.a, row.width)
                add = m.get(row.b, row.width)
                res = m.add_sub(old, add, 0, row.width, False)
                m.put(row.a, row.width, res)
                m.put(row.b, row.width, old)
                return row.next
            if row.op == "cvtsi2sd" and not (m.encoding_rex(row) & 8):
                val = m.get(row.b, 4)
                sval = val - (1 << 32) if (val & x.SIGN[4]) else val
                m.set_low(row.a[1], x.to_bits(float(sval)))
                return row.next
            return orig_step(row)

        m.run = run_with_ext
        m.step = step_with_ext
        if patches:
            orig_bytes_at = m.memory.bytes_at

            def patched_bytes_at(addr, count):
                data = orig_bytes_at(addr, count)
                if m.memory.locate(addr, count)[0] is not None or addr in m.memory.statics:
                    return data
                if any(addr <= p < addr + count for p in patches):
                    buf = bytearray(data)
                    for p, val in patches.items():
                        if addr <= p < addr + count:
                            buf[p - addr] = val
                    return bytes(buf)
                return data

            m.memory.bytes_at = patched_bytes_at

        m.memory.statics[MEMSET_SLOT] = MEMSET_MARK
        m.slots[MEMSET_MARK] = self.memset
        m.slots[BYTES_CLONE_MARK] = self.bytes_clone
        m.slots[BYTES_DROP_MARK] = self.nothing
        m.calls = {
            CLOCK_NOW: self.hook_clock_now,
            HEADER_HASH_INIT: self.hook_header_hash_init,
            RECEIPT_DROP: self.hook_receipt_drop,
            BLOCK_TAIL_DROP: self.nothing,
        }
        hooked = frozenset(m.slots) | frozenset(m.calls)

        class Native:
            def __contains__(self, va):
                return va not in hooked

        m.real = Native()
        m.step_limit = 5_000_000
        self.header_inits = 0
        self.receipt_drops = 0

    def malloc(self, m):
        at = self.bump
        self.bump = (self.bump + max(m.regs[x.RDI], 1) + 15) & ~15
        m.regs[x.RAX] = at

    def free(self, m):
        pass

    def nothing(self, m):
        pass

    def realloc(self, m):
        old, size = m.regs[x.RDI], m.regs[x.RSI]
        at = self.bump
        self.bump = (self.bump + max(size, 1) + 15) & ~15
        m.memory.put_bytes(at, m.memory.bytes_at(old, size))
        m.regs[x.RAX] = at

    def memcpy(self, m):
        dst, src, count = m.regs[x.RDI], m.regs[x.RSI], m.regs[x.RDX]
        if count:
            m.memory.put_bytes(dst, m.memory.bytes_at(src, count))
        m.regs[x.RAX] = dst

    def panic(self, label):
        def hook(m):
            raise x.Panicked(label)
        return hook

    def memset(self, m):
        m.memory.put_bytes(m.regs[x.RDI], bytes([m.regs[x.RSI] & 0xFF]) * m.regs[x.RDX])
        m.regs[x.RAX] = m.regs[x.RDI]

    def bytes_clone(self, m):
        out = m.regs[x.RDI]
        data_val = m.memory.read(m.regs[x.RSI], 8)
        m.memory.put_bytes(out, struct.pack("<QQQQ", BYTES_VTABLE_ADDR, m.regs[x.RDX], m.regs[x.RCX], data_val))
        m.regs[x.RAX] = out

    def hook_clock_now(self, m):
        m.keep_rdx = True
        m.regs[x.RAX] = 0
        m.regs[x.RDX] = 0

    def hook_header_hash_init(self, m):
        self.header_inits += 1
        cell = m.regs[x.RDI]
        m.memory.write(cell, 8, 2)
        m.memory.put_bytes(cell + 9, bytes.fromhex(self.case["lazy_block_hash"]))

    def hook_receipt_drop(self, m):
        self.receipt_drops += 1

    def put_bytes_obj(self, raw_buf, off, data):
        ptr = self.data_cursor
        self.m.memory.put_bytes(ptr, data if data else b"\x00")
        self.data_cursor = (self.data_cursor + max(len(data), 1) + 15) & ~15
        struct.pack_into("<QQQQ", raw_buf, off, BYTES_VTABLE_ADDR, ptr, len(data), 0)

    def put_access_list(self, row, off, items):
        if not items:
            struct.pack_into("<QQQ", row, off, 0, 8, 0)
            return
        base = self.data_cursor
        self.data_cursor = (self.data_cursor + len(items) * 0x30 + 15) & ~15
        for i, item in enumerate(items):
            keys = [bytes.fromhex(k) for k in item["storage_keys"]]
            if keys:
                kptr = self.data_cursor
                self.m.memory.put_bytes(kptr, b"".join(keys))
                self.data_cursor = (self.data_cursor + len(keys) * 32 + 15) & ~15
            else:
                kptr = 8
            buf = bytearray(0x30)
            struct.pack_into("<QQQ", buf, 0, len(keys), kptr, len(keys))
            buf[0x18:0x2C] = bytes.fromhex(item["address"])
            self.m.memory.put_bytes(base + i * 0x30, bytes(buf))
        struct.pack_into("<QQQ", row, off, len(items), base, len(items))

    def put_auth_list(self, row, off, auths):
        if not auths:
            struct.pack_into("<QQQ", row, off, 0, 8, 0)
            return
        base = self.data_cursor
        self.data_cursor = (self.data_cursor + len(auths) * 0x80 + 15) & ~15
        for i, a in enumerate(auths):
            buf = bytearray(0x80)
            buf[0x00:0x20] = int(a["chain_id"]).to_bytes(32, "little")
            buf[0x20:0x40] = int(a["r"]).to_bytes(32, "little")
            buf[0x40:0x60] = int(a["s"]).to_bytes(32, "little")
            struct.pack_into("<Q", buf, 0x60, int(a["nonce"]))
            buf[0x68:0x7C] = bytes.fromhex(a["address"])
            buf[0x7C] = int(a["y_parity"])
            self.m.memory.put_bytes(base + i * 0x80, bytes(buf))
        struct.pack_into("<QQQ", row, off, len(auths), base, len(auths))

    def build_row(self, spec):
        row = bytearray(0x120)
        if spec.get("sentinel"):
            struct.pack_into("<QQ", row, 0, 5, 0)
            return bytes(row)
        kind = spec["kind"]
        inp = bytes.fromhex(spec.get("input", ""))
        val_bytes = int(spec.get("value", 0)).to_bytes(32, "little")
        nonce = int(spec.get("nonce", 0))
        gas_limit = int(spec.get("gas_limit", 21000))
        to_hex = spec.get("to")
        if kind == "legacy":
            struct.pack_into("<Q", row, 0, 0)
            if spec.get("chain_id") is not None:
                struct.pack_into("<QQ", row, 0x10, 1, int(spec["chain_id"]))
            self.put_bytes_obj(row, 0x20, inp)
            row[0x40:0x50] = int(spec.get("gas_price", 0)).to_bytes(16, "little")
            row[0x50:0x70] = val_bytes
            struct.pack_into("<QQ", row, 0x70, nonce, gas_limit)
            if to_hex is not None:
                row[0x80] = 1
                row[0x81:0x95] = bytes.fromhex(to_hex)
        elif kind == "eip2930":
            struct.pack_into("<Q", row, 0, 1)
            row[0x10:0x30] = val_bytes
            self.put_bytes_obj(row, 0x30, inp)
            row[0x50:0x60] = int(spec.get("gas_price", 0)).to_bytes(16, "little")
            struct.pack_into("<QQQ", row, 0x60, int(spec["chain_id"]), nonce, gas_limit)
            self.put_access_list(row, 0x78, spec.get("access_list", []))
            if to_hex is not None:
                row[0x90] = 1
                row[0x91:0xA5] = bytes.fromhex(to_hex)
        elif kind == "eip1559":
            struct.pack_into("<Q", row, 0, 2)
            row[0x10:0x30] = val_bytes
            self.put_bytes_obj(row, 0x30, inp)
            row[0x50:0x60] = int(spec.get("max_fee", 0)).to_bytes(16, "little")
            row[0x60:0x70] = int(spec.get("priority_fee", 0)).to_bytes(16, "little")
            struct.pack_into("<QQQ", row, 0x70, int(spec["chain_id"]), nonce, gas_limit)
            self.put_access_list(row, 0x88, spec.get("access_list", []))
            if to_hex is not None:
                row[0xA0] = 1
                row[0xA1:0xB5] = bytes.fromhex(to_hex)
        elif kind == "eip4844":
            struct.pack_into("<Q", row, 0, 3)
            row[0x10:0x30] = val_bytes
            self.put_bytes_obj(row, 0x30, inp)
            row[0x50:0x60] = int(spec.get("max_fee", 0)).to_bytes(16, "little")
            row[0x60:0x70] = int(spec.get("priority_fee", 0)).to_bytes(16, "little")
            row[0x70:0x80] = int(spec.get("max_fee_per_blob_gas", 0)).to_bytes(16, "little")
            struct.pack_into("<QQQ", row, 0x80, int(spec["chain_id"]), nonce, gas_limit)
            self.put_access_list(row, 0x98, spec.get("access_list", []))
            blobs = [bytes.fromhex(b) for b in spec.get("blob_hashes", [])]
            if blobs:
                bptr = self.data_cursor
                self.m.memory.put_bytes(bptr, b"".join(blobs))
                self.data_cursor = (self.data_cursor + len(blobs) * 32 + 15) & ~15
                struct.pack_into("<QQQ", row, 0xB0, len(blobs), bptr, len(blobs))
            else:
                struct.pack_into("<QQQ", row, 0xB0, 0, 8, 0)
            row[0xC8:0xDC] = bytes.fromhex(to_hex)
        elif kind == "eip7702":
            struct.pack_into("<Q", row, 0, 4)
            row[0x10:0x30] = val_bytes
            self.put_bytes_obj(row, 0x30, inp)
            row[0x50:0x60] = int(spec.get("max_fee", 0)).to_bytes(16, "little")
            row[0x60:0x70] = int(spec.get("priority_fee", 0)).to_bytes(16, "little")
            struct.pack_into("<QQQ", row, 0x70, int(spec["chain_id"]), nonce, gas_limit)
            self.put_access_list(row, 0x88, spec.get("access_list", []))
            self.put_auth_list(row, 0xA0, spec.get("authorization_list", []))
            row[0xB8:0xCC] = bytes.fromhex(to_hex)
        else:
            raise ValueError("unknown tx kind: %s" % kind)
        struct.pack_into("<Q", row, 0xE0, 0 if spec.get("has_receipt") else (1 << 63))
        if spec.get("from") is not None:
            row[0x108] = spec.get("from_flag", 1)
            row[0x109:0x11D] = bytes.fromhex(spec["from"])
        elif "from_flag" in spec:
            row[0x108] = spec["from_flag"]
        return bytes(row)

    def run_case(self, case):
        m = self.m
        mem = m.memory
        mem.reset(x.HEAP_SIZE)
        m.unsupported_flags = {"cf", "of", "zf", "sf", "pf"}
        self.bump = BUMP
        self.data_cursor = DATA_BUF
        self.case = case
        self.header_inits = 0
        self.receipt_drops = 0

        mem.put_bytes(BYTES_VTABLE_ADDR, bytes(0x30))
        mem.write(BYTES_VTABLE_ADDR + 0x00, 8, BYTES_CLONE_MARK)
        mem.write(BYTES_VTABLE_ADDR + 0x20, 8, BYTES_DROP_MARK)

        blk = bytearray(0x378)
        struct.pack_into("<Q", blk, 0x40, BYTES_VTABLE_ADDR)
        struct.pack_into("<Q", blk, 0x220, int(case["block_number"]))
        if case.get("lazy_block_hash"):
            struct.pack_into("<Q", blk, 0x300, 0)
        else:
            struct.pack_into("<Q", blk, 0x300, 2)
            blk[0x309:0x329] = bytes.fromhex(case["block_hash"])
        mem.put_bytes(BLOCK, bytes(blk))

        rows_spec = case["rows"]
        for i, sp in enumerate(rows_spec):
            mem.put_bytes(ROWS + i * 0x120, self.build_row(sp))
        vec_in = struct.pack("<QQQ", len(rows_spec), ROWS if rows_spec else 0x10, len(rows_spec))
        mem.put_bytes(VEC_IN, vec_in)
        mem.write(STATE_ARC, 8, STATE_INNER)

        state_buf = bytearray(0x1000)
        r14_off = 0x10
        struct.pack_into("<I", state_buf, r14_off + 0x128, 0x3B9ACA00)
        struct.pack_into("<Q", state_buf, r14_off + 0xB00, SPOT_META)
        mem.put_bytes(STATE_INNER, bytes(state_buf))

        token_list = list(case.get("token_list", []))
        if not token_list and case.get("tokens"):
            mx = max(case["tokens"].values()) + 1
            token_list = [None] * mx
            for addr_h, idx in case["tokens"].items():
                token_list[idx] = addr_h
        for i, addr_h in enumerate(token_list):
            ti = bytearray(0x158)
            if addr_h is not None:
                ti[0x12C] = 1
                ti[0x12D:0x141] = bytes.fromhex(addr_h)
            mem.put_bytes(TOKEN_INFOS + i * 0x158, bytes(ti))
        spot = bytearray(0x100)
        if case.get("native_token") is not None:
            struct.pack_into("<I", spot, 0x80, 1)
            struct.pack_into("<Q", spot, 0x88, int(case["native_token"]))
        struct.pack_into("<QQ", spot, 0xB0, TOKEN_INFOS, len(token_list))
        mem.put_bytes(SPOT_META, bytes(spot))

        result = {"name": case["name"], "input": {k: v for k, v in case.items() if k != "name"}}
        try:
            m.run(SYS_TX_BUILDER, {x.RDI: OUT_VEC, x.RSI: BLOCK, x.RDX: VEC_IN, x.RCX: STATE_ARC})
            out_len = mem.read(OUT_VEC + 0x10, 8)
            mem.put_bytes(JSON_BUF, bytes(64))
            mem.put_bytes(WRITER, struct.pack("<QQQQ", JSON_CAP, JSON_BUF, 0, 1 << 32))
            mem.write(SER, 8, WRITER)
            rax = m.run(VEC_SER, {x.RDI: SER, x.RSI: OUT_VEC})
            assert rax == 0, "vec serializer error: %d" % rax
            written = mem.read(WRITER + 0x10, 8)
            result["outcome"] = "ok"
            result["len"] = out_len
            result["header_inits"] = self.header_inits
            result["receipt_drops"] = self.receipt_drops
            result["json"] = mem.bytes_at(JSON_BUF, written).decode()
        except (x.Halt, x.Panicked, x.EvidenceError) as stop:
            result["outcome"] = "halt: %s" % stop
        return result


def erc20_transfer_input(recipient_hex, amount):
    return "a9059cbb" + "00" * 12 + recipient_hex + int(amount).to_bytes(32, "big").hex()


def vectors():
    user1 = "11" * 20
    user2 = "33" * 20
    tok_a = "aa" * 20
    tok_b = "bb" * 20
    tok_unknown = "cc" * 20
    exp_from = "77" * 20
    return [
        {
            "name": "empty-rows-cached-hash",
            "block_number": 42,
            "block_hash": "b1" * 32,
            "rows": [],
        },
        {
            "name": "empty-rows-lazy-hash",
            "block_number": 42,
            "lazy_block_hash": "e1" * 32,
            "rows": [],
        },
        {
            "name": "legacy-hype-native-mainnet",
            "block_number": 42,
            "block_hash": "b1" * 32,
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 21000, "to": user1, "value": 10**18, "input": "",
            }],
        },
        {
            "name": "legacy-hype-native-pre-eip155",
            "block_number": 5,
            "block_hash": "b2" * 32,
            "rows": [{
                "kind": "legacy", "chain_id": None, "nonce": 0, "gas_price": 0,
                "gas_limit": 21000, "to": user1, "value": 1, "input": "",
            }],
        },
        {
            "name": "legacy-erc20-transfer-token-150",
            "block_number": 42,
            "block_hash": "b1" * 32,
            "tokens": {tok_a: 150},
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 7, "gas_price": 0,
                "gas_limit": 200000, "to": tok_a, "value": 0,
                "input": erc20_transfer_input(user1, 123456),
            }],
        },
        {
            "name": "legacy-erc20-transfer-token-0",
            "block_number": 43,
            "block_hash": "b3" * 32,
            "tokens": {tok_a: 0},
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 200000, "to": tok_a, "value": 0,
                "input": erc20_transfer_input(user2, 1),
            }],
        },
        {
            "name": "legacy-erc20-native-token-override",
            "block_number": 44,
            "block_hash": "b4" * 32,
            "tokens": {tok_b: 150},
            "native_token": 150,
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 2, "gas_price": 0,
                "gas_limit": 200000, "to": tok_b, "value": 0,
                "input": erc20_transfer_input(user1, 999),
            }],
        },
        {
            "name": "legacy-erc20-unknown-contract",
            "block_number": 45,
            "block_hash": "b5" * 32,
            "tokens": {tok_a: 3},
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 200000, "to": tok_unknown, "value": 0,
                "input": erc20_transfer_input(user1, 50),
            }],
        },
        {
            "name": "legacy-erc20-duplicate-first-wins-skip-none",
            "block_number": 46,
            "block_hash": "b6" * 32,
            "token_list": [None, tok_a, tok_a],
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 1, "gas_price": 0,
                "gas_limit": 200000, "to": tok_a, "value": 0, "input": "01",
            }],
        },
        {
            "name": "legacy-erc20-empty-registry",
            "block_number": 47,
            "block_hash": "b7" * 32,
            "token_list": [],
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 200000, "to": tok_a, "value": 0, "input": "deadbeef",
            }],
        },
        {
            "name": "legacy-create-to-none",
            "block_number": 48,
            "block_hash": "b8" * 32,
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 500000, "to": None, "value": 0, "input": "60006000f3",
            }],
        },
        {
            "name": "legacy-explicit-from-overrides-create",
            "block_number": 49,
            "block_hash": "b9" * 32,
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 500000, "to": None, "value": 0, "input": "6000",
                "from": exp_from,
            }],
        },
        {
            "name": "legacy-explicit-from-overrides-empty-input",
            "block_number": 50,
            "block_hash": "ba" * 32,
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 21000, "to": user1, "value": 7, "input": "",
                "from": "88" * 20,
            }],
        },
        {
            "name": "legacy-explicit-from-overrides-token-registry",
            "block_number": 51,
            "block_hash": "bb" * 32,
            "tokens": {tok_a: 150},
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                "gas_limit": 200000, "to": tok_a, "value": 0,
                "input": erc20_transfer_input(user1, 10),
                "from": "99" * 20,
            }],
        },
        {
            "name": "legacy-from-flag-bit0-mask",
            "block_number": 52,
            "block_hash": "bc" * 32,
            "rows": [
                {
                    "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                    "gas_limit": 21000, "to": user1, "value": 0, "input": "",
                    "from": exp_from, "from_flag": 2,
                },
                {
                    "kind": "legacy", "chain_id": 999, "nonce": 1, "gas_price": 0,
                    "gas_limit": 21000, "to": user1, "value": 0, "input": "",
                    "from": exp_from, "from_flag": 3,
                },
            ],
        },
        {
            "name": "legacy-chain-id-zero-and-max-bounds",
            "block_number": (1 << 64) - 1,
            "block_hash": "bd" * 32,
            "rows": [
                {
                    "kind": "legacy", "chain_id": 0, "nonce": 0, "gas_price": 0,
                    "gas_limit": 21000, "to": user1, "value": 0, "input": "",
                },
                {
                    "kind": "legacy", "chain_id": (1 << 64) - 1, "nonce": (1 << 64) - 1,
                    "gas_price": (1 << 128) - 1, "gas_limit": (1 << 64) - 1,
                    "to": user1, "value": (1 << 256) - 1, "input": "",
                },
            ],
        },
        {
            "name": "legacy-single-byte-rlp-boundary",
            "block_number": 53,
            "block_hash": "be" * 32,
            "tokens": {tok_a: 0},
            "rows": [
                {
                    "kind": "legacy", "chain_id": None, "nonce": 1, "gas_price": 0x7F,
                    "gas_limit": 0x80, "to": tok_a, "value": 0x7F, "input": "7f",
                },
                {
                    "kind": "legacy", "chain_id": None, "nonce": 0x80, "gas_price": 0x80,
                    "gas_limit": 0x81, "to": tok_a, "value": 0x80, "input": "80",
                },
            ],
        },
        {
            "name": "eip2930-access-list-and-create",
            "block_number": 60,
            "block_hash": "c0" * 32,
            "rows": [
                {
                    "kind": "eip2930", "chain_id": 999, "nonce": 2, "gas_price": 100,
                    "gas_limit": 50000, "to": user2, "value": 0, "input": "",
                    "access_list": [
                        {"address": "44" * 20, "storage_keys": ["00" * 31 + "01", "ff" * 32]},
                        {"address": "55" * 20, "storage_keys": []},
                    ],
                },
                {
                    "kind": "eip2930", "chain_id": 999, "nonce": 3, "gas_price": 500,
                    "gas_limit": 100000, "to": None, "value": 0, "input": "6000",
                },
            ],
        },
        {
            "name": "eip1559-dynamic-fee-and-receipt-drop",
            "block_number": 61,
            "block_hash": "c1" * 32,
            "rows": [{
                "kind": "eip1559", "chain_id": 999, "nonce": 3,
                "max_fee": (1 << 64) + 55, "priority_fee": 100, "gas_limit": 50000,
                "to": user1, "value": 5, "input": "deadbeef",
                "from": exp_from, "has_receipt": True,
            }],
        },
        {
            "name": "eip1559-empty-input-vs-erc20",
            "block_number": 62,
            "block_hash": "c2" * 32,
            "tokens": {tok_a: 5},
            "rows": [
                {
                    "kind": "eip1559", "chain_id": 999, "nonce": 0,
                    "max_fee": 2000, "priority_fee": 10, "gas_limit": 21000,
                    "to": user1, "value": 10, "input": "",
                },
                {
                    "kind": "eip1559", "chain_id": 999, "nonce": 1,
                    "max_fee": 3000, "priority_fee": 20, "gas_limit": 80000,
                    "to": tok_a, "value": 0, "input": "0102",
                },
            ],
        },
        {
            "name": "eip4844-blobs-and-native-override",
            "block_number": 63,
            "block_hash": "c3" * 32,
            "tokens": {tok_b: 150},
            "native_token": 150,
            "rows": [{
                "kind": "eip4844", "chain_id": 999, "nonce": 2,
                "max_fee": 2000, "priority_fee": 10, "max_fee_per_blob_gas": (1 << 64) + 9,
                "gas_limit": 30000, "to": tok_b, "value": 0,
                "blob_hashes": ["01" + "ab" * 31, "01" + "cd" * 31],
                "input": "01",
            }],
        },
        {
            "name": "eip7702-auth-list-and-edge-values",
            "block_number": 64,
            "block_hash": "c4" * 32,
            "rows": [{
                "kind": "eip7702", "chain_id": 999, "nonce": 4,
                "max_fee": 3000, "priority_fee": 20, "gas_limit": 60000,
                "to": tok_unknown, "value": 9, "input": "02",
                "access_list": [{"address": "44" * 20, "storage_keys": ["12" * 32]}],
                "authorization_list": [
                    {"chain_id": 0, "address": "00" * 20, "nonce": 0, "y_parity": 0, "r": 0, "s": 0},
                    {
                        "chain_id": (1 << 256) - 1, "address": "ff" * 20, "nonce": (1 << 64) - 1,
                        "y_parity": 0xFF, "r": 1, "s": (1 << 256) - 1,
                    },
                ],
            }],
        },
        {
            "name": "sentinel-early-stop-prefix-and-lazy-hash",
            "block_number": 70,
            "lazy_block_hash": "ee" * 32,
            "rows": [
                {
                    "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                    "gas_limit": 21000, "to": user1, "value": 1, "input": "",
                },
                {"sentinel": True},
                {
                    "kind": "legacy", "chain_id": 999, "nonce": 1, "gas_price": 0,
                    "gas_limit": 21000, "to": user1, "value": 2, "input": "",
                },
            ],
        },
        {
            "name": "multi-row-mixed-block-indexing",
            "block_number": 71,
            "block_hash": "d1" * 32,
            "tokens": {tok_a: 42},
            "rows": [
                {
                    "kind": "legacy", "chain_id": 999, "nonce": 0, "gas_price": 0,
                    "gas_limit": 21000, "to": user1, "value": 100, "input": "",
                },
                {
                    "kind": "legacy", "chain_id": 999, "nonce": 1, "gas_price": 0,
                    "gas_limit": 200000, "to": tok_a, "value": 0,
                    "input": erc20_transfer_input(user1, 500),
                },
                {
                    "kind": "eip1559", "chain_id": 999, "nonce": 2,
                    "max_fee": 1000, "priority_fee": 50, "gas_limit": 50000,
                    "to": user2, "value": 3, "input": "beef",
                    "from": exp_from, "has_receipt": True,
                },
                {
                    "kind": "eip2930", "chain_id": 999, "nonce": 3, "gas_price": 250,
                    "gas_limit": 80000, "to": None, "value": 0, "input": "6001",
                },
            ],
        },
        {
            "name": "legacy-long-calldata-and-multibyte-token-index",
            "block_number": 72,
            "block_hash": "d2" * 32,
            "tokens": {tok_a: 0x0102},
            "native_token": 1,
            "rows": [{
                "kind": "legacy", "chain_id": 999, "nonce": 9, "gas_price": 0,
                "gas_limit": 300000, "to": tok_a, "value": 0, "input": "ab" * 300,
            }],
        },
    ]


def check_static(image):
    for start, end in EXPECTED_FDES.items():
        got = image.exact_fde(start)
        assert got == (start, end), (hex(start), got, hex(end))
    for va, text in EXPECTED_BYTES.items():
        want = bytes.fromhex(text)
        got = bytes(image.blob[image.offset(va):image.offset(va) + len(want)])
        assert got == want, (hex(va), got.hex(), want.hex())
    rel = image.relative()
    assert image.location(0x642DC60, rel) == ("evm_rpc/src/evm_store.rs", 627, 32)
    assert rel[0x64E22B8] == 0x176D6C0
    assert rel[0x64E21E8] == 0x16E0B70
    # Verify both jump tables in 0x232dff0
    jt1 = [0x5EA758 + struct.unpack_from("<i", image.blob, image.offset(0x5EA758 + i * 4))[0] for i in range(5)]
    jt2 = [0x5EA76C + struct.unpack_from("<i", image.blob, image.offset(0x5EA76C + i * 4))[0] for i in range(5)]
    assert jt1 == [0x232E21F, 0x232E268, 0x232E256, 0x232E239, 0x232E231], [hex(a) for a in jt1]
    assert jt2 == [0x232E4A6, 0x232E5A6, 0x232E4F8, 0x232E521, 0x232E4CF], [hex(a) for a in jt2]
    return len(EXPECTED_FDES) + len(EXPECTED_BYTES) + 5


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    image = x.load_image()
    checks = check_static(image)
    cases = vectors()
    rows = [SysTxRunner(image).run_case(c) for c in cases]
    assert all(r["outcome"] == "ok" for r in rows), [r for r in rows if r["outcome"] != "ok"]
    if not args.check:
        for r in rows:
            print(json.dumps(r, sort_keys=True))
        return 0
    print("static checks: %d passed (%d exact FDEs, %d byte/rodata pins, 5 reloc/JT/Location pins)" % (
        checks, len(EXPECTED_FDES), len(EXPECTED_BYTES)))
    expected = [json.loads(line) for line in (HERE / "vectors.jsonl").read_text().splitlines()]
    if rows != expected:
        for a, b in zip(rows, expected):
            if a != b:
                print("MISMATCH on", a.get("name"), "\n  got:", a, "\n  exp:", b)
        return 1
    print("vectors: %d rows equal to vectors.jsonl" % len(rows))
    unnoticed = 0
    for name, patch in MUTATIONS.items():
        mutated = [SysTxRunner(image, patch).run_case(c) for c in cases]
        changed = sum(a != b for a, b in zip(rows, mutated))
        print("mutation %-30s changes %2d of %d rows" % (name, changed, len(rows)))
        unnoticed += changed == 0
    return 1 if unnoticed else 0


if __name__ == "__main__":
    sys.exit(main())
