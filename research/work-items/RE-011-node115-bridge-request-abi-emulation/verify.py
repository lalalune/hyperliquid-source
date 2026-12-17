#!/usr/bin/env python3
"""RE-011 #3917: interpreted differential vectors for all 8 BridgeRequest tags (0x4526230)
and the EIP-712 Agent payload builder (0x4526e40) in Linux x86-64 node #115.

Static only. The pinned ELF (artifacts/node/115/hl-node) is read and interpreted by
tools/x86_115.py; it is never executed.

Runs real #115 bytes of:
  - 0x4526230 (BridgeRequest::inner_hash, 8-arm jump table 0x7d3708):
      tag 0: ModifyRole (Locker/Finalizer, active false/true) -> 0x457cf20 + 0x44e82d0 + real Keccak
      tag 1: ChangeDisputePeriodSeconds -> 0x44e6980 + real Keccak
      tag 2: ChangeBlockDurationMillis -> 0x44e6980 + real Keccak
      tag 3: ChangeLockerThreshold -> 0x44e6980 + real Keccak
      tag 4: UpdateValidatorSet -> 0x3676390 -> 0x3675e90 -> 0x3b5eaf0 -> 0x44e8f00 + real Keccak
      tag 5: RequestWithdrawal -> 0x44e96a0 + real Keccak
      tag 6: Unlock -> 0x3675e90 -> 0x44ea040 + real Keccak
      tag 7: InvalidateWithdrawals -> 0x44e6c40 + real Keccak
  - 0x4526e40 (BridgeRequest::to_agent_payload):
      calls real 0x4526230, real Chain::fmt 0x1778c60 + alloc::fmt::format 0x141e3a0 ("Bridge2{Chain}"),
      real word-flatten 0x4302cd0, and real Keccak-256 (0x5cda910 / 0x5cdad40) across all 4 chains
      (Local=0, Sandbox=1, Testnet=2, Mainnet=3), plus missing-contract panic at 0x648f278
      (l1/src/bridge_request.rs:83:78).

Zero crypto or ABI stubs: only allocator/libc memory functions, ContractKey/ContractLookup
(verifying exact formatted lookup key "Bridge2{Chain}" and chain mode), and panic capture are hooked.
"""
from __future__ import annotations

import argparse
import pathlib
import struct
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))

from x86_115 import (  # noqa: E402
    HEAP_BASE,
    RAX,
    RCX,
    RDI,
    RDX,
    RSI,
    SHA256,
    Machine,
    Memory,
    Panicked,
    load_image,
)

VECTORS_TSV = HERE / "vectors.tsv"
AGENT_TSV = HERE / "agent_vectors.tsv"

INNER_HASH_VA = 0x4526230
TO_AGENT_VA = 0x4526E40
PANIC_LOC_VA = 0x648F278  # l1/src/bridge_request.rs:83:78

# GOT slots & direct allocator entries
SLOT_MALLOC = 0x64DF480
SLOT_REALLOC = 0x64DF490
SLOT_ALLOC_ERR = 0x64DF498
SLOT_FREE = 0x64DF4A0
SLOT_MEMCPY = 0x64DF508
SLOT_MEMMOVE = 0x64DF568
SLOT_MEMSET = 0x64DF518
SLOT_MEMCMP = 0x64DFB50
SLOT_BCMP = 0x64DF528
SLOT_KEY_FROM_STR = 0x64DFF40
SLOT_CONTRACT_LOOKUP = 0x64E1060
SLOT_UNWRAP_FAILED = 0x64DF830
SLOT_DROP_IN_PLACE_PANIC = 0x64DF4C0
DIRECT_REALLOC = 0x635A7A0  # _rjem_realloc(ptr, size)

REQ_ADDR = HEAP_BASE + 0x1000
SET_ADDR = HEAP_BASE + 0x2000
VEC_ADDR = HEAP_BASE + 0x3000
OUT_ADDR = HEAP_BASE + 0x4000
ALLOC_START = HEAP_BASE + 0x10000

CHAINS = (
    (0, "Local", "Bridge2Local", 3, 0x66EEE),
    (1, "Sandbox", "Bridge2Sandbox", 3, 0x66EEE),
    (2, "Testnet", "Bridge2Testnet", 3, 0x66EEE),
    (3, "Mainnet", "Bridge2Mainnet", 2, 0xA4B1),
)


class Failure(RuntimeError):
    pass


def addr20(tag: int) -> bytes:
    return bytes([((tag + i * 7) & 0xFF) for i in range(20)])


def hash32(tag: int) -> bytes:
    return bytes([((tag + i * 11) & 0xFF) for i in range(32)])


class AllBut:
    def __init__(self, skip):
        self.skip = skip

    def __contains__(self, addr):
        return addr not in self.skip


class Harness:
    def __init__(self, image, relative, patches=None):
        self.image = image
        self.relative = relative
        self.m = Machine(image, patches)
        self.m.step_limit = 5_000_000
        self.mem = self.m.memory
        self.mem.reset()
        self.heap = ALLOC_START
        self.allocs: dict[int, int] = {}
        self.last_key_str: str | None = None
        self.last_lookup_mode: int | None = None
        self.contract_reply: tuple[int, bytes] = (1, bytes.fromhex("2df1c51e09aecf9cacb7bc98cb1742757f163df7"))

        for slot, target in relative.items():
            self.mem.statics[slot] = target

        # Synthetic targets for PLT/GOT externs (libc/jemalloc) that aren't R_X86_64_RELATIVE
        ext_hooks = (
            (SLOT_MALLOC, 0xF000_0010, self._malloc),
            (SLOT_REALLOC, 0xF000_0020, self._realloc),
            (SLOT_FREE, 0xF000_0030, self._free),
            (SLOT_MEMCPY, 0xF000_0040, self._memcpy),
            (SLOT_MEMMOVE, 0xF000_0050, self._memcpy),
            (SLOT_MEMSET, 0xF000_0060, self._memset),
            (SLOT_MEMCMP, 0xF000_0070, self._memcmp),
            (SLOT_BCMP, 0xF000_0080, self._memcmp),
            (SLOT_ALLOC_ERR, 0xF000_0090, self._alloc_err),
        )
        hooks: dict[int, object] = {}
        for slot, syn, fn in ext_hooks:
            target = relative.get(slot, syn)
            self.mem.statics[slot] = target
            hooks[target] = fn

        # Relative-relocated hooks: contract key/lookup + unwrap_failed panic
        for slot, fn in (
            (SLOT_KEY_FROM_STR, self._key_from_str),
            (SLOT_CONTRACT_LOOKUP, self._contract_lookup),
            (SLOT_UNWRAP_FAILED, self._unwrap_failed),
        ):
            target = relative[slot]
            hooks[target] = fn
        hooks[DIRECT_REALLOC] = self._realloc

        self.m.calls = dict(hooks)
        self.m.slots = dict(hooks)
        self.m.real = AllBut(self.m.calls)

    def _alloc(self, size: int) -> int:
        n = max(1, size)
        ptr = (self.heap + 15) & ~15
        self.heap = ptr + ((n + 15) & ~15)
        self.mem.put_bytes(ptr, bytes(n))
        self.allocs[ptr] = n
        return ptr

    def _malloc(self, m):
        m.regs[RAX] = self._alloc(m.regs[RDI])

    def _realloc(self, m):
        old_ptr, new_size = m.regs[RDI], m.regs[RSI]
        old_size = self.allocs.get(old_ptr, 0)
        new_ptr = self._alloc(new_size)
        if old_ptr and old_size:
            copy_n = min(old_size, new_size)
            self.mem.put_bytes(new_ptr, self.mem.bytes_at(old_ptr, copy_n))
        m.regs[RAX] = new_ptr

    def _free(self, m):
        pass

    def _memcpy(self, m):
        dst, src, n = m.regs[RDI], m.regs[RSI], m.regs[RDX]
        if n:
            self.mem.put_bytes(dst, self.mem.bytes_at(src, n))
        m.regs[RAX] = dst

    def _memset(self, m):
        dst, val, n = m.regs[RDI], m.regs[RSI] & 0xFF, m.regs[RDX]
        if n:
            self.mem.put_bytes(dst, bytes([val]) * n)
        m.regs[RAX] = dst

    def _memcmp(self, m):
        a = self.mem.bytes_at(m.regs[RDI], m.regs[RDX]) if m.regs[RDX] else b""
        b = self.mem.bytes_at(m.regs[RSI], m.regs[RDX]) if m.regs[RDX] else b""
        m.regs[RAX] = 0 if a == b else (1 if a > b else (1 << 64) - 1)

    def _key_from_str(self, m):
        ptr, length = m.regs[RDI], m.regs[RSI]
        self.last_key_str = self.mem.bytes_at(ptr, length).decode("utf-8")
        # Return opaque key handle (128-bit return in RAX:RDX, passed as RSI/RDX to lookup)
        m.regs[RAX] = 0xCAFEBABE
        m.regs[RDX] = 0

    def _contract_lookup(self, m):
        out_ptr, _key, mode = m.regs[RDI], m.regs[RSI], m.regs[RCX]
        self.last_lookup_mode = mode & 0xFF
        present, addr = self.contract_reply
        self.mem.put_bytes(out_ptr, bytes([present]) + addr)

    def _unwrap_failed(self, m):
        raise Panicked(m.regs[RDI])

    def _alloc_err(self, m):
        raise Failure("unexpected alloc_error")

    def _write_btreeset(self, members: list[tuple[int, bytes, bytes]]) -> int:
        members_sorted = sorted(members)
        self.mem.put_bytes(SET_ADDR, bytes(0x300))
        leaf = b"".join(struct.pack("<Q", power) + hot + cold for power, hot, cold in members_sorted)
        self.mem.put_bytes(SET_ADDR, leaf)
        self.mem.write(SET_ADDR + 0x21A, 2, len(members_sorted))
        return SET_ADDR if members_sorted else 0

    def write_request(self, spec: dict) -> int:
        self.mem.put_bytes(REQ_ADDR, bytes(0x100))
        tag = spec["tag"]
        if tag == 0:
            # +0x00 tag, +0x01 role, +0x02 active, +0x03..+0x17 user(20), +0x18 nonce(u64)
            buf = bytes([0, spec["role"], 1 if spec["active"] else 0]) + spec["user"] + b"\x00" + struct.pack("<Q", spec["nonce"])
            self.mem.put_bytes(REQ_ADDR, buf)
        elif tag in (1, 2, 3):
            self.mem.put_bytes(REQ_ADDR, struct.pack("<B7xQQ", tag, spec["value"], spec["nonce"]))
        elif tag == 4:
            root = self._write_btreeset(spec["members"])
            self.mem.put_bytes(REQ_ADDR, struct.pack("<QQQQQ", 4, root, 0, len(spec["members"]), spec["epoch"]))
        elif tag == 5:
            buf = bytes([5]) + spec["user"] + spec["destination"] + bytes(7) + struct.pack("<QQ", spec["usd"], spec["nonce"])
            self.mem.put_bytes(REQ_ADDR, buf)
        elif tag == 6:
            root = self._write_btreeset(spec["members"])
            self.mem.put_bytes(
                REQ_ADDR,
                struct.pack("<QQQQQQ", 6, spec["nonce"], root, 0, len(spec["members"]), spec["epoch"]),
            )
        elif tag == 7:
            msgs = spec["messages"]
            if msgs:
                self.mem.put_bytes(VEC_ADDR, b"".join(msgs))
                ptr = VEC_ADDR
            else:
                ptr = 0x20
            self.mem.put_bytes(REQ_ADDR, struct.pack("<QQQQQ", 7, spec["nonce"], len(msgs), ptr, len(msgs)))
        else:
            raise Failure(f"unknown tag {tag}")
        return REQ_ADDR

    def run_inner_hash(self, spec: dict) -> str:
        req_ptr = self.write_request(spec)
        self.mem.put_bytes(OUT_ADDR, bytes(0x40))
        self.m.run(INNER_HASH_VA, {RDI: OUT_ADDR, RSI: req_ptr})
        return self.mem.bytes_at(OUT_ADDR, 32).hex()

    def run_to_agent(self, spec: dict, chain_disc: int, contract_addr: bytes | None):
        req_ptr = self.write_request(spec)
        self.mem.put_bytes(OUT_ADDR, bytes(0x80))
        self.last_key_str = None
        self.last_lookup_mode = None
        if contract_addr is None:
            self.contract_reply = (0, bytes(20))
        else:
            self.contract_reply = (1, contract_addr)
        self.m.run(TO_AGENT_VA, {RDI: OUT_ADDR, RSI: req_ptr, RDX: chain_disc})
        cap, ptr, length = struct.unpack("<QQQ", self.mem.bytes_at(OUT_ADDR, 24))
        src = self.mem.bytes_at(ptr, length).decode("utf-8")
        conn_id = self.mem.bytes_at(OUT_ADDR + 0x18, 32).hex()
        limbs = struct.unpack("<4Q", self.mem.bytes_at(OUT_ADDR + 0x38, 32))
        if limbs[1:] != (0, 0, 0):
            raise Failure(f"unexpected non-zero upper chain_id limbs: {limbs}")
        return {
            "lookup_key": self.last_key_str,
            "lookup_mode": self.last_lookup_mode,
            "source": src,
            "connection_id": conn_id,
            "arb_chain_id": limbs[0],
        }


def build_cases() -> list[dict]:
    m_small = [(100, addr20(1), addr20(11)), (250, addr20(2), addr20(12)), (150, addr20(3), addr20(13))]
    m_ties = [(5, addr20(2), addr20(1)), (5, addr20(1), addr20(2)), (5, addr20(1), addr20(1)), (4, addr20(9), addr20(9))]
    return [
        {"name": "tag0_locker_true", "tag": 0, "role": 0, "active": True, "user": addr20(0x11), "nonce": 7},
        {"name": "tag0_locker_false", "tag": 0, "role": 0, "active": False, "user": addr20(0x22), "nonce": 0},
        {"name": "tag0_finalizer_true", "tag": 0, "role": 1, "active": True, "user": addr20(0x33), "nonce": (1 << 64) - 1},
        {"name": "tag0_finalizer_false", "tag": 0, "role": 1, "active": False, "user": bytes(20), "nonce": 42},
        {"name": "tag1_dispute_zero", "tag": 1, "value": 0, "nonce": 0},
        {"name": "tag1_dispute_std", "tag": 1, "value": 86400, "nonce": 123456789},
        {"name": "tag1_dispute_max", "tag": 1, "value": (1 << 64) - 1, "nonce": (1 << 63) + 17},
        {"name": "tag2_block_dur_std", "tag": 2, "value": 200, "nonce": 99},
        {"name": "tag2_block_dur_max", "tag": 2, "value": (1 << 64) - 1, "nonce": (1 << 64) - 2},
        {"name": "tag3_locker_thresh_std", "tag": 3, "value": 3, "nonce": 555},
        {"name": "tag3_locker_thresh_max", "tag": 3, "value": (1 << 64) - 1, "nonce": 0},
        {"name": "tag4_valset_empty", "tag": 4, "epoch": 8, "members": []},
        {"name": "tag4_valset_3", "tag": 4, "epoch": 7, "members": m_small},
        {"name": "tag4_valset_ties", "tag": 4, "epoch": 256, "members": m_ties},
        {"name": "tag4_valset_max_epoch", "tag": 4, "epoch": (1 << 64) - 1, "members": m_small[:2]},
        {"name": "tag5_withdrawal_std", "tag": 5, "user": addr20(0x41), "destination": addr20(0x52), "usd": 123_456_789, "nonce": 987_654_321},
        {"name": "tag5_withdrawal_zero", "tag": 5, "user": bytes(20), "destination": bytes([0xFF] * 20), "usd": 0, "nonce": 0},
        {"name": "tag5_withdrawal_max", "tag": 5, "user": addr20(0xA0), "destination": addr20(0xB0), "usd": (1 << 64) - 1, "nonce": (1 << 64) - 1},
        {"name": "tag6_unlock_empty", "tag": 6, "epoch": 0, "members": [], "nonce": 1},
        {"name": "tag6_unlock_3", "tag": 6, "epoch": 11, "members": m_small, "nonce": 777},
        {"name": "tag6_unlock_ties", "tag": 6, "epoch": (1 << 64) - 1, "members": m_ties, "nonce": (1 << 64) - 1},
        {"name": "tag7_invalidate_empty", "tag": 7, "messages": [], "nonce": 0},
        {"name": "tag7_invalidate_1", "tag": 7, "messages": [hash32(0x10)], "nonce": 1001},
        {"name": "tag7_invalidate_3", "tag": 7, "messages": [hash32(0x21), hash32(0x42), hash32(0x83)], "nonce": (1 << 64) - 1},
    ]


def encode_payload_col(spec: dict) -> str:
    tag = spec["tag"]
    if tag == 0:
        return f"{spec['role']}:{int(spec['active'])}:{spec['user'].hex()}:{spec['nonce']}"
    if tag in (1, 2, 3):
        return f"{spec['value']}:{spec['nonce']}"
    if tag == 4:
        m = ",".join(f"{p}:{h.hex()}:{c.hex()}" for p, h, c in sorted(spec["members"])) or "-"
        return f"{spec['epoch']}|{m}"
    if tag == 5:
        return f"{spec['user'].hex()}:{spec['destination'].hex()}:{spec['usd']}:{spec['nonce']}"
    if tag == 6:
        m = ",".join(f"{p}:{h.hex()}:{c.hex()}" for p, h, c in sorted(spec["members"])) or "-"
        return f"{spec['epoch']}:{spec['nonce']}|{m}"
    if tag == 7:
        msgs = ",".join(x.hex() for x in spec["messages"]) or "-"
        return f"{spec['nonce']}|{msgs}"
    raise Failure(f"bad tag {tag}")


def generate_tables(image, relative, patches=None):
    cases = build_cases()
    v_lines = ["name\ttag\tpayload\tinner_hash"]
    for spec in cases:
        h = Harness(image, relative, patches)
        digest = h.run_inner_hash(spec)
        v_lines.append(f"{spec['name']}\t{spec['tag']}\t{encode_payload_col(spec)}\t{digest}")

    # Agent payload vectors across all 4 chains & 4 representative request tags + canonical/custom contracts
    a_lines = ["name\tchain\tcontract\tlookup_key\tlookup_mode\tsource\tarb_chain_id\tconnection_id"]
    contracts = {
        "Local": addr20(0x91),
        "Sandbox": addr20(0x92),
        "Testnet": bytes.fromhex("08cfc1b6b2dcf36a1480b99353a354aa8ac56f89"),
        "Mainnet": bytes.fromhex("2df1c51e09aecf9cacb7bc98cb1742757f163df7"),
    }
    rep_cases = [cases[0], cases[5], cases[12], cases[15], cases[19], cases[23]]
    for chain_disc, chain_name, exp_key, exp_mode, exp_arb in CHAINS:
        caddr = contracts[chain_name]
        for spec in rep_cases:
            h = Harness(image, relative, patches)
            res = h.run_to_agent(spec, chain_disc, caddr)
            if patches is None:
                if res["lookup_key"] != exp_key or res["lookup_mode"] != exp_mode:
                    raise Failure(f"unexpected lookup for {chain_name}: {res}")
                if res["source"] != "a" or res["arb_chain_id"] != exp_arb:
                    raise Failure(f"unexpected agent fields for {chain_name}: {res}")
            a_lines.append(
                f"{spec['name']}\t{chain_name}\t{caddr.hex()}\t{res['lookup_key']}\t"
                f"{res['lookup_mode']}\t{res['source']}\t{res['arb_chain_id']}\t{res['connection_id']}"
            )
    return v_lines, a_lines


# .text instruction byte-patch negative controls in real #115 bytes (each must alter output)
CONTROLS = (
    ("tag0_role_cmp_flipped", 0x457CF23, "803f01", "803f00", "inner"),
    ("tag1_zero_value_nonce", 0x45266AC, "0f104608", "0f57c090", "inner"),
    ("tag2_zero_value_nonce", 0x45263BB, "0f104608", "0f57c090", "inner"),
    ("tag3_zero_value_nonce", 0x45264FC, "0f104608", "0f57c090", "inner"),
    ("tag5_zero_usd", 0x45267ED, "4c8b7630", "4d31f690", "inner"),
    ("tag6_zero_nonce", 0x452695A, "488b4608", "4831c090", "inner"),
    ("agent_source_a_to_b", 0x452704F, "c60061", "c60062", "agent"),
    ("agent_mainnet_chain_id_imm", 0x4527052, "b9b1a40000", "b9b2a40000", "agent"),
    ("agent_sepolia_chain_id_imm", 0x4527057, "baee6e0600", "baef6e0600", "agent"),
    ("agent_mainnet_lookup_mode_cmp", 0x4526EDA, "4080fd03", "4080fd02", "agent"),
)


def check_missing_contract_panic(image, relative):
    cases = build_cases()
    h = Harness(image, relative)
    try:
        h.run_to_agent(cases[15], 3, None)
    except Panicked as p:
        if p.args[0] != PANIC_LOC_VA:
            raise Failure(f"expected panic at {PANIC_LOC_VA:#x}, got {p.args[0]:#x}")
        return
    raise Failure("missing contract lookup did not panic at l1/src/bridge_request.rs:83:78")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    args = ap.parse_args()

    image = load_image()
    relative = image.relative()
    v_lines, a_lines = generate_tables(image, relative)
    v_text = "\n".join(v_lines) + "\n"
    a_text = "\n".join(a_lines) + "\n"

    if args.write:
        VECTORS_TSV.write_text(v_text)
        AGENT_TSV.write_text(a_text)
    else:
        if VECTORS_TSV.read_text() != v_text:
            raise SystemExit("vectors.tsv differs from interpreted #115 bytes")
        if AGENT_TSV.read_text() != a_text:
            raise SystemExit("agent_vectors.tsv differs from interpreted #115 bytes")

    check_missing_contract_panic(image, relative)

    for name, va, old_hex, new_hex, kind in CONTROLS:
        old = bytes.fromhex(old_hex)
        new = bytes.fromhex(new_hex)
        off = image.offset(va)
        if image.blob[off : off + len(old)] != old:
            raise Failure(f"{name}: bytes at {va:#x} are {image.blob[off:off+len(old)].hex()}, expected {old_hex}")
        patch = {va + i: b for i, b in enumerate(new)}
        pv, pa = generate_tables(image, relative, patch)
        if kind == "inner" and pv == v_lines:
            raise Failure(f"patch {name} did not change vectors.tsv")
        if kind == "agent" and pa == a_lines:
            raise Failure(f"patch {name} did not change agent_vectors.tsv")

    print(
        f"PASS: {len(v_lines)-1} inner_hash vectors (all 8 tags 0..=7), "
        f"{len(a_lines)-1} to_agent_payload vectors (all 4 chains), "
        f"missing-contract panic 0x{PANIC_LOC_VA:x} verified, "
        f"{len(CONTROLS)}/{len(CONTROLS)} byte-patch controls alter output"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
