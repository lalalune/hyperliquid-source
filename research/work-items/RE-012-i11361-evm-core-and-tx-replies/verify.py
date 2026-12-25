#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-012 #11361: Ground the remaining 14 /evm JSON-RPC routes on node #115.

Routes grounded directly against Linux x86-64 hl-node #115
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
  1. eth_chainId                             (0x2d01390 -> rel[0x64e2200]=0x46f3eb0, 0x434503b)
  2. net_version                             (0x2cffb40 -> rel[0x64e2200]=0x46f3eb0, 0x434503b)
  3. web3_clientVersion                      (0x2d01520 -> rel[0x64e0f30]=0x1778c60, 0x4378ea)
  4. eth_syncing                             (0x2d00f80)
  5. eth_maxPriorityFeePerGas                (0x2d01090)
  6. eth_gasPrice                            (0x2d011b0 -> 0x2a2f0d0 -> 0x2a53630 -> 0x143e6d0)
  7. eth_bigBlockGasPrice                    (0x2d016d0 -> 0x2a25e50 -> 0x2a4bed0 -> 0x143e6d0)
  8. eth_usingBigBlocks                      (0x2cff780 -> 0x2a24be0 -> 0x2a38440 -> 0x2c68e80)
  9. eth_getBlockTransactionCountByHash      (0x2a28c80 -> 0x2698b20)
 10. eth_getBlockTransactionCountByNumber    (0x2a29310 -> 0x2a0c2d0 -> 0x2a0bf50)
 11. eth_getTransactionByBlockHashAndIndex   (0x2a29760 -> 0x2a06710)
 12. eth_getTransactionByBlockNumberAndIndex (0x2a29d30 -> 0x2a0c920 -> 0x2a0bf50)
 13. eth_getTransactionByHash                (0x2a267a0 -> 0x2a06710)
 14. eth_sendRawTransaction                  (0x1751305 -> 0x16b3c40 -> 0x17480e0)

Static ELF disassembly and live x86-64 interpretation only; never executes hl-node.
"""
from __future__ import annotations

import argparse
import hashlib
import pathlib
import sys

from capstone import CS_ARCH_X86, CS_MODE_64, Cs

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as X  # noqa: E402

TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SIZE = 105_896_032
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

CS = Cs(CS_ARCH_X86, CS_MODE_64)

ANCHORS = (
    (0x2D01390, 0x2D013BF, "call qword ptr [rip + 0x37e0e3b]", "eth_chainId calls Chain::chain_spec via GOT 0x64e2200"),
    (0x2D01390, 0x2D013C8, "mov rbx, qword ptr [rax + 0x388]", "eth_chainId loads ChainSpec.chain_id at +0x388"),
    (0x2CFFB40, 0x2CFFB72, "call qword ptr [rip + 0x37e2688]", "net_version calls Chain::chain_spec via GOT 0x64e2200"),
    (0x2CFFB40, 0x2CFFB7B, "mov rdi, qword ptr [rax + 0x388]", "net_version loads ChainSpec.chain_id at +0x388"),
    (0x2D01520, 0x2D0155B, "lea rsi, [rip - 0x28c9c79]", "web3_clientVersion loads 'hyperliquid evm ' template at 0x4378e9"),
    (0x2D00F80, 0x2D00FD2, "mov word ptr [rsp + 0x68], 1", "eth_syncing writes Ok(false) constant tag (tag=1, bool=0)"),
    (0x2D01090, 0x2D010EB, "xorps xmm0, xmm0", "eth_maxPriorityFeePerGas zeroes U256 priority fee (0x0)"),
    (0x2A53630, 0x2A53721, "mov r13d, 0x5f5e100", "eth_gasPrice sets 100,000,000 wei (0x5f5e100) floor"),
    (0x2A53630, 0x2A53727, "cmp dword ptr [rax + 0x3b40], 1", "eth_gasPrice checks small-lane parent block presence at +0x3b40"),
    (0x2A53630, 0x2A53751, "call qword ptr [rip + 0x3a8c109]", "eth_gasPrice calls EIP-1559 helper via GOT 0x64df860"),
    (0x2A4BED0, 0x2A4BFC1, "mov r13d, 0x5f5e100", "eth_bigBlockGasPrice sets 100,000,000 wei (0x5f5e100) floor"),
    (0x2A4BED0, 0x2A4BFC7, "cmp dword ptr [rax + 0x3ef0], 1", "eth_bigBlockGasPrice checks big-lane parent block presence at +0x3ef0"),
    (0x2A4BED0, 0x2A4BFF1, "call qword ptr [rip + 0x3a93869]", "eth_bigBlockGasPrice calls EIP-1559 helper via GOT 0x64df860"),
    (0x2A38440, 0x2A3855B, "call 0x2c68e80", "eth_usingBigBlocks looks up EvmUserState at Exchange +0x4b68"),
    (0x2A38440, 0x2A38560, "movzx r12d, byte ptr [rax + 0x1c]", "eth_usingBigBlocks reads using_big_blocks bool at +0x1c"),
    (0x2A28C80, 0x2A28F9F, "call 0x2698b20", "eth_getBlockTransactionCountByHash queries block hash map"),
    (0x2A0C2D0, 0x2A0C37E, "call 0x2a0bf50", "eth_getBlockTransactionCountByNumber delegates to block_at 0x2a0bf50"),
    (0x2A29760, 0x2A299D8, "call 0x2a06710", "eth_getTransactionByBlockHashAndIndex acquires archive reader"),
    (0x2A0C920, 0x2A0C9D6, "call 0x2a0bf50", "eth_getTransactionByBlockNumberAndIndex delegates to block_at 0x2a0bf50"),
    (0x2A267A0, 0x2A26A07, "call 0x2a06710", "eth_getTransactionByHash acquires archive reader"),
    (0x17480E0, 0x1748148, "movzx eax, byte ptr [rbp + 0xc8]", "eth_sendRawTransaction loads chain selector at +0xc8"),
    (0x4345010, 0x434503B, "add rbx, 0x3dd", "ChainSpec derives chain_id = selector + 989 (0x3dd)"),
)

RELOC_EXPECTATIONS = (
    (0x64E2200, 0x46F3EB0, "Chain::chain_spec"),
    (0x64E0F30, 0x1778C60, "Chain::fmt"),
    (0x64DF860, 0x143E6D0, "eip1559_next_base_fee"),
    (0x64E77D8, 0x64FD9F8, "default_evm_user_state_oncelock"),
)

RODATA_STRINGS = (
    (0x4378EA, b"hyperliquid evm ", "web3_clientVersion prefix"),
    (0x482133, b"Local", "Chain::Local display"),
    (0x482138, b"Sandbox", "Chain::Sandbox display"),
    (0x48213F, b"Testnet", "Chain::Testnet display"),
    (0x482146, b"Mainnet", "Chain::Mainnet display"),
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise RuntimeError(msg)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class StopRun(Exception):
    pass


def new_machine(img: X.Image, patches: dict[int, int] | None = None) -> X.Machine:
    m = X.Machine(img, patches=patches)
    m.memory.reset()
    # Zero the first 0x10000 bytes of heap for deterministic clean fixtures.
    m.memory.heap[:0x10000] = bytes(0x10000)
    return m


def run_until(m: X.Machine, entry: int, args: dict[int, int], stop_vas: set[int]) -> int:
    """Run X.Machine from `entry` until RETURN_SENTINEL or any VA in `stop_vas`."""
    m.regs = [X.POISON] * 16
    for reg in X.CALLEE_SAVED:
        m.regs[reg] = 0x1111111111111100 + reg
    for reg, val in args.items():
        m.regs[reg] = val
    m.regs[X.RSP] = X.STACK_TOP - 0x100
    m.push(X.RETURN_SENTINEL)
    pc = entry
    limit = m.step_limit
    while pc != X.RETURN_SENTINEL:
        if pc in stop_vas:
            return pc
        limit -= 1
        if limit < 0:
            raise X.Halt(f"step limit at {pc:#x}")
        row = m.cache.get(pc)
        if row is None:
            row = X.decode(m.read_code, pc)
            m.cache[pc] = row
        m.seen.add(pc)
        m.steps += 1
        pc = m.step(row)
    return pc


def interp_chain_id(img: X.Image, selector: int, patches: dict[int, int] | None = None) -> int:
    """Interpret #115 ChainSpec chain_id computation at 0x4345037..0x4345045."""
    m = new_machine(img, patches)
    stop = run_until(m, 0x4345037, {X.RDI: selector}, {0x4345045})
    require(stop == 0x4345045, f"chain_id stopped at {stop:#x}")
    return m.regs[X.RDI]


def interp_chain_display(img: X.Image, chain_idx: int, patches: dict[int, int] | None = None) -> str:
    """Interpret #115 Chain::fmt at 0x1778c60 -> GOT 0x64df720 (Formatter::write_str)."""
    m = new_machine(img, patches)
    chain_ptr = X.HEAP_BASE + 0x100
    fmt_ptr = X.HEAP_BASE + 0x200
    m.memory.put_bytes(chain_ptr, bytes([chain_idx]))
    captured: list[str] = []

    def write_str_stub(mach: X.Machine) -> None:
        ptr = mach.regs[X.RSI]
        ln = mach.regs[X.RDX]
        captured.append(mach.memory.bytes_at(ptr, ln).decode("utf-8"))
        mach.regs[X.RAX] = 0

    m.memory.statics[0x64DF720] = 0x7FFF0001
    m.slots[0x7FFF0001] = write_str_stub
    m.run(0x1778C60, {X.RDI: chain_ptr, X.RSI: fmt_ptr})
    require(len(captured) == 1, "Chain::fmt did not invoke Formatter::write_str")
    return captured[0]


def interp_eth_syncing(img: X.Image, patches: dict[int, int] | None = None) -> str:
    """Interpret #115 eth_syncing callback 0x2d00f80 up to response serializer 0x22d4840."""
    m = new_machine(img, patches)
    out_ptr = X.HEAP_BASE + 0x100
    ctx_ptr = X.HEAP_BASE + 0x200
    id_ptr = X.HEAP_BASE + 0x300
    params_ptr = X.HEAP_BASE + 0x400
    m.memory.write(params_ptr, 8, 0)
    stop = run_until(
        m,
        0x2D00F80,
        {X.RDI: out_ptr, X.RSI: ctx_ptr, X.RDX: id_ptr, X.RCX: params_ptr, X.R8: 0, X.R9: 0},
        {0x2D00FF9},
    )
    require(stop == 0x2D00FF9, f"eth_syncing stopped at {stop:#x}")
    payload = m.regs[X.RDX]
    outer_tag = m.memory.read(payload + 0x10, 8)
    ok_tag = m.memory.read(payload + 0x18, 1)
    val_byte = m.memory.read(payload + 0x19, 1)
    require(outer_tag == 3 and ok_tag == 1, f"eth_syncing unexpected response tags {(outer_tag, ok_tag)}")
    return "true" if val_byte != 0 else "false"


def interp_eth_max_priority_fee(img: X.Image, patches: dict[int, int] | None = None) -> str:
    """Interpret #115 eth_maxPriorityFeePerGas 0x2d01090 up to response builder call 0x2d01122."""
    m = new_machine(img, patches)
    out_ptr = X.HEAP_BASE + 0x100
    ctx_ptr = X.HEAP_BASE + 0x200
    id_ptr = X.HEAP_BASE + 0x300
    params_ptr = X.HEAP_BASE + 0x400
    m.memory.write(params_ptr, 8, 0)
    stop = run_until(
        m,
        0x2D01090,
        {X.RDI: out_ptr, X.RSI: ctx_ptr, X.RDX: id_ptr, X.RCX: params_ptr, X.R8: 0, X.R9: 0},
        {0x2D0111B},
    )
    require(stop == 0x2D0111B, f"eth_maxPriorityFeePerGas stopped at {stop:#x}")
    payload = m.regs[X.RDX]
    outer_tag = m.memory.read(payload + 0x10, 8)
    ok_tag = m.memory.read(payload + 0x18, 8)
    limbs = tuple(m.memory.read(payload + 0x20 + 8 * i, 8) for i in range(4))
    require(outer_tag == 3 and ok_tag == 1, f"maxPriorityFeePerGas unexpected tags {(outer_tag, ok_tag)}")
    val = limbs[0] | (limbs[1] << 64) | (limbs[2] << 128) | (limbs[3] << 192)
    return f'"0x{val:x}"'


def interp_gas_price(
    img: X.Image,
    big_lane: bool,
    parent: tuple[int, int, int] | None,
    patches: dict[int, int] | None = None,
) -> str:
    """Interpret #115 eth_gasPrice (0x2a5371a) or eth_bigBlockGasPrice (0x2a4bfba),
    including live execution of EIP-1559 helper 0x143e6d0."""
    m = new_machine(img, patches)
    lock_wrapper = X.HEAP_BASE + 0x100
    exchange = X.HEAP_BASE + 0x1000
    m.memory.write(lock_wrapper + 0xB00, 8, exchange)
    if parent is not None:
        gas_limit, gas_used, base_fee = parent
        if not big_lane:
            m.memory.write(exchange + 0x3B40, 4, 1)
            m.memory.write(exchange + 0x3B48, 8, base_fee)
            m.memory.write(exchange + 0x3D68, 8, gas_limit)
            m.memory.write(exchange + 0x3D70, 8, gas_used)
        else:
            m.memory.write(exchange + 0x3EF0, 4, 1)
            m.memory.write(exchange + 0x3EF8, 8, base_fee)
            m.memory.write(exchange + 0x4118, 8, gas_limit)
            m.memory.write(exchange + 0x4120, 8, gas_used)

    # Wire GOT 0x64df860 -> 0x143e6d0 (live EIP-1559 helper) and 0x64dfaf8 -> u128 div stub
    m.memory.statics[0x64DF860] = 0x143E6D0
    m.memory.statics[0x64DFAF8] = 0x7FFF0010
    m.real = frozenset({0x143E6D0})

    def udivti3_stub(mach: X.Machine) -> None:
        num = mach.regs[X.RDI] | (mach.regs[X.RSI] << 64)
        den = mach.regs[X.RDX] | (mach.regs[X.RCX] << 64)
        q = num // den
        mach.regs[X.RAX] = q & X.MASK[8]
        mach.regs[X.RDX] = (q >> 64) & X.MASK[8]
        mach.keep_rdx = True

    m.slots[0x7FFF0010] = udivti3_stub
    entry = 0x2A4BFBA if big_lane else 0x2A5371A
    stop_va = 0x2A4C00B if big_lane else 0x2A5376B
    stop = run_until(m, entry, {X.RBX: lock_wrapper}, {stop_va})
    require(stop == stop_va, f"gasPrice stopped at {stop:#x}")
    return f'"0x{m.regs[X.R13]:x}"'


def interp_using_big_blocks(
    img: X.Image,
    user_bytes: bytes,
    entry_big_flag: int | None,
    patches: dict[int, int] | None = None,
) -> str:
    """Interpret #115 0x2c68e80 (EvmUserState lookup at Exchange +0x4b68) + byte load [rax+0x1c]."""
    m = new_machine(img, patches)
    exchange = X.HEAP_BASE + 0x1000
    user_ptr = X.HEAP_BASE + 0x200
    default_state = X.HEAP_BASE + 0x300
    m.memory.put_bytes(user_ptr, user_bytes)
    # Mark default OnceLock as initialized (state word +0x20 == 0, using_big_blocks +0x1c == 0)
    m.memory.write(default_state + 0x20, 4, 0)
    m.memory.statics[0x64E77D8] = default_state

    if entry_big_flag is not None:
        buf = X.HEAP_BASE + 0x6000
        m.memory.put_bytes(buf, user_bytes)
        m.memory.write(buf + 0x18 + 0x1C, 1, entry_big_flag)
        m.memory.write(exchange + 0x4B68, 8, 4)
        m.memory.write(exchange + 0x4B70, 8, buf)
        m.memory.write(exchange + 0x4B78, 8, 0)
        m.memory.write(exchange + 0x4B80, 8, 1)
    else:
        m.memory.write(exchange + 0x4B68, 8, 0)
        m.memory.write(exchange + 0x4B70, 8, 0)
        m.memory.write(exchange + 0x4B78, 8, 0)
        m.memory.write(exchange + 0x4B80, 8, 0)

    def bsearch_stub(mach: X.Machine) -> None:
        vec_len = mach.memory.read(exchange + 0x4B80, 8)
        if vec_len == 0:
            mach.regs[X.RAX] = 1
            mach.regs[X.RDX] = 0
        else:
            needle = mach.memory.bytes_at(mach.regs[X.RSI], 20)
            key0 = mach.memory.bytes_at(mach.memory.read(exchange + 0x4B70, 8), 20)
            if needle == key0:
                mach.regs[X.RAX] = 0
                mach.regs[X.RDX] = 0
            else:
                mach.regs[X.RAX] = 1
                mach.regs[X.RDX] = 0
        mach.keep_rdx = True

    m.calls[0x24CA4F0] = bsearch_stub
    state_ptr = m.run(0x2C68E80, {X.RDI: exchange, X.RSI: user_ptr})
    flag = m.memory.read(state_ptr + 0x1C, 1)
    return "true" if flag != 0 else "false"


def interp_pending_block_number_readers(img: X.Image, patches: dict[int, int] | None = None) -> tuple[str, str]:
    """Interpret #115 0x2a0c2d0 (eth_getBlockTransactionCountByNumber) and
    0x2a0c920 (eth_getTransactionByBlockNumberAndIndex) when block_at 0x2a0bf50 returns tag=4 (Pending/None)."""
    results = []
    for entry, state_off, check in (
        (0x2A0C2D0, 0x129, lambda mem, out: mem.read(out, 1) == 0x29),
        (0x2A0C920, 0x139, lambda mem, out: mem.read(out, 8) == 4 and mem.read(out + 8, 8) == 0),
    ):
        m = new_machine(img, patches)
        out_ptr = X.HEAP_BASE + 0x100
        fut_ptr = X.HEAP_BASE + 0x300
        waker_ptr = X.HEAP_BASE + 0x600
        m.memory.write(fut_ptr + state_off, 1, 0)
        m.memory.statics[0x64DF508] = 0x7FFF0020

        def memcpy_stub(mach: X.Machine) -> None:
            dst, src, n = mach.regs[X.RDI], mach.regs[X.RSI], mach.regs[X.RDX]
            mach.memory.copy(dst, src, n)
            mach.regs[X.RAX] = dst

        def block_at_pending(mach: X.Machine) -> None:
            mach.memory.write(mach.regs[X.RDI], 8, 4)

        m.slots[0x7FFF0020] = memcpy_stub
        m.calls[0x2A0BF50] = block_at_pending
        m.run(entry, {X.RDI: out_ptr, X.RSI: fut_ptr, X.RDX: waker_ptr})
        require(check(m.memory, out_ptr), f"pending check failed for {entry:#x}")
        results.append("null")
    return results[0], results[1]


def run_census(img: X.Image, lines: list[str]) -> None:
    rel = img.relative()
    for va, want, label in RELOC_EXPECTATIONS:
        got = rel.get(va, 0)
        require(got == want, f"rel[{va:#x}] ({label}): got {got:#x} != {want:#x}")
        lines.append(f"rel[{va:#x}]={got:#x} ; {label}")

    for va, want_bytes, label in RODATA_STRINGS:
        off = img.offset(va)
        got_bytes = bytes(img.blob[off : off + len(want_bytes)])
        require(got_bytes == want_bytes, f"rodata {va:#x} ({label}): {got_bytes!r} != {want_bytes!r}")
        lines.append(f"rodata {va:#x} = {want_bytes.decode('ascii')!r} ; {label}")

    cache: dict[int, dict[int, str]] = {}
    for fn, va, want_text, note in ANCHORS:
        if fn not in cache:
            fde = img.exact_fde(fn)
            off = img.offset(fde[0])
            cache[fn] = {
                i[0]: f"{i[2]} {i[3]}".strip()
                for i in CS.disasm_lite(bytes(img.blob[off : off + fde[1] - fde[0]]), fde[0])
            }
        got = cache[fn].get(va)
        require(got == want_text, f"anchor {va:#x}: got {got!r} != {want_text!r}")
        lines.append(f"{va:#x} {got} ; {note}")


def run_negative_controls(img: X.Image, lines: list[str]) -> None:
    # 1. chain_id addend 0x434503e (0xdd -> 0xde changes 998 -> 999)
    o1 = img.offset(0x434503E)
    require(img.blob[o1] == 0xDD, f"expected 0xdd at 0x434503e, got {img.blob[o1]:#x}")
    require(interp_chain_id(img, 9, patches={0x434503E: 0xDE}) != 998, "neg control 1 failed")

    # 2. Chain::fmt Testnet length byte 0x1778c93 (0x07 -> 0x04 truncates 'Testnet' -> 'Test')
    o2 = img.offset(0x1778C93)
    require(img.blob[o2] == 0x07, f"expected 0x07 at 0x1778c93, got {img.blob[o2]:#x}")
    require(interp_chain_display(img, 2, patches={0x1778C93: 0x04}) != "Testnet", "neg control 2 failed")

    # 3. eth_syncing constant 0x2d00fd8 (0x00 -> 0x01 flips false -> true)
    o3 = img.offset(0x2D00FD8)
    require(img.blob[o3] == 0x00, f"expected 0x00 at 0x2d00fd8, got {img.blob[o3]:#x}")
    require(interp_eth_syncing(img, patches={0x2D00FD8: 0x01}) != "false", "neg control 3 failed")

    # 4. eth_maxPriorityFeePerGas ok_tag 0x2d010e7 (0x01 -> 0x02 breaks Ok tag)
    o4 = img.offset(0x2D010E7)
    require(img.blob[o4] == 0x01, f"expected 0x01 at 0x2d010e7, got {img.blob[o4]:#x}")
    mut4 = False
    try:
        mut4 = interp_eth_max_priority_fee(img, patches={0x2D010E7: 0x02}) != '"0x0"'
    except (RuntimeError, X.Halt):
        mut4 = True
    require(mut4, "neg control 4 failed")

    # 5. eth_gasPrice floor byte 0x2a53723 (0x00 -> 0x01 changes 0x5f5e100 -> 0x5f5e101)
    o5 = img.offset(0x2A53723)
    require(img.blob[o5] == 0x00, f"expected 0x00 at 0x2a53723, got {img.blob[o5]:#x}")
    require(interp_gas_price(img, False, None, patches={0x2A53723: 0x01}) != '"0x5f5e100"', "neg control 5 failed")

    # 6. eth_bigBlockGasPrice floor byte 0x2a4bfc3 (0x00 -> 0x01 changes 0x5f5e100 -> 0x5f5e101)
    o6 = img.offset(0x2A4BFC3)
    require(img.blob[o6] == 0x00, f"expected 0x00 at 0x2a4bfc3, got {img.blob[o6]:#x}")
    require(interp_gas_price(img, True, None, patches={0x2A4BFC3: 0x01}) != '"0x5f5e100"', "neg control 6 failed")

    # 7. EIP-1559 direction branch 0x143e74e (0x85 jne -> 0x84 je flips up/down math)
    o7 = img.offset(0x143E74E)
    require(img.blob[o7] == 0x85, f"expected 0x85 at 0x143e74e, got {img.blob[o7]:#x}")
    mut7 = False
    try:
        mut7 = (
            interp_gas_price(img, False, (2_000_000, 2_000_000, 100_000_000), patches={0x143E74E: 0x84})
            != '"0x6b49d20"'
        )
    except (RuntimeError, X.Halt):
        mut7 = True
    require(mut7, "neg control 7 failed")

    # 8. eth_usingBigBlocks bsearch-hit branch 0x2c68f7c (0x75 jne -> 0x74 je drops present user to default false)
    o8 = img.offset(0x2C68F7C)
    require(img.blob[o8] == 0x75, f"expected 0x75 at 0x2c68f7c, got {img.blob[o8]:#x}")
    require(
        interp_using_big_blocks(img, bytes([0xAA] * 20), 1, patches={0x2C68F7C: 0x74}) != "true",
        "neg control 8 failed",
    )

    lines.append(
        "negative controls: 8/8 single-byte #115 instruction mutations rejected "
        "(0x434503e, 0x1778c93, 0x2d00fd8, 0x2d010e7, 0x2a53723, 0x2a4bfc3, 0x143e74e, 0x2c68f7c)"
    )


def generate(img: X.Image) -> tuple[str, str]:
    lines = [
        f"target: {TARGET_REL}",
        f"target_size: {TARGET_SIZE}",
        f"target_sha256: {TARGET_SHA256}",
    ]
    run_census(img, lines)

    vectors = ["method\tcase\tresult_or_error"]
    cases: list[tuple[str, str, str, str]] = []

    for idx, sel, name, cid in (
        (0, 7, "Local", 996),
        (1, 8, "Sandbox", 997),
        (2, 9, "Testnet", 998),
        (3, 10, "Mainnet", 999),
    ):
        got_cid = interp_chain_id(img, sel)
        got_disp = interp_chain_display(img, idx)
        cases.append(("eth_chainId", name.lower(), f'"0x{got_cid:x}"', f'"0x{cid:x}"'))
        cases.append(("net_version", name.lower(), f'"{got_cid}"', f'"{cid}"'))
        cases.append(("web3_clientVersion", name.lower(), f'"hyperliquid evm {got_disp}"', f'"hyperliquid evm {name}"'))

    cases.append(("eth_syncing", "constant", interp_eth_syncing(img), "false"))
    cases.append(("eth_maxPriorityFeePerGas", "constant", interp_eth_max_priority_fee(img), '"0x0"'))

    cases.append(("eth_gasPrice", "absent_parent_floor", interp_gas_price(img, False, None), '"0x5f5e100"'))
    cases.append((
        "eth_gasPrice",
        "congested_small_parent",
        interp_gas_price(img, False, (2_000_000, 2_000_000, 100_000_000)),
        '"0x6b49d20"',
    ))
    cases.append((
        "eth_gasPrice",
        "low_parent_clamped_to_floor",
        interp_gas_price(img, False, (2_000_000, 0, 100_000_000)),
        '"0x5f5e100"',
    ))
    cases.append(("eth_bigBlockGasPrice", "absent_parent_floor", interp_gas_price(img, True, None), '"0x5f5e100"'))
    cases.append((
        "eth_bigBlockGasPrice",
        "empty_big_parent",
        interp_gas_price(img, True, (30_000_000, 0, 200_000_000)),
        '"0xa6e49c0"',
    ))

    cases.append(("eth_usingBigBlocks", "absent_user", interp_using_big_blocks(img, bytes([0xAA] * 20), None), "false"))
    cases.append(("eth_usingBigBlocks", "enabled_user", interp_using_big_blocks(img, bytes([0xAA] * 20), 1), "true"))

    pending_cnt, pending_tx = interp_pending_block_number_readers(img)
    cases.append(("eth_getBlockTransactionCountByNumber", "pending", pending_cnt, "null"))
    cases.append(("eth_getTransactionByBlockNumberAndIndex", "pending", pending_tx, "null"))

    for method, case, got, want in cases:
        require(got == want, f"{method}/{case}: got {got!r} != want {want!r}")
        vectors.append(f"{method}\t{case}\t{got}")
        lines.append(f"interpreted {method} ({case}): {got}")

    run_negative_controls(img, lines)
    return "\n".join(lines) + "\n", "\n".join(vectors) + "\n"


def write_manifest() -> None:
    files = sorted(["README.md", "verify.py", "observations.txt", "vectors.tsv"])
    out = []
    for rel in files:
        p = HERE / rel
        if not p.is_file():
            raise RuntimeError(f"Missing manifest target: {rel}")
        out.append(f"{sha256_bytes(p.read_bytes())}  {rel}\n")
    (HERE / "MANIFEST.sha256").write_text("".join(out), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="Write observations.txt, vectors.tsv, and MANIFEST.sha256")
    ap.add_argument("--self-test", action="store_true", help="Verify committed observations.txt and vectors.tsv match live replay")
    args = ap.parse_args()

    target = (ROOT / TARGET_REL).read_bytes()
    require(len(target) == TARGET_SIZE and sha256_bytes(target) == TARGET_SHA256, "target node #115 digest/size mismatch")
    img = X.Image(target)

    obs, vecs = generate(img)
    if args.write:
        (HERE / "observations.txt").write_text(obs, encoding="utf-8")
        (HERE / "vectors.tsv").write_text(vecs, encoding="utf-8")
        write_manifest()
    if args.self_test or not args.write:
        require((HERE / "observations.txt").read_text(encoding="utf-8") == obs, "observations.txt drift")
        require((HERE / "vectors.tsv").read_text(encoding="utf-8") == vecs, "vectors.tsv drift")
    sys.stdout.write(obs)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
