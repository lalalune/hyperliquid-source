# SPDX-License-Identifier: MIT
"""Interpret only the position closure. Each external helper has a fixture contract."""
import struct

import x86_115 as x
from x86_115 import RAX, RCX, RDI, RSI, RDX, R8, R9

VA = 0x2c7fd80
SCALE = 0x7000000  # private simulator constant, outside the ELF
OUT, POS, INDIRECT, CAP, MODE, USER, STATE, DEX, CACHE, CELL, META, MARK, NAME, COPY, MAP = (
    x.HEAP_BASE + i * 0x2000 for i in range(1, 16))
ADDRESS = bytes(range(1, 21))
MAX = (1 << 63) - 1
# mode (zero is Live), kind, signed size, mark, entry, raw USD, decimals, coin
CASES = [
    (0, 0, 0, 0, 0, 0, 0, ''),
    (1, 1, 0, MAX + 1, 0, 0, 0, ''),
    (0, 0, 3, 2000000, 5000000, -9, 2, 'X'),
    (0, 1, -3, 2000000, 5000000, 9, 6, 'XY'),
    (1, 0, 1, 0, 0, -2, 0, ''),
    (1, 1, 1, 1, 1, MAX, 1, 'X'),
    (0, 0, -2, 1 << 32, 1, -1, 0, 'Z'),
    (0, 0, MAX, 1, 2, 0, 6, 'Q'),
    (0, 1, -MAX - 1, 1, MAX, 67, 2, 'Z'),
    (1, 0, 1, MAX + 1, 0, 1, 2, 'Q'),
    (0, 0, 2, MAX, 1, 123, 6, ''),
    (0, 0, -1, 1, MAX + 1, 0, 0, ''),
    (1, 1, 1, 1, 1, 0, 7, 'X'),
    (1, 1, -1, 123, 0, -2, 7, 'X'),
    (0, 0, 1, 8, 1 << 40, -3, 3, 'Wide'),
]


def decode(code, instructions):
    cache = {}
    for i in instructions:
        try:
            row = x.decode(lambda pc, n: code[pc-VA:pc-VA+n], i.address)
        except x.EvidenceError:
            # x86_115 lacks the 66-prefixed MOVLPD/MOVHPD loads. These two
            # memory forms have the same 64-bit copy effect as MOVLPS/MOVHPS.
            assert i.mnemonic in ('movlpd', 'movhpd')
            a, b = i.operands
            assert i.op_str in ('xmm0, qword ptr [rcx + rax*8]', 'xmm1, qword ptr [rcx + rax*8]')
            assert b.size == 8
            row = x.Insn(i.address, i.size, i.mnemonic[:-1] + 's',
                         ('x', int(i.reg_name(a.reg)[3:])), ('m', RCX, RAX, 8, 0, None))
        assert row.size == i.size
        cache[i.address] = row
    return cache


class Reads(x.Memory):
    def bytes_at(self, addr, n):
        if addr == SCALE and n == 16:
            return struct.pack('<dd', 1e6, 0.)
        data = super().bytes_at(addr, n)
        if CAP <= addr < CAP + 32:
            self.capture.append([addr-CAP, n])
        if USER <= addr < USER + 20:
            lane = addr - USER
            ordinal = self.trace.count([lane, n])
            self.trace.append([lane, n])
            if self.fault:
                which, index = self.fault
                if which == ordinal and lane <= index < lane+n:
                    altered = bytearray(data)
                    altered[index-lane] ^= 1
                    data = bytes(altered)
        return data


class Stop(Exception):
    pass


class Runner:
    def __init__(self, image, code, instructions):
        self.cpu = x.Machine(image)
        self.cpu.read_code = lambda pc, n: code[pc-VA:pc-VA+n]
        self.cpu.memory = Reads(image)
        self.cpu.cache = decode(code, instructions)
        self.cache_size = len(self.cpu.cache)

    def case(self, index, fault=None):
        mode, kind, size, mark, entry, raw, decimals, name = CASES[index]
        cpu = self.cpu
        m = cpu.memory
        m.reset(0x20000)
        m.trace, m.capture, m.fault = [], [], fault
        events = []
        group, asset = 1, 10000
        dex = DEX + (0 if mode else 0x510)
        coin = name.encode()

        def put(addr, *words):
            for i, word in enumerate(words):
                m.write(addr+i*8, 8, word)

        def word(addr):
            return m.read(addr, 8)

        put(INDIRECT, CAP)
        put(CAP, MODE, CACHE, DEX, USER)
        put(MODE, mode, STATE)
        put(STATE+0x1338, DEX, 2)
        put(CELL, -37)
        put(dex+8, META, 1)
        put(dex+0x50, group)
        put(dex+0x150, MARK, 1)
        put(MARK+32, mark)
        put(META, len(coin), NAME, len(coin))
        m.write(META+29, 1, decimals)
        m.put_bytes(NAME, coin)
        m.put_bytes(USER, ADDRESS)
        put(POS, kind + (5 << 32), raw, size, 11, -22, 33, entry, 73)

        def lookup(_):
            assert (cpu.regs[RSI], cpu.regs[RDX]) == (CACHE, group)
            events.append(['lookup', group])
            put(cpu.regs[RDI], 1)

        def insert(_):
            assert word(cpu.regs[RDI]) == 1 and word(cpu.regs[RSI]) == STATE
            assert word(word(cpu.regs[RSI]+16)) == group
            events.append(['cache', m.bytes_at(word(cpu.regs[RSI]+8), 20).hex()])
            cpu.regs[RAX] = CELL

        def scan(_):
            assert (cpu.regs[RDI], cpu.regs[RSI], cpu.regs[RCX]) == (POS, asset, dex)
            events.append(['scan', m.bytes_at(cpu.regs[RDX], 20).hex(), cpu.regs[R8], cpu.regs[R9]])
            cpu.regs[RAX], cpu.xmm_result = 1, x.to_bits(3.25)

        def tiers(_):
            assert cpu.regs[RSI] == dex and cpu.regs[RDX] == 73
            events.append(['tiers', cpu.regs[RDX]])
            put(cpu.regs[RDI]+16, MAP)

        def bounds(_):
            assert cpu.regs[RSI] == MAP and word(cpu.regs[RDX]) == 2
            tag = word(cpu.regs[RDX]+16)
            events.append(['range', tag, word(cpu.regs[RDX]+24) if tag != 2 else None])
            put(cpu.regs[RDI], 0)  # RangeIter::Empty

        def allocate(_):
            assert cpu.regs[RDI] == len(coin) > 0
            events.append(['malloc', cpu.regs[RDI]])
            cpu.regs[RAX] = COPY

        def copy(_):
            assert (cpu.regs[RDI], cpu.regs[RSI], cpu.regs[RDX]) == (COPY, NAME, len(coin))
            events.append(['memcpy', cpu.regs[RDX]])
            m.copy(COPY, NAME, cpu.regs[RDX])
            cpu.regs[RAX] = COPY

        def panic(_):
            raise Stop

        cpu.calls = {0x2db67b0: lookup, 0x24226c0: insert, 0x44e0810: lambda _: events.append(['drop']),
                     0x3cd80d0: bounds}
        cpu.slots = {0x64e7f28: scan, 0x64e6dc0: tiers, 0x64df480: allocate, 0x64df508: copy,
                     0x64e4ea8: lambda _: events.append(['overflow', cpu.regs[RSI]]),
                     0x64df830: panic, 0x64df6a0: panic, 0x64df848: panic}
        m.statics = {s: s for s in cpu.slots}
        try:
            result = cpu.run(VA, {RDI: OUT, RSI: INDIRECT if size else 0, RDX: asset, RCX: POS})
            assert result == OUT
            row = bytearray(m.bytes_at(OUT, 144))
            if size:
                assert word(OUT) in (0, 1) and word(OUT+16) == 1-mode
                assert word(OUT+32) == word(OUT+48) == len(coin)
                assert word(OUT+40) == (COPY if coin else 1)
                assert m.bytes_at(COPY, len(coin)) == coin and row[136] == 50
                for off in (0, 16):
                    if word(OUT+off) == 0:
                        row[off+8:off+16] = bytes(8)
                output = row[:137].hex()
            else:
                assert word(OUT) == 2 and row[8:] == bytes([x.STACK_MARK])*136
                output = 'None'
        except Stop:
            output = 'panic@' + hex(cpu.regs[R8] if cpu.regs[RSI] == 43 else cpu.regs[RDI])
        assert len(cpu.cache) == self.cache_size
        assert m.bytes_at(OUT-8, 8) == m.bytes_at(OUT+144, 8) == bytes([x.STACK_MARK])*8
        return dict(events=events, reads=m.trace, captures=m.capture, output=output)
