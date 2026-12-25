#!/usr/bin/env python3
"""IMUL r, r/m, imm (69/6B) in transport_peer_count_115 and
transport_lz4_stream_api_115 (#115).

peer_count decoded neither form; lz4_stream_api decoded 69 but not
the imm8 form 6B, so e.g. 6b c1 fb (imul eax, ecx, -5) was refused
by both interpreters.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_lz4_stream_api_115 as lz4  # noqa: E402
import transport_peer_count_115 as peer  # noqa: E402

VA = 0x1000


def peer_run(code, regs=None):
    insn = peer.decode(code + b"\x90" * 16, VA, VA)
    m = peer.Machine(None, [])
    m.fresh()
    for idx, value in (regs or {}).items():
        m.regs[idx] = value
    m.step(insn)
    return insn, m


class FakeImage:
    def __init__(self, code):
        self.code = code + b"\x90" * 16

    def byte(self, va):
        return self.code[va - VA]

    def window(self, va, n=16):
        return self.code[va - VA:va - VA + n]


def lz4_run(code, regs=None):
    insn = lz4.decode_uncached(FakeImage(code), VA)
    m = lz4.Machine(None, 0, 0)
    for idx, value in (regs or {}).items():
        m.regs[idx] = value
    m.step(insn)
    return insn, m


def main():
    # peer_count: 6B imm8 sign-extended, 69 imm32, 66 imm16, REX.W.
    insn, m = peer_run(b"\x6b\xc1\xfb", {1: 7})  # imul eax, ecx, -5
    assert (insn.op, insn.width, insn.cc, insn.size) == ("imul3", 4, -5, 3)
    assert m.regs[0] == (-35) & 0xFFFFFFFF
    assert (m.f["c"], m.f["o"], m.f["z"], m.f["s"]) == (0, 0, 0, 1)

    insn, m = peer_run(b"\x69\xc1\x00\x00\x01\x00", {1: 0x10000})
    assert (insn.cc, insn.size) == (0x10000, 6)  # imul eax, ecx, 65536
    assert m.regs[0] == 0 and (m.f["c"], m.f["o"], m.f["z"]) == (1, 1, 1)

    insn, m = peer_run(b"\x66\x6b\xc1\x02", {1: 0x4000})  # imul ax, cx, 2
    assert (insn.width, insn.size) == (2, 4)
    assert m.regs[0] & 0xFFFF == 0x8000
    assert (m.f["c"], m.f["o"], m.f["s"]) == (1, 1, 1)

    insn, m = peer_run(b"\x48\x6b\xc1\xff", {1: (-2) & (1 << 64) - 1})
    assert (insn.width, insn.cc) == (8, -1)  # imul rax, rcx, -1
    assert m.regs[0] == 2 and (m.f["c"], m.f["o"]) == (0, 0)

    # peer_count memory source: imul eax, [rcx], 3
    insn = peer.decode(b"\x6b\x01\x03" + b"\x90" * 16, VA, VA)
    m = peer.Machine(None, [])
    m.fresh()
    m.mem.map(0x20000, 0x1000)
    m.mem.put(0x20000, (-4) & 0xFFFFFFFF, 4)
    m.regs[1] = 0x20000
    m.step(insn)
    assert m.regs[0] == (-12) & 0xFFFFFFFF and m.f["c"] == 0

    # lz4_stream_api: 6B joins the existing 69/imul3 path.
    insn, m = lz4_run(b"\x6b\xc1\xfb", {1: 7})  # imul eax, ecx, -5
    assert (insn.op, insn.bits, insn.imm, insn.size) == ("imul3", 32, -5, 3)
    assert m.regs[0] == (-35) & 0xFFFFFFFF
    assert (m.flags["cf"], m.flags["of"]) == (0, 0)

    insn, m = lz4_run(b"\x48\x6b\xc1\x02", {1: 1 << 62})  # imul rax, rcx, 2
    assert (insn.bits, insn.imm) == (64, 2)
    assert m.regs[0] == 1 << 63
    assert (m.flags["cf"], m.flags["of"]) == (1, 1)

    insn, m = lz4_run(b"\x66\x6b\xc1\xff", {1: 5})  # imul ax, cx, -1
    assert (insn.bits, insn.size) == (16, 4)
    assert m.regs[0] & 0xFFFF == (-5) & 0xFFFF
    assert (m.flags["cf"], m.flags["of"]) == (0, 0)

    # 69 control still decodes in lz4_stream_api.
    insn, m = lz4_run(b"\x69\xc1\x00\x00\x01\x00", {1: 3})
    assert (insn.op, insn.imm, insn.size) == ("imul3", 0x10000, 6)
    assert m.regs[0] == 0x30000 and m.flags["cf"] == 0

    print("ok")


if __name__ == "__main__":
    main()
