# SPDX-License-Identifier: MIT
import sys
from hashlib import sha256
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'future-ready'))
from ready import CACHE, FUTURE, INNER, X, check, fragment, target

LOCK = CACHE + 0x6a8
WRAP, LENGTH = 0x29b8740, 0x2a42560


def clock(m):
    check(m.regs[X.RDI], 1)
    m.regs[X.RAX] = m.regs[X.RDX] = 0
    m.keep_rdx = True


def elapsed(m):
    m.memory.write(m.regs[X.RDI], 1, 1)


def start(img, patches=None):
    m = X.Machine(img, patches)
    m.regs = [X.POISON]*16
    m.regs[X.RSP] = X.STACK_TOP-0x108
    m.regs[X.RSI] = FUTURE
    m.memory.put_bytes(FUTURE, bytes(128))
    m.memory.write(FUTURE, 8, INNER)
    m.memory.write(INNER+8, 8, CACHE-0x708)
    fragment(m, 0x2969340, 0x2969382)
    return m


def compare(m, cached, live, refresh, readers):
    mem = m.memory
    rsp = m.regs[X.RSP]
    m.calls.update({0x5c842e0:clock, 0x5c84210:elapsed})
    m.real |= {WRAP}
    mem.write(CACHE+0x150, 1, 0)
    mem.write(CACHE+0x128, 4, 10**9)
    mem.write(CACHE+0x6c8, 1, 0)
    for i, v in enumerate([readers, cached+7, X.HEAP_BASE+0x10000, cached]):
        mem.write(LOCK+8*i, 8, v)
    header = mem.bytes_at(LOCK, 32)
    fragment(m, 0x2969470, LENGTH)
    check(m.regs[X.RDI], CACHE)
    check(m.regs[X.RSI], rsp)
    check(mem.bytes_at(mem.read(rsp+8, 8), mem.read(rsp+16, 8)), b'small_vault_summaries_get_len')
    fragment(m, LENGTH, 0x2a42640)
    check(mem.read(LOCK, 8), readers+16)
    # Local single-thread model for the one unsupported lock xadd. Its
    # flags are overwritten immediately by AND before the slow-path test.
    check(m.read_code(0x2a42640, 9), bytes.fromhex('f0480fc183a8060000'))
    addr = m.regs[X.RBX]+0x6a8
    old = mem.read(addr, 8)
    mem.write(addr, 8, (old+m.regs[X.RAX]) % (1<<64))
    m.regs[X.RAX] = old
    fragment(m, 0x2a42649, 0x29694b4)
    check(mem.bytes_at(LOCK, 32), header)
    check(m.regs[X.RSP], rsp)
    check((m.regs[X.RAX], m.regs[X.R12]), (cached, live))
    pc = 0x29694b4
    for _ in range(2):
        pc = m.step(X.decode(m.read_code, pc))
    check(pc, 0x29694bd if refresh else 0x2969615)
    return hex(pc)


def trial(img, row, readers, patches=None):
    m = start(img, patches)
    m.regs[X.RDX] = row[1]
    fragment(m, 0x296942d, 0x2969430)
    return compare(m, *row, readers)


def bounds(img, pairs):
    for a, b in pairs:
        check(img.exact_fde(a), (a,b))
        off = img.offset(a)
        print(hex(a), hex(b), sha256(img.blob[off:off+b-a]).hexdigest())


def fixtures():
    rows = [tuple(map(int, line.split())) for line in Path(sys.argv[1]).read_text().splitlines()]
    check(len(set(rows)), 25)
    return rows


if __name__ == '__main__':
    img = target()
    bounds(img, [(0x2969340,0x29698c1),(WRAP,0x29b90b2),(LENGTH,0x2a42a5c)])
    for row in fixtures():
        for readers in (0,16,48):
            print(*row, readers, trial(img, row, readers))
    for va, old, new in [(0x2a42635,0xc0,0xb0),(0x2a4263c,0xf0,0xe0),
                         (0x2a42961,0xf0,0xe8),(0x29694b8,0x84,0x85)]:
        check(X.Machine(img).read_code(va,1), bytes([old]))
        try:
            trial(img, (6,6,0), 16, {va:new})
        except ValueError as exc:
            print('rejected', hex(va), old, new, exc)
        else:
            raise AssertionError('mutation passed')
