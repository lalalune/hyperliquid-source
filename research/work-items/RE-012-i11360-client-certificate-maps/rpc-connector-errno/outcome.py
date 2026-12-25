"""Interpret the one-address peer connect result up to registration or error reporting."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent/'rpc-connector-sockaddr'))
from address import (X, CONFIG, CONNECT, DIAL, STREAM, SOCKET, trace, prepare,
                     require, advance, native, compare)

REGISTER, REPORT = 0x5ab3f74, 0x5a6654f
DROP = 0x475b210

BOX = CONFIG+128


def bind_error(m):
    mem, r = m.memory, m.regs
    def metadata(vm):
        mem.put_bytes(r[X.RDI], bytes(range(48)))

    def allocate(vm):
        require(r[X.RDI] == 64, 'size')
        r[X.RAX] = BOX

    for slot, hook in [(0x64e00b8, metadata), (0x64df480, allocate)]:
        mem.statics[slot] = slot
        m.slots[slot] = hook



def start():
    image, m = prepare()
    require(image.relative()[0x64e7788] == SOCKET, 'helper')
    m.memory.statics[0x64e7788] = SOCKET
    m.real |= {STREAM, SOCKET, DROP, 0x5a41f10, 0x4ece740, 0x4ece680}
    bind_error(m)
    return image, m


def outcome(m, seen, state, rc, errno):
    trace(m, set(), 0x04030201, 1, state, 0, 0)
    mem, r = m.memory, m.regs
    events = []
    def location(vm):
        events.append('errno')
        r[X.RAX] = CONFIG+32
        mem.write(CONFIG+32, 4, errno)

    def close(vm):
        events.append('close'+str(r[X.RDI]))
        r[X.RAX] = 0

    def copy(vm):
        dst, src, size = r[X.RDI], r[X.RSI], r[X.RDX]
        require(size == 0x88 or dst == DIAL+0xad0 and size == 0x98, f'{dst-DIAL:x} {size:x} {src-DIAL:x}')
        mem.put_bytes(dst, mem.bytes_at(src, size))
        r[X.RAX] = dst

    mem.statics.update({slot: slot for slot in (0x64dffc8, 0x64dfe78)})
    m.slots.update({0x64dffc8: location, 0x64dfe78: close, 0x64df508: copy})
    m.stub(lambda vm: r.__setitem__(X.RAX, rc & 0xffffffff))
    advance(m, CONNECT+6, {0x5ab3f1d}, seen)
    result = r[X.RSP]+16
    tag = mem.read(result, 4)
    payload = mem.read(result+8, 8) if tag else mem.read(result+4, 4)
    stop = advance(m, 0x5ab3f1d, {REGISTER, REPORT}, seen)
    seen.update((CONNECT, stop))
    out = [','.join(events) or '-', tag, payload]
    if stop == REGISTER:
        require(r[X.RCX] == 0 and r[X.R8] == CONFIG, 'context')
        return out + ['register', mem.read(r[X.RSI], 4), r[X.RDX]]
    sp = r[X.RSP]
    require(mem.read(DIAL+0xad8, 8) == BOX == mem.read(sp+0x60, 8), 'error spill')
    require(mem.read(BOX, 8) == 0x649e4d8 and mem.bytes_at(BOX+8, 48) == bytes(range(48)), 'layout')
    return out + ['report', mem.read(DIAL+0xad0, 4), mem.read(BOX+56, 8)]


def main():
    image, m = start()
    initial, seen, rows = m.regs[:], set(), []
    for state in (0, 1):
        for rc in (-1, 0, 1, -2147483648):
            for errno in (0, 4, 11, 101, 110, 111, 114, 115, 116, 0x173, 0xffffffff):
                m.regs[:] = initial
                case = [state, rc, errno]
                out = outcome(m, seen, *case)
                rows.append((case, ' '.join(map(str, out))))
                print(*case, *out)
    native(image, {image.fde(a)[0] for a in seen}, seen)
    compare(sys.argv[1], rows)


if __name__ == '__main__':
    main()
