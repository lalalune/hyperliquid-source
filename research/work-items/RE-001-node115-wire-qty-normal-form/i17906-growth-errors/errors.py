"""Replay both exits of the shared reserve handler without running the ELF."""
import sys
from pathlib import Path
from struct import unpack

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'i17906-writer-growth'))
from growth import Image, compare, cs


def overflow(image, addr):
    fde = image.index[addr]
    delta, size = unpack('<iI', image.get('.eh_frame', fde+8, 8))
    assert fde+8+delta == addr and size == 29
    if not image.node:
        sym = image.symbols[addr]
        assert sym['st_size'] == size
        print(sym.name)
    b = image.get('.text', addr, size)
    print('overflow', hex(addr), hex(fde), b.hex())
    _, _, msg, loc, length, call = cs.disasm(b, addr)
    assert [i.mnemonic for i in (msg,loc,length,call)] == ['lea','lea','mov','call']
    assert [i.bytes[:3].hex() for i in (msg,loc)] == ['488d3d','488d15']
    assert length.bytes[0] == 0xbe and call.bytes[:2].hex() == 'ff15'
    literal, record, slot = [i.address+i.size+i.disp for i in (msg,loc,call)]
    tag = length.operands[1].imm
    assert tag == 35
    text = image.get('.rodata', literal, tag >> 1)
    raw = image.get('.data.rel.ro', record, 24)
    _, n, line, col = unpack('<QQII', raw)
    assert n == 80
    path = image.get('.rodata', image.resolve(record), n)
    print('message', hex(literal), tag, text, 'following', image.get('.rodata', literal+17, 4))
    print('location', hex(record), raw.hex(), path, line, col)
    return (b, [i.address-addr+i.disp_offset for i in (msg,loc,call)]), image.resolve(slot), (text,raw,path)


def inspect(name):
    image = Image(name)
    _, err = image.trace()
    dispatch, (cap, alloc) = image.scan(err)
    assert dispatch[0][4:9].hex() == '4885ff7506'
    ov, fmt, data = overflow(image, cap)
    panic, (panic_sink,) = image.scan(fmt)
    swap, (handler,) = image.scan(alloc)
    shim, (oom_sink,) = image.scan(handler)
    assert swap[0][4:13] == shim[0][4:13] == bytes.fromhex('4889f84889f74889c6')
    print('sinks',hex(panic_sink),hex(oom_sink))
    return [dispatch,ov,panic,swap,shim], data


def verify(ref, candidate):
    assert ref[1] == candidate[1]
    compare(ref[0],candidate[0])


if __name__ == '__main__':
    if not __debug__:
        sys.exit('assertions required')
    ref = inspect('node')
    for name in ('a','b'):
        candidate = inspect(name)
        verify(ref,candidate)
    rows, (text,raw,path) = candidate
    for label, data in [('message', (text+b'x',raw,path)),
                        ('line', (text,raw[:16]+bytes([raw[16]^1])+raw[17:],path)),
                        ('path', (text,raw,path[:-1]+b'X'))]:
        try:
            verify(ref,(rows,data))
        except AssertionError:
            print('rejected',label)
        else:
            raise RuntimeError(label)
    b, mask = rows[0]
    try:
        compare(ref[0][:1],[(b[:7]+bytes([b[7]^1])+b[8:],mask)])
    except AssertionError:
        print('rejected reversed branch')
    else:
        raise RuntimeError('branch')
