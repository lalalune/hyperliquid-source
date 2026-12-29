"""RE-010. Carry the compact EvmUserModify map into the EvmRawTx lookup."""
from pathlib import Path
import struct
import sys

WORK = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(WORK / name) for name in (
    'RE-010-node115-dispatch-arm-emulation', 'RE-010-node115-i3924-step2-b'
)]
import emulate as e
import paths as p
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COPIES = {
    "central": (0x2a1dd50, 0x2db04b0, 0x24ca4f0, 0x2db5da0, 0x2424400, 0x24c05c0, 0x24e2310),
    "timed": (0x4fb8990, 0x4dc0680, 0x57f9bf0, 0x4dc91f0, 0x4da56b0, 0x57efce0, 0x58120d0),
    "recording": (0x4fb7b60, 0x4dc0680, 0x57f9bf0, 0x4dc91f0, 0x4da56b0, 0x57efce0, 0x58120d0),
}
USER = e.USER_ADDR
OTHER = USER[:-1] + bytes([USER[-1] ^ 1])
CAP = 8
EMPTY = (struct.pack("<4Q", CAP, e.EVM_NODE, CAP-1, 0), bytes([0xcd]) * (56*CAP))
original = e.populate_wrapper_state


def populate(m, copy, idx, opts):
    arg = original(m, copy, idx, opts)
    d = m.memory
    d.statics[0x64df568] = e.FAKE_MEMCPY
    header, slots = opts['compact']
    d.put_bytes(e.CTX1+e.COPY_OFFSETS[copy]['evm_map'], header)
    d.put_bytes(e.EVM_NODE, slots)
    return arg


def write(image, copy, wrapper, compact, owner, value, enabled):
    e.REAL_HELPERS_BY_INDEX[65] = frozenset(COPIES[copy][2:])
    m = e.TracingMachine(image)
    result = e.run_generic(image, copy, wrapper, 65, machine=m, opts=dict(
        caller=owner, evm_enabled=enabled, evm_payload=value, compact=compact))
    assert result['status'] == 'ok', result
    allowed = set(COPIES[copy][2:]) | set(e.ROLES[copy].values()) | {0x57f8ff0}
    assert set(result["called"]) <= allowed
    assert result['out0'] == (14 if enabled else 15)
    if not enabled:
        assert result['outtag'] == 0x92
    d = m.memory
    base = e.CTX1+e.COPY_OFFSETS[copy]['evm_map']
    new = d.bytes_at(base, 32), d.bytes_at(e.EVM_NODE, 56*CAP)
    cap, ptr, head, length = struct.unpack('<4Q', new[0])
    assert cap == CAP and ptr == e.EVM_NODE and head < cap and length <= 2
    if not enabled or value == 2:
        assert compact == new
    return new


def check(image, copy, compact, sender, populated, patch=None):
    handler, lookup, search, *_ = COPIES[copy]
    m = p.install(image)
    m.real.update([lookup, search])
    if patch:
        va, old, new = patch
        assert image.blob[image.offset(va)] == old
        m.patches[va] = new
    d = m.memory
    d.reset(0x20000)
    sp = x.STACK_TOP-0x2000
    pool = e.HB+0x11000
    header = e.CTX1+e.COPY_OFFSETS[copy]['evm_map']
    d.put_bytes(header, compact[0])
    d.put_bytes(e.EVM_NODE, compact[1])
    d.put_bytes(e.CTX1+96, p.timestamp(3))
    d.write(sp+8, 8, e.OUT)
    d.write(sp+16, 8, e.CTX1)
    d.put_bytes(sp+32, sender)
    d.put_bytes(sp+0x2f0, sender)
    p.puttx(d, sp+0x1a0, 2, 1, 8, 110, 110)
    # Both pools are populated for the same sender. Only the small pool
    # contains a duplicate. The big pool fails the priority fee check.
    for index, offset in enumerate((0x2240, 0x25f0)):
        row = pool+index*0x1000
        item = row+0x100
        d.put_bytes(pool+offset, struct.pack('<4Q', 1, row, 0, int(populated)))
        d.put_bytes(row, USER)
        d.put_bytes(row+24, struct.pack('<3Q', 1, item, 1))
        d.put_bytes(item, p.timestamp(2))
        p.puttx(d, item+16, 2, 1+index, 8, 100, 101)
    d.statics[0x64df508] = 0x64df508

    def copy_bytes(cpu):
        assert cpu.regs[x.RDX] == 368
        d.copy(cpu.regs[x.RDI], cpu.regs[x.RSI], 368)
        cpu.regs[x.RAX] = cpu.regs[x.RDI]

    m.slots[0x64df508] = copy_bytes
    m.regs[x.RSP], m.regs[x.R13], m.regs[x.R15] = sp, pool, header
    pc = handler+0xb0b
    selected = flag = None
    seen = set()
    for _ in range(5000):
        if pc in (handler+0xcbe, handler+0x5df):
            break
        if pc == handler+0xb33:
            ptr = m.regs[x.RAX]
            if ptr:
                assert e.EVM_NODE <= ptr < e.EVM_NODE+56*CAP
                assert d.bytes_at(ptr-24, 20) == sender
                flag = d.read(ptr+28, 1)
        if pc == p.START:
            selected = m.regs[x.RSI]-pool
            assert d.bytes_at(m.regs[x.RCX], 20) == sender
        seen.add(pc)
        pc = m.step(x.decode(m.read_code, pc))
    else:
        raise AssertionError("step limit")
    assert {lookup, search, p.START} <= seen
    assert compact == (d.bytes_at(header, 32), d.bytes_at(e.EVM_NODE, 56*CAP))
    assert selected in (0x2240, 0x25f0)
    if pc == handler+0xcbe:
        assert m.regs[x.RSI] == pool
        assert d.bytes_at(m.regs[x.RCX]+336, 20) == sender
        return flag, selected, 0, m.regs[x.RDX]
    assert d.read(e.OUT+16, 2) == 0x160 and d.read(e.OUT+32, 1) == 3
    return flag, selected, d.read(e.OUT+48, 8), None


def trace(image, copy, wrapper):
    handler, lookup, search, *_ = COPIES[copy]
    assert image.exact_fde(handler) == (handler, handler+3617)
    start = image.offset(handler)
    body = image.blob[start:start+3617]
    offset = e.COPY_OFFSETS[copy]['evm_map']
    assert body[0x4d6:0x4dd] == b'\x4d\x8d\xbe' + struct.pack('<I', offset)
    for site, dest in ((0xb2e, lookup), (0xbdc, p.START)):
        assert body[site] == 0xe8
        assert handler+site+5+struct.unpack_from('<i', body, site+1)[0] == dest
    assert body[0xb41:0xb45] == bytes.fromhex('0fb6681c')
    assert body[0xca7:0xcab] == bytes.fromhex('400fb6d5')
    print(copy, 'map', hex(offset), 'FDEs',
          *(f'{a:x}-{b:x}' for a, b in map(image.exact_fde, (wrapper, handler, lookup, search, p.START))))
    print('handler map, lookup, pool, submit flag', body[0x4d6:0x4dd].hex(),
          body[0xb2b:0xb83].hex(), body[0xca7:0xcab].hex())


def links(image):
    entries = e.load_entries()
    e.populate_wrapper_state = populate
    output = ['copy\twriter\tenabled\tpayload\tsender\tstored\tpool\trejection\tforwarded']
    changes = [(0, 1, 2), (1, 1, 1), (0, 1, 0), (0, 1, 1), (0, 1, 2),
               (0, 0, 0), (1, 1, 0), (0, 1, 255), (0, 1, 0)]
    for name in COPIES:
        compact = EMPTY
        wrapper = entries[name, 65]['wrapper']
        trace(image, name, wrapper)
        for writer, enabled, value in changes:
            compact = write(image, name, wrapper, compact, (USER, OTHER)[writer], value, enabled)
            for index, sender in enumerate((USER, OTHER)):
                flag, pool, code, forwarded = check(image, name, compact, sender, True)
                if sender == USER:
                    assert code in (38, 42) and forwarded is None
                else:
                    assert code == 0
                empty = check(image, name, compact, sender, False)
                assert empty[:3] == (flag, pool, 0)
                line = (name, writer, enabled, value, index, flag, hex(pool), code, empty[3])
                output.append('\t'.join('-' if s is None else str(s) for s in line))
            if name == 'central' and value == 255:
                for field, full in [((0x2a1e894, 28, 27), True), ((0x2a1e8d1, 0x45, 0x44), True),
                                    ((0x2a1e9f9, 0xb6, 0xbe), False)]:
                    before = check(image, name, compact, USER, full)
                    after = check(image, name, compact, USER, full, field)
                    assert before[2:] != after[2:]
                    print('mutation', hex(field[0]), before, '->', after)
    return '\n'.join(output)+'\n'


def replay_guard(image):
    from csv import DictReader
    file = WORK / 'RE-010-node115-i3924-step2-b/paths.tsv'
    machine = p.install(image)
    count = 0
    with file.open() as stream:
        for row in DictReader(stream, delimiter='\t'):
            inputs = list(map(int, row['inputs'].split()))
            for copy, (handler, *_) in COPIES.items():
                outcome, rows = p.run(machine, handler, inputs)
                assert outcome == (int(row['pool'], 0), int(row['outer'], 0), int(row[copy]))
                assert (','.join(map(str, rows)) or '-') == row['compared_rows']
                count += 1
    assert count == 614 * 3
    print('Repeated original guard paths', count)


if __name__ == '__main__':
    if sys.flags.optimize:
        raise RuntimeError("run without -O")
    print('node115', SHA)
    image = x.load_image(expected=SHA)
    observed = links(image)
    path = Path(__file__).with_name('links.tsv')
    if sys.argv[1:] == ['--write']:
        path.write_text(observed, encoding="utf-8")
    assert observed == path.read_text(encoding="utf-8")
    print('Pairs with populated and empty pools', len(observed.splitlines()) - 1)
    replay_guard(image)
