"""Offline #115 Sync path audit. Run from the repository root."""
import hashlib
import json
import struct
import sys
from collections import Counter
from pathlib import Path

import capstone

here = Path(__file__).resolve().parent
binary = Path('artifacts/node/115/hl-node').read_bytes()
digest = hashlib.sha256(binary).hexdigest()
assert digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
print(sys.version.split()[0], capstone.__version__, digest)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
base = 0x6052800
code = {}
pads = {}


def i32(pos):
    return struct.unpack_from('<i', binary, pos)[0]


def fde(pos, start, length, expected):
    # Pinned CIE zPLR, pcrel sdata4 for both start and LSDA.
    cie = pos + 4 - i32(pos + 4)
    assert cie == 0x13d7108
    assert binary[cie+8:cie+25].hex() == '017a504c5200017810079b4d7d12051b1b'
    assert pos + 8 + i32(pos+8) == start and i32(pos+12) == length
    assert binary[pos+16] == 4
    table = pos + 17 + i32(pos+17)
    assert binary[table:table+3] == b'\xff\xff\x01'
    end = table + 4 + binary[table+3]
    print('FDE', hex(pos), binary[pos:pos+4+i32(pos)].hex(),
          'LSDA', hex(table), binary[table:end].hex())
    body = binary[start-4096:start-4096+length]
    assert hashlib.sha256(body).hexdigest() == expected
    block = list(md.disasm(body, start))
    assert sum(i.size for i in block) == length
    code.update((i.address, i) for i in block)
    data = iter(binary[table+4:end])

    def uleb():
        value = shift = 0
        while True:
            x = next(data)
            value |= (x & 127) << shift
            if x < 128:
                return value
            shift += 7

    while (first := next(data, None)) is not None:
        # The first field can also span multiple bytes.
        offset = first if first < 128 else (first & 127) + (uleb() << 7)
        size, pad, action = uleb(), uleb(), uleb()
        assert action == 0
        for i in block:
            if i.mnemonic == 'call' and start+offset <= i.address < start+offset+size:
                assert i.address+i.size <= start+offset+size
                pads[i.address] = start+pad if pad else None
                print('LSDA call', hex(i.address), 'pad', hex(pads[i.address] or 0))


fde(0x1400794, base, 494, '6de1b149335b8aaa0377bd4d0f9a72fe688304c740725e6e4490fea4308fd9d9')
fde(0x14007cc, 0x60527a6, 87, '0f2e32ed5e4030a260198ce167722a997238f3b40fda5d19aae8cc13c3980f7e')
assert [pads[base+x] for x in (0x43, 0xa6, 0xd3, 0xef)] == [
    base+0x1d6, None, base+0x1e2, base+0x1e2]
for i in sorted(code.values(), key=lambda ins: ins.address):
    if i.mnemonic.startswith('j') or i.mnemonic == 'call' or i.address-base in (
            0x1f, 0xda, 0x15f, 0x1a0, 0x7a, -71, -32):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def walk(x):
    """Follow actual branch destinations. Flags supplied at known tests only."""
    seen, pending = x['seen_error'], x['pending_sync']
    tracer = x['io_tracer']
    flush = sync = False
    receiver = None
    events = []
    pc = base
    for _ in range(150):
        i = code[pc]
        k = pc-base
        pc += i.size
        if i.mnemonic == 'jmp':
            pc = i.operands[0].imm
        elif i.mnemonic in ('je', 'jne'):
            zero = {
                0x28: lambda: not seen,
                0x6e: lambda: True,  # previous-error state initialized null
                0xaf: lambda: x['flush_result']['code'] == 0,
                0xc0: lambda: tracer is None,
                0xca: lambda: not tracer['tracing_enabled'],
                0xd8: lambda: not x['fs_tracer']['target']['use_direct_io'],
                0xe1: lambda: not pending,
                0x137: lambda: x['flush_result']['state'] is None,
                0x146: lambda: True,  # moved-from state zeroed
                0x153: lambda: x['sync_result']['code'] == 0,
                0x17b: lambda: x['sync_result' if sync else 'flush_result']['state'] is None,
                -83: lambda: True,
                -44: lambda: x['flush_result']['state'] is None,
            }
            if k in (0x83, -62, -23):
                events.append(hex(i.address))
                z = x['canary_ok']
            else:
                z = zero[k]()
            if z == (i.mnemonic == 'je'):
                pc = i.operands[0].imm
        elif k == 0x190:
            receiver = 'target'
        elif k in (0x15f, 0x1a0):
            assert i.mnemonic == 'mov' and i.operands[0].mem.base == capstone.x86.X86_REG_RBP
            field, value = i.operands[0].mem.disp, i.operands[1].imm
            events.append(f'{field:x}={value}')
            if field == 0x88:
                pending = bool(value)
            else:
                assert field == 0x89
                seen = bool(value)
        elif i.mnemonic == 'call':
            if k == 0xd3:
                assert i.op_str == 'qword ptr [rax + 0x60]'
                receiver = receiver or 'wrapper'
                events.append(receiver)
                throws = x.get('use_direct_io_throws')
            else:
                target = i.operands[0].imm
                if target == 0x63f0d70:
                    result = 'stack_check_failed'
                    break
                if target == 0x63f0a50:
                    result = 'resume'
                    break
                if target == 0x63f0dc0:
                    events.append('delete')
                    continue
                if target == 0x6051a20:
                    flush = True
                    events.append('flush')
                    throws = x.get('flush_throws')
                elif target == 0x604c900:
                    sync = True
                    events.append('sync')
                    throws = x.get('sync_throws')
                else:
                    assert target == 0x63f0e30
                    events.append('new')
                    throws = x.get('new_throws') == 'prev_error'
            if throws:
                pc = pads[i.address]
                if pc is None:
                    result = 'throw_flush'
                    break
                events.append(hex(pc))
        elif i.mnemonic == 'ret':
            result = 'ok'
            break
    else:
        raise AssertionError('unterminated path')
    return dict(outcome=result, seen_error=seen, pending_sync=pending,
                effective=receiver, flush_called=flush, sync_internal_called=sync), events


def audit(path, expected_hash, expected_delta):
    raw = path.read_bytes()
    assert hashlib.sha256(raw).hexdigest() == expected_hash
    counts = Counter()
    for row in raw.decode().splitlines()[1:]:
        _, name, inp, out = row.split('\t')
        x = json.loads(inp)
        if x.get('canary_ok', True):
            continue
        actual, trace = walk(x)
        good, good_trace = walk(dict(x, canary_ok=True))
        assert trace == good_trace
        assert (actual['outcome'], good['outcome']) in {
            ('stack_check_failed', 'ok'), ('stack_check_failed', 'resume'),
            ('throw_flush', 'throw_flush')}
        old = json.loads(out)
        delta = [key for key in actual if actual[key] != old[key]]
        counts['rows'] += 1
        counts['different'] += bool(delta)
        counts['sync'] += actual['sync_internal_called']
        print(name, *trace, actual['outcome'], 'delta', ','.join(delta) or '-')
    print(expected_hash, dict(counts))
    assert counts == dict(rows=40, different=expected_delta, sync=0)


if __name__ == '__main__':
    # Optional archived input first, so the original two-sided audit.log
    # still replays byte for byte against the integrated case ledger.
    if len(sys.argv) == 2:
        audit(Path(sys.argv[1]), '4d659d3584034625b2e739de4cd96eb6dc28aa9327ccceb3cf4e532e91f0c573', 20)
    audit(here.parent/'cases.tsv', '342c484ae3def7a698c9e4278cc1938fd9fe6025f91829f453a97db37499d892', 0)
