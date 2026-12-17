"""Compare independent Rust with static x86 interpretation of an approval body."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / 'usd-send-withdraw'))
from replay import elf, ref, trace


def dump(va):
    end = elf.extents[va]
    print('FDE', hex(va), hex(end), elf.digest(elf.binary[va-4096:end-4096]))
    for i in elf.code(va, end):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, *i.op_str.split())


def compare(slot, variant, body, states):
    trace(body)
    key, name = elf.arm(slot, variant, body)
    machine = ref.sa_machine(elf.image, elf.extents)
    stream = ref.Stream(f're015-signed-action-{body:x}')
    lines, expected = [], []
    for k in range(128):
        c = ref.sa_make_case(stream, body, k)
        # Use the tail of the existing synthetic pool for dispatcher literals.
        pos = len(c['strs']) - len(key) - len(name)
        pool = c["strs"][:pos] + key + name
        mode = 'map' if c['map'] else 'array'
        for label, st in states(c['st']):
            case = dict(c, tag=key, variant=name, tag_at=pos, variant_at=pos+len(key),
                        strs=pool, fault=None, st=st)
            got = ref.sa_run_case(machine, case)
            assert ref.sa_compare(case, ref.sa_model(case), got) is None
            assert not got['stubs']
            record = (134+slot).to_bytes(8,'little') + st[:85]
            n = int.from_bytes(st[16:24], 'little')
            p = int.from_bytes(st[8:16], 'little') - ref.STR_AT
            end = 0 if label == 'nil' else p+n
            assert 0 <= end <= pos
            for data in (record, record[:92]+b'\x04', record[:92]):
                lines.append(f"{mode} {c['prefix'].hex()} {data.hex()} {pool[:end].hex()}\n")
            expected.extend([got['out'].hex(), 'rejected', 'rejected'])
            if label != 'nil':
                bad = record[:24] + (n+1).to_bytes(8,'little') + record[32:]
                lines.append(f"{mode} {c['prefix'].hex()} {bad.hex()} {pool[:end].hex()}\n")
                expected.append('rejected')
            if k < 2:
                print(mode, label, 'x86', got['out'].hex())
    elf.packet = root / 'string-record-bodies'
    with tempfile.TemporaryDirectory() as tmp:
        actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(lines),
                                         text=True).splitlines()
    assert len(actual) == len(expected)
    for i, (a, b) in enumerate(zip(actual, expected)):
        assert a == b, (i, a, b)
    rejected = actual.count('rejected')
    print('x86/Rust matches', len(actual)-rejected, 'adapter rejects', rejected,
          'newline joined results SHA256', hashlib.sha256('\n'.join(actual).encode()).hexdigest())


if __name__ == '__main__':
    dump(0x24a5850)
    dump(0x2eabb50)
    call = elf.code(0x24a588d, 0x24a5893)[0]
    got = call.address + call.size + call.operands[0].mem.disp
    assert got == 0x64e4d08 and elf.image.word(got) == 0x2eabb50
    for line in subprocess.check_output(['readelf','-rW',ref.BINARY], text=True).splitlines():
        if line.startswith(f'{got:016x} '):
            print(line)
            assert line.split()[2:] == ['R_X86_64_RELATIVE','2eabb50']
            break
    else:
        raise AssertionError('missing formatter relocation')
    digits = elf.binary[0x455d40:0x455d50]
    print('digits', digits)
    assert digits == b'0123456789abcdef'

    def states(st):
        yield 'input', st
        yield 'edges', st[:64] + bytes(19) + b'\xaf' + st[84:]

    compare(54, b'approveBuilderFee', 0x240ba90, states)
