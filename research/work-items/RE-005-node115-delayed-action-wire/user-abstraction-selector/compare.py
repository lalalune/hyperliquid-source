"""Join the dispatcher to a user body. Interpret valid stores only."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
driver = runpy.run_path(str(root / 'builder-fee-address/compare.py'))
elf, ref = driver['elf'], driver['ref']


def check(slot, literal, body, flags, chain_at):
    flag_at = 60 if chain_at == 61 else 61
    driver['trace'](body)
    key, name = elf.arm(slot, literal, body)
    machine = ref.sa_machine(elf.image, elf.extents)
    stream = ref.Stream(f'user-selector-{slot}')
    inputs, expected = [], []
    for k in range(64):
        c = ref.fl_make_case(stream, body, k)
        pos = len(c['strs']) - len(key) - len(name)
        pool = c['strs'][:pos] + key + name
        mode = 'map' if k % 2 else 'array'
        for flag in range(flags):
            st = bytearray(c['st'])
            st[chain_at] = (k // 2) % 4
            st[flag_at] = flag
            st[62:64] = bytes([k, 255-k])
            case = dict(c, st=bytes(st), tag=key, variant=name, tag_at=pos, variant_at=pos+len(key),
                        strs=pool, map=k % 2, fault=None)
            got = ref.sa_run_case(machine, case)
            assert not got['stubs']
            assert ref.sa_compare(case, ref.sa_model(case), got) is None
            record = (134+slot).to_bytes(8, 'little') + st[:62]

            def add(data, result='rejected'):
                inputs.append(f"{mode} {c['prefix'].hex()} {data.hex()} \n")
                expected.append(result)

            add(record, got['out'].hex())
            add(record + st[62:64], got['out'].hex())
            add(record[:-1])
            for at, invalid in ((chain_at+8, 4), (flag_at+8, flags), (7, 1)):
                bad = bytearray(record)
                bad[at] = invalid
                add(bad)
            if k < 2:
                print(mode, record.hex(), 'x86', got['out'].hex())
    elf.packet = root / 'string-record-bodies'
    with tempfile.TemporaryDirectory() as tmp:
        actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(inputs),
                                         text=True).splitlines()
    assert len(actual) == len(expected)
    for i, (a, b) in enumerate(zip(actual, expected)):
        assert a == b, (i, a, b)
    print(name, 'x86 cases', 64*flags, 'Rust matches', 128*flags,
          'rejects', actual.count('rejected'), 'SHA256 newline results',
          hashlib.sha256('\n'.join(actual).encode()).hexdigest())


if __name__ == '__main__':
    driver['dump'](0x24596c0)
    print('0x5ed130', elf.binary[0x5ed130:0x5ed148].hex(),
          ref.fh_table_rows(elf.image, elf.extents))
    assert elf.binary[0x5ed60f:0x5ed61a] == b'abstraction'
    check(77, b'userSetAbstraction', 0x240dec0, 5, 61)
