"""Exercise the single-byte agent body directly in the RE-015 interpreter."""
import hashlib
from pathlib import Path
import runpy
import subprocess
import tempfile

root = Path(__file__).resolve().parent.parent
driver = runpy.run_path(str(root / 'builder-fee-address/compare.py'))
elf, ref = driver['elf'], driver['ref']
body = 0x240e970
driver['trace'](body)
key, name = elf.arm(78, b'agentSetAbstraction', body)
driver['dump'](0x24596c0)
print('0x5ed130', elf.binary[0x5ed130:0x5ed148].hex(), ref.fh_table_rows(elf.image, elf.extents))
assert elf.binary[0x5ed60f:0x5ed61a] == b'abstraction'
machine = ref.sa_machine(elf.image, elf.extents)
stream = ref.Stream('agent-selector')
lines, expected = [], []
for k in range(64):
    # Borrow buffer fixtures only. Replace the entire payload and entry.
    c = ref.fl_make_case(stream, 0x240dec0, k)
    mode = 'map' if k % 2 else 'array'
    for flag in range(5):
        st = bytes([flag]) + bytes([k * 4 + flag % 4]) * (len(c['st']) - 1)
        case = dict(c, body=body, st=st, tag=key, variant=name, tag_at=0, variant_at=len(key),
                    strs=(key + name).ljust(len(c['strs']), b'\0'), map=k % 2, fault=None)
        got = ref.sa_run_case(machine, case)
        assert got['panic'] is None and not got['stubs']
        assert got['regs_ok'] and got['tail_clean'] and got['st_same']
        assert got['result'] == ref.sa_OK_TRIPLE.to_bytes(8, 'little') + b'\x5a' * 16
        assert got['ret'] == ref.OUT_AT and got['ptr'] == ref.BUF_AT
        word = (134 + 78).to_bytes(8, 'little')
        for record in (word + st[:1], word + st, word, word + bytes([5+k]), word[:7]+b'\1'+st):
            lines.append(f"{mode} {c['prefix'].hex()} {record.hex()} \n")
            expected.append(got['out'].hex() if record.startswith(word+st[:1]) else 'rejected')
        if k < 2:
            print(mode, (word + st[:1]).hex(), 'x86', got['out'].hex())
elf.packet = root / 'string-record-bodies'
with tempfile.TemporaryDirectory() as tmp:
    actual = subprocess.check_output([elf.compile_probe(tmp)], input=''.join(lines),
                                     text=True).splitlines()
assert len(actual) == len(expected)
for i, (a, b) in enumerate(zip(actual, expected)):
    assert a == b, (i, a, b)
print('320 x86 cases, Rust matches', len(actual)-actual.count('rejected'),
      'rejects', actual.count('rejected'), hashlib.sha256('\n'.join(actual).encode()).hexdigest())
