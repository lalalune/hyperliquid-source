"""Static tag-four batch dispatch, seed and payload comparison for RE-004."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess

assert __debug__
root = Path(__file__).resolve().parent.parent


def replay(path):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        data = runpy.run_path(str(path/'replay.py'))
    assert out.getvalue() == (path/'offline.log').read_text(encoding="utf-8"), path.name
    print('replayed', path.name)
    return data


shared = replay(root/'shared-segment-maps')
replay(root/'control-probes')
middle = replay(root/'middle-batch-lookup')
gate = replay(root.parent/'RE-004-node115-fee-solvency-and-vlm-gates/tag-four-thresholds')
print('RE-004 #3913 fees #115', middle['digest'])
lookup = middle['lookup']
probe = middle['decode'](0xe6efbc, 0x3ee6c20, 0x3ee6d4c)
for a in (0x560f185, 0x560f1a5, 0x560f1d1, 0x560f1f3, 0x560f1f5, 0x560f1f8,
          0x471688b, 0x47168d5, 0x47168d9, 0x47168ec, 0x4716903, 0x4716910,
          0x471691a, 0x4716921, 0x4716923, 0x5ab7fb3, 0x5ab8064, 0x543e11a, 0x543e12f):
    i = lookup[a]
    print(hex(a), i.bytes.hex(), i.mnemonic, i.op_str)
assert lookup[0x560f185].op_str == 'rdi, [r12 + 0x3c58]'
assert lookup[0x560f1f5].op_str == 'rdx, r12'
assert lookup[0x560f1f3].op_str == 'esi, esi'
assert lookup[0x471688b].disp == 16
assert lookup[0x4716903].operands[1].imm + probe[0x3ee6c2e].disp == 32
assert probe[0x3ee6cab].operands[2].imm == lookup[0x4716923].operands[2].imm
assert probe[0x3ee6c97].disp == lookup[0x471691a].disp == -8
assert probe[0x3ee6c9e].mnemonic == lookup[0x4716921].mnemonic == 'jae'
assert [probe[a].disp for a in (0x3ee6cb4, 0x3ee6cc4)] == [32, 48]


def seed_bits(code, bit):
    offsets = [code[a].disp for a in (0x47168d5, 0x47168d9)]
    assert offsets == [56, 64], 'seeds'
    header = bytearray(72)
    header[56+bit//8] = 1 << (bit % 8)
    seeds = b''.join(header[k:k+8] for k in offsets)
    return int.from_bytes(seeds, 'little').bit_length()-1


bad = lookup.copy()
bad[0x47168d5] = lookup[0x47168d9]
try:
    seed_bits(bad, 0)
except AssertionError as error:
    assert str(error) == 'seeds'
    print('duplicate high seed rejected')
else:
    raise AssertionError
for bit in (0, 63):
    h = shared['hashes'][seed_bits(lookup, bit)]
    print('bit hash bucket control', bit, hex(h), h & 31, h >> probe[0x3ee6c27].operands[1].imm)
cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test mapped_gate -- --nocapture --exact mapped'
print(cmd)
rows = [s for s in subprocess.check_output(cmd.split(), text=True).splitlines() if s.startswith('mapped ')]
assert len(rows) == 840
index = rejects = 0
bits, scale = gate['bits'], gate['scale']
for mode in range(5):
    for count in range(4):
        # Empty, singleton miss/hit, collision miss/hit. The second
        # backing record has the last address bit changed and misses.
        selected = count if mode in (2, 4) else 0
        hits = 1 + sum([1, 0, 1][:selected])
        events = 'v' + ('r' if selected else '') + 'v'*(hits-1)
        for bit in (0, 63):
            for floor in (11, 12, 22, 23, 33, 34, 2**64-1):
                for base, delta in ((5, -7), (5, -6), (2**63-1, 1)):
                    payload = 'pass'
                    if 11*hits < floor and base+delta < -1:
                        payload = f"{gate['code']:x} {bits(gate['display'](floor)/scale[0])} {bits(-1/scale[1])}"
                        rejects += 1
                    trace = events + ('s' if base+delta >= 2**63 else '')
                    expected = f'mapped {mode} {count} {bit} {floor} {base} {delta} {payload} {trace}'
                    assert rows[index] == expected, (rows[index], expected)
                    if mode == 4 and bit == 63 and floor in (33, 34):
                        print(rows[index])
                    index += 1
print(index, '/', len(rows), 'matched', rejects, 'rejections')
