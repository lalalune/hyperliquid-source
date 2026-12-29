"""Replay both #115 callees and compare the shared-map descriptor path."""
import contextlib
import io
from pathlib import Path
import runpy
import subprocess

assert __debug__
root = Path(__file__).resolve().parent.parent
for packet in ('lazy-volume-fold', 'segmented-fold'):
    with contextlib.redirect_stdout(io.StringIO()) as out:
        result = runpy.run_path(str(root/packet/'replay.py'))
    assert out.getvalue() == (root/packet/'offline.log').read_text(encoding="utf-8")
    print(packet, 'replayed')
    if packet == 'lazy-volume-fold':
        assert result['perp'] == result['spot'] == (0, 0)
        hashes = result['prior']['hashes']
        single = result['prior']['fold']
print('RE-004 #3913 #115', result['digest'])
chain = result['chains'][0]
batch = {i.address: i for i in result['body'](0x543e100, 0xf7f058, 1188)}
assert [i.operands[0].imm for i in chain if i.mnemonic == 'call'] == [
    0x561dba0, 0x561dba0, 0x543e100, 0x561dba0]


def check(code):
    for a, b in [(0x543e198, 0x561dbcd), (0x543e1a8, 0x561dbe2),
                 (0x543e25e, 0x561dc3c), (0x543e262, 0x561dc40),
                 (0x543e474, 0x561dd50), (0x543e478, 0x561dd54)]:
        assert code[a].disp == single[b].disp
    assert code[0x543e138].disp == single[0x561dd27].operands[1].imm
    assert code[0x543e1af].operands[2].imm == single[0x561dbe9].operands[2].imm
    base = single[0x561dbf0].operands[1].imm
    assert [code[x].disp-base for x in (0x543e208, 0x543e1f4, 0x543e1b6,
                                        0x543e2a0, 0x543e2a8)] == [8, 16, 24, 56, 64]
    assert [code[x].operands[0].imm for x in (0x543e2b8, 0x543e2ed, 0x543e457)] == [
        0x4717440, 0x3ee6740, single[0x561dd33].operands[0].imm]
    assert code[0x543e4bd].operands[0].imm == 0x543e150


check(batch)
bad = batch.copy()
i = bad[0x543e25e]
bad[i.address] = next(result['md'].disasm(bytes(i.bytes[:-1])+b'\x58', i.address))
try:
    check(bad)
except AssertionError:
    print('changed scaled lane rejected')
else:
    raise AssertionError
for i in chain + list(batch.values()):
    if i.mnemonic == 'call' or i.address in (
        0x5ab7f71, 0x5ab7fdc, 0x5ab7fe1, 0x5ab8059, 0x543e12c, 0x543e138,
        0x543e174, 0x543e198, 0x543e1a8, 0x543e1af, 0x543e1c4, 0x543e1c7,
        0x543e25e, 0x543e262, 0x543e269, 0x543e275, 0x543e430, 0x543e474,
        0x543e478, 0x543e47f, 0x543e488, 0x543e49c, 0x543e4b0, 0x543e4bd):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
cmd = 'cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test shared_maps -- --nocapture'
lines = subprocess.check_output(cmd.split(), text=True).splitlines()
rows = [x for x in lines if x.startswith('shared ')]
assert len(rows) == 1080
for bit in (288, 128, 287):
    print('zero seeds', bit, hex(hashes[bit]), 'bucket', hashes[bit] & 31)
limit = 2**64-1
idx = 0
# Expand the earlier branch walk's middle marker into three rows.
weights = {1: [1], 2: [2], 3: [4], 4: [1, 4, 0], 5: [0]}
for lead in range(3):
    for tag in (0, 1, 2, 2**32+1, 2**32+2):
        for mask in range(8):
            ids = result['expected'](chain, lead, tag, mask)
            hits = [w for key in ids for w in weights[key] if w]
            for count, factor in enumerate((100, 101, 111)):
                for seed in (0, limit-777, limit):
                    carries = len(hits)*count
                    total = seed
                    for w in hits:
                        total += w*factor
                        carries += total > limit
                        total = min(total, limit)
                    assert rows[idx] == f'shared {lead} {tag} {mask} {count} {seed} {total} {carries}'
                    if mask == 7 and lead == tag == 1:
                        print(rows[idx])
                    idx += 1
print('matched', idx, '/', len(rows))
