#!/usr/bin/env python3
"""Offline static proof plus execution of independently authored Rust only."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import sections, eh_frame_records
PIN = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
binary = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
sha = lambda b: hashlib.sha256(b).hexdigest()
assert sha(binary) == PIN
secs = sections(binary)
text = next(s for s in secs if s['name'] == '.text')
def read(a, z):
    assert text['address'] <= a <= z <= text['address'] + text['size']
    p = text['offset'] + a - text['address']
    return binary[p:p + z - a]
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
_, fdes = eh_frame_records(binary, secs)
code = {}
for row in json.loads((HERE / 'bounds.json').read_text(encoding="utf-8")):
    a, z = row['start'], row['end']
    assert any(f['start'] == a and f['end'] == z for f in fdes)
    body = read(a, z)
    assert sha(body) == row['sha256']
    ins = list(md.disasm(body, a))
    assert sum(i.size for i in ins) == len(body)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
            dest = i.operands[0].imm
            if a <= dest < z:
                assert dest in starts
    code.update((i.address, i) for i in ins)
    print(f'FDE {a:#x}..{z:#x}: {len(body)} bytes; SHA256 {sha(body)}; fully decoded')

pins = []
for line in (HERE / 'original.tsv').read_text(encoding="utf-8").splitlines():
    addr, raw, decoded = line.split('\t')
    i = code[int(addr, 16)]
    assert i.bytes.hex() == raw
    assert f'{i.mnemonic} {i.op_str}'.rstrip() == decoded
    pins.append((i.address, bytes(i.bytes)))
assert [a for a, i in code.items() if i.mnemonic == 'call' and i.op_str == '0x3c36ba0'] == [0x3c3e77b, 0x3c3ea49]
# Validate the tree remainder loop and eight unrolled descents, including both
# entry paths. Constants used by the fixture oracle come from these instructions.
count_offset = code[0x3c36c00].operands[1].mem.disp
edge_offset = code[0x3c36c07].operands[1].mem.disp
scale = code[0x3c36c07].operands[1].mem.scale
key_shift = code[0x3c36cbe].operands[1].imm
assert (count_offset, edge_offset, scale, key_shift) == (0x37a, 0x380, 8, 3)
for a in [0x3c36c30 + 15 * n for n in range(8)]:
    assert code[a].mnemonic == 'movzx'
    assert code[a].operands[1].mem.disp == count_offset
    assert code[a + 7].operands[1].mem.disp == edge_offset
assert code[0x3c36beb].op_str == 'rcx, 7'
assert code[0x3c36ca8].op_str == 'rcx, -8'
assert code[0x3c36cae].operands[1].mem.disp == count_offset
assert code[0x3c36cb8].op_str == '0x3c36e72'
assert code[0x3c36cc4].op_str == '0x3c36cfa'
assert code[0x3c36cfa].operands[1].size == 8
assert code[0x3c36e72].operands[1].imm == 0
assert code[0x3c3e788].operands[1].imm == 0x1a2
# Corruption controls deliberately omit full ELF/FDE hash checks.
rejected = 0
for addr, raw in pins:
    for j in range(len(raw)):
        changed = bytearray(raw)
        changed[j] ^= 1
        assert bytes(changed) != read(addr, addr + len(raw))
        rejected += 1
print(f'{len(pins)} raw instruction pins; {rejected} single-byte corruptions rejected; two caller edges checked')

work = ROOT / 'work'
work.mkdir(exist_ok=True)
rust = ['rustc', '+1.95.0', '--edition=2021', '-C', 'opt-level=3', '-C', 'codegen-units=1']
print(subprocess.check_output(rust[:2] + ['-Vv'], text=True).strip())
print('Capstone', cs.__version__)
with tempfile.TemporaryDirectory(dir=work, prefix='tree-history-') as tmp:
    d = Path(tmp)
    lib = d / 'libnode115_validator_unregister.rlib'
    subprocess.run(rust + ['--crate-name', 'node115_validator_unregister', '--crate-type=rlib',
        str(ROOT / 'src/node115-validator-unregister/lib.rs'), '-o', str(lib)], check=True)
    objects = []
    outputs = []
    for n in range(2):
        obj = d / f'tree{n}.o'
        subprocess.run(rust + ['--crate-name', 'tree_history', '--crate-type=lib', '--emit=obj',
            str(HERE / 'candidate.rs'), '-o', str(obj)], check=True)
        objects.append(obj.read_bytes())
        symbols = subprocess.check_output(['nm', '-S', str(obj)], text=True)
        assert ' recover_history_key' in symbols
        exe = d / f'checks{n}'
        subprocess.run(rust + [str(HERE / 'checks.rs'), '--extern', f'node115_validator_unregister={lib}',
                              '-o', str(exe)], check=True)
        outputs.append(subprocess.check_output([exe]))
    assert objects[0] == objects[1]
    assert outputs[0] == outputs[1]
    print('Two fresh Rust object builds identical:', sha(objects[0]), 'bytes', len(objects[0]))
    rows = [tuple(map(int, line.split())) for line in outputs[0].splitlines()]
    expected_inputs = [(h, c, n, k) for h in range(18) for c in range(12)
                       for n in range(12) for k in [0, 1, 1 << 63, (1 << 64)-1]]
    assert [row[:4] for row in rows] == expected_inputs
    wrong_key = wrong_edge = 0
    for h, c, n, k, actual in rows:
        nodes = [bytearray([0xcd] * 0x3e0) for _ in range(h + 1)]
        for level, node in enumerate(nodes):
            count = n if level == h else (c + level) % 12
            node[0x37a:0x37c] = count.to_bytes(2, 'little')
            if level < h:
                off = 0x380 + 8 * count
                node[off:off+8] = (level + 2).to_bytes(8, 'little')
            elif count:
                node[8*count:8*count+8] = k.to_bytes(8, 'little')
        address = 1
        for _ in range(h):
            node = nodes[address - 1]
            count = int.from_bytes(node[count_offset:count_offset+2], 'little')
            off = edge_offset + scale * count
            address = int.from_bytes(node[off:off+8], 'little')
        node = nodes[address - 1]
        count = int.from_bytes(node[count_offset:count_offset+2], 'little')
        off = count << key_shift
        expected = int.from_bytes(node[off:off+8], 'little') if count else 0
        assert actual == expected
        if n:
            mutant = int.from_bytes(node[off-8:off], 'little')
            wrong_key += mutant != actual
        if h:
            root = nodes[0]
            bad_offset = edge_offset + scale * (c - 1) if c else edge_offset + scale
            wrong_edge += int.from_bytes(root[bad_offset:bad_offset+8], 'little') != 2
    assert wrong_key == 9504 and wrong_edge == 9792
    print(f'{len(rows)} independent decoded-layout comparisons and unregister compositions; output SHA256 {sha(outputs[0])}')
    print(f'Wrong preceding-key control: {wrong_key} differences; wrong child-edge control: {wrong_edge} differences')
    source = (ROOT / 'src/node115-validator-unregister/tree_history.rs').read_text(encoding="utf-8")
    harness = (HERE / 'checks.rs').read_text(encoding="utf-8")
    for label, before, after in [
        ('preceding-key', 'word(node, count * 8)', 'word(node, (count - 1) * 8)'),
        ('wrong-edge', '0x380 + count * 8', '0x380 + (count + 1) * 8'),
    ]:
        assert source.count(before) == 1
        mutant_source = d / f'{label}.rs'
        mutant_source.write_text(source.replace(before, after), encoding="utf-8")
        mutant_harness = d / f'check_{label.replace("-", "_")}.rs'
        mutant_harness.write_text(harness.replace(
            '../../../src/node115-validator-unregister/tree_history.rs', str(mutant_source)), encoding="utf-8")
        exe = d / label
        subprocess.run(rust + [str(mutant_harness), '--extern', f'node115_validator_unregister={lib}',
                              '-o', str(exe)], check=True)
        result = subprocess.run([exe], capture_output=True)
        assert result.returncode != 0 or result.stdout != outputs[0]
        print(f'Actual Rust source mutation {label}: rejected; exit {result.returncode}; '
              f'output differs {result.stdout != outputs[0]}')
    print('Object relocations (compiler artifact only; no target equivalence claimed):')
    print(subprocess.check_output(['readelf', '-rW', str(d / 'tree0.o')], text=True).strip())
print('PASS: target read statically; only new Rust programs executed; no tracked files rewritten')
