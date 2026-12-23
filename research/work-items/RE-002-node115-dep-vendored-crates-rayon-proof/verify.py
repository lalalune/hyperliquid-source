"""RE-002 #3929. Run from repository root. No target execution."""
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
from struct import iter_unpack, unpack_from
import subprocess
import tempfile
import tomllib

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
RAYON = Path('src/node115-risk-spot-keyed-refresh/vendor/rayon-1.10.0')
CORE = Path('src/net-utils/vendor/rayon-core-1.12.1')
ROOT = b'/home/ubuntu/hl/code_Mainnet/z_vendor/'
ROWS = [
    # run, helper, cleanup, injected caller/site, local caller/site
    (0x35c5730, 0x3ec1b80, 0x36d5b50, 0x35c8800, 0x35c8b8d, 0x3b86810, 0x3b86b8f),
    (0x35c57e0, 0x3ebdd10, 0x36d45c0, 0x35c9c80, 0x35ca00e, 0x3b87c20, 0x3b87f9f),
    (0x35c5ba0, 0x3ec1350, 0x36d9c30, 0x35c8ce0, 0x35c9042, 0x3b86cd0, 0x3b8704f),
]
if not __debug__:
    raise RuntimeError('assertions required')
raw = Path('artifacts/node/115/hl-node').read_bytes()
assert sha256(raw).hexdigest() == DIGEST
print('RE-002 #3929 node115', DIGEST)
elf = ELFFile(BytesIO(raw))
assert elf['e_machine'] == 'EM_X86_64'
text = elf.get_section_by_name('.text')
ro = elf.get_section_by_name('.rodata')
rela = elf.get_section_by_name('.rela.dyn')
rel = {a: c for a, t, c in iter_unpack('<QQq', rela.data()) if t == 8}
assert text['sh_addr'] - text['sh_offset'] == 4096
assert ro['sh_addr'] == ro['sh_offset']
data = elf.get_section_by_name('.data.rel.ro')
assert data['sh_addr'] - data['sh_offset'] == 0x2000
assert elf.get_section_by_name('.eh_frame')['sh_addr'] == 0xca6ed8
assert elf.get_section_by_name('.eh_frame')['sh_offset'] == 0xca6ed8


def location(a):
    n, line, col = unpack_from('<QII', raw, a - 0x2000 + 8)
    return raw[rel[a]:rel[a]+n], line, col


def provenance():
    inv = json.loads((HERE.parent / 'RE-002-node115-vendor-inventory/inventory.json').read_text())
    facts = json.loads((HERE.parent / 'RE-002-build-provenance/provenance-115.json').read_text())
    row, = [v for v in inv['vendored'] if v['directory'] == 'rayon']
    fact, = [v for v in facts['facts'] if v['key'] == 'crate.z_vendor_dir'
             and v['value']['dir'] == 'rayon']
    assert inv['target']['sha256'] == DIGEST
    assert row['version_in_path'] is fact['value']['version_in_path'] is None
    paths = {m.start()+ro['sh_addr']: m.group() for m in
             re.finditer(re.escape(ROOT) + rb'rayon/src/[a-z_/]+\.rs', ro.data())}
    assert sorted(p.split(b'rayon/')[1].decode() for p in paths.values()) == row['source_files']
    assert fact['evidence'] == dict(file_offset=hex(min(paths)+ROOT.index(b'z_vendor/')),
                                    occurrences=len(paths), section='.rodata')
    lock = tomllib.loads((HERE.parent / 'RE-002-node115-rayon-link/probe/Cargo.lock').read_text())
    checks = json.loads((RAYON / '.cargo-checksum.json').read_text())
    for f, h in checks['files'].items():
        assert sha256((RAYON / f).read_bytes()).hexdigest() == h
    for folder in (RAYON, CORE):
        pkg = tomllib.loads((folder / 'Cargo.toml').read_text())['package']
        entry, = [v for v in lock['package'] if v['name'] == pkg['name']]
        assert entry['version'] == pkg['version']
        print(folder.name, 'lock', entry['checksum'])
        if folder == RAYON:
            assert checks['package'] == entry['checksum']
    assert sha256((CORE/'src/job.rs').read_bytes()).hexdigest() == (
        '06de0c2add2e303b6383bf11f5f0d75775c1efe6aa7bc16de3992117f1012f09')
    print('checked files', len(checks['files']), 'job.rs', sha256((CORE/'src/job.rs').read_bytes()).hexdigest())
    coords = Counter(location(a) for a, v in rel.items() if v in paths)
    assert len(coords) == 18 and sum(coords.values()) == 55
    for (path, line, col), count in sorted(coords.items()):
        f = path.removeprefix(ROOT + b'rayon/').decode()
        expr = (RAYON/f).read_text().splitlines()[line-1][col-1:]
        assert expr and not expr[0].isspace()
        print(count, f, line, col, expr)
    assert (CORE/'src/job.rs').read_text().splitlines()[101][31:].startswith('unwrap()(stolen)')


md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
wanted = {r[i] for r in ROWS for i in (0, 1, 2, 3, 5)}
fdes = {}
with open('work/index/node-115-fde.tsv') as stream:
    next(stream)
    for line in stream:
        start, end, size, section, fde, *_ = line.split()
        a = int(start, 16)
        if a in wanted:
            p = int(fde, 16)
            delta, length = unpack_from('<iI', raw, p+8)
            assert p+8+delta == a and length == int(size) == int(end, 16)-a
            assert section == '.text' and text['sh_addr'] <= a < a+length <= text['sh_addr']+text['sh_size']
            fdes[a] = length
assert set(fdes) == wanted


def code(a, n):
    return raw[a-4096:a-4096+n]


def decode(a, body):
    ins = list(md.disasm(body, a))
    assert sum(i.size for i in ins) == len(body)
    return {i.address: i for i in ins}


def rip(i):
    op = i.operands[-1]
    assert op.type == cs.CS_OP_MEM and i.reg_name(op.mem.base) == 'rip'
    return i.address+i.size+op.mem.disp


def caller(a, site, dest, flag):
    ins = list(decode(a, code(a, fdes[a])).values())
    idx, = [k for k, i in enumerate(ins) if i.address == site]
    call, prev = ins[idx], ins[idx-1]
    assert call.mnemonic == 'call' and call.operands[0].imm == dest
    assert (prev.mnemonic, prev.op_str) == (('mov', 'edx, 1') if flag else ('xor', 'edx, edx'))
    print('caller', hex(a), hex(site), prev.mnemonic, prev.op_str, '->', hex(dest))


def probe():
    with tempfile.TemporaryDirectory(dir='work') as d:
        out = Path(d)/'probe.o'
        cmd = ['rustc', '+1.95.0', '-O', '-C', 'overflow-checks=yes', '--emit=obj']
        print(subprocess.check_output(cmd[:2]+['-V'], text=True).strip(), *cmd[2:])
        subprocess.run(cmd+['-o', out, HERE/'probe.rs'], check=True)
        obj = ELFFile(BytesIO(out.read_bytes()))
        body = obj.get_section_by_name('.text.run').data()
        reloc = obj.get_section_by_name('.rela.text.run')
        offsets = [r['r_offset'] for r in reloc.iter_relocations()]
        assert len(body) == 172 and offsets == [82, 98, 116, 122, 131, 137, 154, 162, 168]
        print('probe bytes', len(body), body.hex(), 'rel32 offsets', offsets)
        return body, offsets


def validate(body, a, helper, drop):
    ins = decode(a, body)
    assert len(body) == fdes[a] == 175
    edges = [(i.mnemonic, i.address-a, i.operands[0].imm-a) for i in ins.values()
             if i.group(cs.CS_GRP_JUMP)]
    assert edges == [('je', 16, 116), ('jb', 28, 131), ('jmp', 129, 144)], 'guard/branch'
    assert all(a+dst in ins for _, _, dst in edges)
    for k, op in [(10, 'mov rax, qword ptr [rsi]'), (13, 'test rax, rax'),
                  (18, 'mov rcx, qword ptr [rbx + 8]'), (22, 'mov rsi, qword ptr [rax]'),
                  (25, 'sub rsi, qword ptr [rcx]'), (75, 'movzx edx, dl')]:
        i = ins[a+k]
        assert i.mnemonic+' '+i.op_str == op, op
    refs = {}
    for i in ins.values():
        if i.mnemonic == 'call':
            refs[i.address-a] = i.operands[0].imm if i.operands[0].type == cs.CS_OP_IMM else rip(i)
        if i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP:
            refs[i.address-a] = rip(i)
    assert refs == {84: helper, 100: drop, 116: 0x6465560, 123: 0x64df830,
                    131: 0x6468de8, 138: 0x64df848, 156: drop, 164: 0x63f0a50, 169: 0x64df4c0}
    return refs


def check_panic(slot, target, message):
    assert rel[slot] == target
    load = decode(target, code(target, 19))[target+7]
    s = rip(load)
    assert raw[s:s+len(message)] == message
    print(hex(slot), '->', hex(target), hex(s), message.decode())


def masked(body, offsets):
    data = bytearray(body)
    for k in offsets:
        data[k:k+4] = bytes(4)
    return data


def main():
    provenance()
    assert location(0x6465560) == (ROOT+b'rayon-core/src/job.rs', 102, 32)
    assert location(0x6468de8) == (ROOT+b'rayon/src/iter/plumbing/mod.rs', 427, 25)
    check_panic(0x64df830, 0x1680c10, b'called `Option::unwrap()` on a `None` value')
    check_panic(0x64df848, 0x1681e40, b'attempt to subtract with overflow')
    assert rel[0x64df4c0] == 0x1680cab
    model, offsets = probe()
    built = decode(0, model)
    assert [(i.mnemonic, i.operands[0].imm) for i in built.values()
            if i.group(cs.CS_GRP_JUMP)] == [('je', 113), ('jb', 128), ('jmp', 141)]
    assert built[57].mnemonic == 'sub' and built[57].op_str == 'rsi, qword ptr [r8]'
    assert built[72].mnemonic == 'movzx' and built[72].op_str == 'edx, dl'
    baseline = None
    for a, helper, drop, one, site1, zero, site0 in ROWS:
        caller(one, site1, a, True)
        caller(zero, site0, a, False)
        body = code(a, fdes[a])
        refs = validate(body, a, helper, drop)
        print(hex(a), body.hex())
        print('refs', ' '.join(f'{k:#x}->{v:#x}' for k, v in refs.items()))
        h = decode(helper, code(helper, fdes[helper]))
        assert h[helper+45].mnemonic == 'shr' and h[helper+45].op_str == 'rsi, 1'
        locs = [rip(i) for i in h.values() if i.mnemonic == 'lea' and i.op_str.startswith('rdx, [rip')]
        assert [location(x) for x in locs] == [
            (ROOT+b'rayon/src/slice/mod.rs', 843, 40),
            (ROOT+b'rayon/src/iter/collect/consumer.rs', 97, 13)]
        print('helper', hex(helper), fdes[helper], 'split sites', *map(hex, locs), 'cleanup', hex(drop), fdes[drop])
        target_offsets = [k+3 for k in offsets]
        assert [i.address-a+i.size-4 for i in decode(a, body).values()
                if i.address-a in refs] == target_offsets
        normalized = masked(body, target_offsets)
        if baseline is None:
            baseline = normalized
        assert normalized == baseline
        assert normalized[84:] == masked(model, offsets)[81:]
        print('suffix raw equal', sum(x == y for x, y in zip(body[84:], model[81:])),
              '/91, unmasked equal 55/55, whole body mismatch 175 vs 172')
    a, helper, drop, *_ = ROWS[0]
    corrupt = bytearray(code(a, fdes[a]))
    assert corrupt[28] == 0x72
    corrupt[28] = 0x73  # jb -> jae, same instruction width and destination
    try:
        validate(bytes(corrupt), a, helper, drop)
    except AssertionError as e:
        assert str(e) == 'guard/branch'
        print('PASS rejected inverted subtraction guard at', hex(a+28))
    else:
        raise AssertionError('inverted guard accepted')


if __name__ == '__main__':
    main()
