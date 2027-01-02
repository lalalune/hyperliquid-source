"""Static ELF comparisons only. Run from the repository root."""
import csv
import hashlib
import json
from pathlib import Path
import sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from byte_progress import compare

if not __debug__:
    raise RuntimeError('assertions required')
out = Path(sys.argv[1])
packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
with node.open('rb') as f:
    if not (hashlib.file_digest(f, 'sha256').hexdigest() == digest):
        raise AssertionError()
    text = ELFFile(f).get_section_by_name('.text')
    base, code = text['sh_addr'], text.data()
print('RE-001 #3906 node115', digest)
md = Cs(CS_ARCH_X86, CS_MODE_64)
queue, drop, caller = 0x2d9e2f0, 0x2328e00, 0x27975b0
ranges = {queue: (415, 0x11a0f78), drop: (70, 0xd0064c), caller: (852, 0x113d604)}
with open('work/index/node-115-fde.tsv') as f:
    index = [r for r in csv.DictReader(f, delimiter='\t') if int(r['start_va'], 16) in ranges]


def window(a):
    size, fde = ranges[a]
    row, = [r for r in index if int(r['start_va'], 16) == a]
    if not (int(row['end_va'], 16) == a + size and int(row['fde_va'], 16) == fde):
        raise AssertionError()
    if not (row['section'] == '.text' and a >= base):
        raise AssertionError()
    data = code[a-base:a-base+size]
    ins = list(md.disasm(data, a))
    if not (sum(i.size for i in ins) == size):
        raise AssertionError()
    return data, ins


site, = [i for i in window(caller)[1] if i.address == 0x279775c]
if not (site.mnemonic == 'call' and int(site.op_str, 16) == queue):
    raise AssertionError()
print(hex(site.address), site.bytes.hex(), site.mnemonic, site.op_str)


def extract(path, prefix):
    with (out / path).open('rb') as f:
        elf = ELFFile(f)
        table = elf.get_section_by_name('.symtab')
        sym, = [s for s in table.iter_symbols() if s.name.startswith(prefix)
                and '10Withdrawal' in s.name and '4Time' in s.name
                and s['st_info']['type'] == 'STT_FUNC' and s['st_size']]
        sec = elf.get_section(sym['st_shndx'])
        if not (sym['st_value'] == 0 and sym['st_size'] == sec.data_size):
            raise AssertionError()
        rel = elf.get_section_by_name('.rela' + sec.name)
        if not (rel['sh_info'] == sym['st_shndx']):
            raise AssertionError()
        fields, names = [], []
        for r in rel.iter_relocations():
            s = table.get_symbol(r['r_info_sym'])
            names.append(s.name or elf.get_section(s['st_shndx']).name)
            fields.append(dict(offset=r['r_offset'], kind=r['r_info_type'],
                               width=4, addend=r['r_addend']))
        return sec.data(), sym.name, fields, names


def sha(b):
    return hashlib.sha256(b).hexdigest()


def check(a, prefix, destinations):
    target, ins = window(a)
    body, name, fields, names = extract('final.o', prefix)
    if not (len(body) == len(target)):
        raise AssertionError()
    for field, dest in zip(fields, destinations, strict=True):
        off = field['offset']
        op, = [i for i in ins if i.address + i.size == a + off + 4]
        if not (field['addend'] == -4 and body[off:off+4] == bytes(4)):
            raise AssertionError()
        if a == drop:
            if not (op.bytes[:3] == bytes.fromhex('4c8b3d') and field['kind'] == 42):
                raise AssertionError()
        else:
            if not (op.mnemonic == 'call'):
                raise AssertionError()
            if not (op.bytes[0] == 232 and field['kind'] == 4 or
                    op.bytes[:2] == bytes.fromhex('ff15') and field['kind'] == 41):
                raise AssertionError()
        if not (a + off + 4 + int.from_bytes(target[off:off+4], 'little', signed=True) == dest):
            raise AssertionError()
    result = compare(body, target, fields)
    if not (result['relocation_qualified']):
        raise AssertionError()
    print(hex(a), 'raw', result['raw_equal_bytes'], '/', len(body),
          'unmasked', result['equal_non_relocation_bytes'], '/', result['non_relocation_bytes'])
    for i in range(len(fields)):
        if not (not compare(body, target, fields[:i]+fields[i+1:])['relocation_qualified']):
            raise AssertionError()
    bad = bytearray(body)
    bad[0] ^= 1
    if not (not compare(bad, target, fields)['relocation_qualified']):
        raise AssertionError()
    print('rejected opcode flip and', len(fields), 'individual relocation omissions')
    return body, dict(start=a, symbol=name, source_sha256=sha(body), target_sha256=sha(target),
                      relocations=fields, references=names, target_vas=list(map(hex, destinations)),
                      comparison=result)


before = extract('control.o', '_RNvM')[0]
if not (len(before) == 453):
    raise AssertionError()
print('link only', len(before), sha(before))
body, record = check(queue, '_RNvM', [0x24cfce0, 0x26c83c0, drop, 0x64df4a0, 0x23b2350,
                                      0x64e81b0, 0x2ddf910, 0x63f0a50, 0x2de4e50, 0x63f0a50])
helper, context = check(drop, '_RNvXso', [0x64df4a0])
if not (record['references'][2] == context['symbol']):
    raise AssertionError()
if not (record['references'][3] == context['references'][0] == 'release'):
    raise AssertionError()
(out / 'body.bin').write_bytes(body)
evidence = str(packet / 'evidence.json')
row = dict(id='node115-staking-sorted-rows-2d9e2f0', target='node115', component='foundation',
           label='L1Map::from_unique_rows for withdrawal queue (0x2d9e2f0)',
           start=queue, end=queue+len(body), target_body_sha256=record['target_sha256'],
           source=dict(path=str(packet / 'body.bin'), encoding='binary', offset=0,
                       length=len(body), body_sha256=sha(body)),
           source_kind='first-party clean-room rebuild', evidence=evidence,
           boundary_basis='Complete node #115 FDE, decoded caller and Rust/LLVM STT_FUNC',
           relocations=dict(path=evidence, pointer=['constructor', 'relocations']))
for filename, data in [('candidate.json', row), ('evidence.json', dict(
        node_sha256=digest, constructor=record, drop_context=context, helper_hex=helper.hex()))]:
    (out / filename).write_text(json.dumps(data, indent=2) + '\n')
