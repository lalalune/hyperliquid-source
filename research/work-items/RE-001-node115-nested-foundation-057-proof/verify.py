"""Offline #115 CString caller placement. Run from repository root."""
import csv
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP, CS_OP_IMM
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).parent
ROOT = HERE.parent
WAVE = ROOT / 'RE-009-i3910-storage-relocations-wave4'
TARGET = Path('artifacts/node/115/hl-node')
STARTS = (0x1696e00, 0x2455f90, 0x24560c0, 0x24561e0, 0x457d4d0)
RUST = ['rustc', '+1.95.0', '--edition=2024', '-Copt-level=3', '-Coverflow-checks=yes']


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, digest):
    data = path.read_bytes()
    check(sha(data) == digest, path)
    return json.loads(data)


def probe(tmp):
    child = Path('src/node115-command-construction/cstring/lib.rs')
    check(sha(child.read_bytes()) == 'bfb169d3ad619f4e65a4b9d68a581964637e079018169a5bedffca1e8e33272c', 'snapshot')
    name = 'node115_command_construction_cstring'
    lib = tmp / f'lib{name}.rlib'
    src = HERE / 'probe.rs'
    subprocess.run(RUST + ['--crate-name', name, '--crate-type=lib', child, '-o', lib], check=True)
    subprocess.run(RUST + ['--test', src, '--extern', f'{name}={lib}', '-o', tmp/'test'], check=True)
    subprocess.run([tmp/'test'], check=True, stdout=subprocess.DEVNULL)
    print('child', sha(child.read_bytes()), 'lossy_offsets PASS 4 inputs', flush=True)
    subprocess.run(RUST + ['--crate-type=lib', '--emit=obj', src, '-o', tmp/'probe.o'], check=True)
    with (tmp/'probe.o').open('rb') as f:
        obj = ELFFile(f)
        print('path_probe', obj.get_section_by_name('.text.path_probe').data().hex(), flush=True)
        rel = obj.get_section_by_name('.rela.text.path_probe')
        names = obj.get_section(rel['sh_link'])
        fields = []
        for r in rel.iter_relocations():
            sym = names.get_symbol(r['r_info_sym'])
            print('rela', r['r_offset'], r['r_info_type'], r['r_addend'], sym.name, flush=True)
            fields.append((r['r_info_type'], sym.name, r['r_addend']))
            if r['r_info_type'] == 2:
                section = obj.get_section(sym['st_shndx'])
                check(section.name.startswith('.rodata') and sym['st_value'] == 0, 'template')
                template = section.data()
        core = [x for x in fields if 'dealloc' not in x[1] and 'Resume' not in x[1]]
        check([x[0] for x in core] == [9, 9, 9, 2, 9] and all(x[2] == -4 for x in core), 'probe fields')
        check('CString3newRSh' in core[1][1] and 'NulError' in core[2][1], 'path helpers')
        return core, template


def frame(va):
    row = index[va]
    # The selected CIEs use pcrel sdata4. Cross-check the actual FDE header.
    at = int(row['fde_va'], 16)
    length, back, delta, size = struct.unpack_from('<IIiI', eh, at - eh_base)
    check(length >= 12 and at+4-back == int(row['cie_va'], 16)
          and at+8+delta == va and va+size == int(row['end_va'], 16), 'FDE')
    return size


def cfg(code, va, tail=None):
    ins = list(md.disasm(code, va))
    check(sum(i.size for i in ins) == len(code), 'decode')
    boundaries = {i.address for i in ins}
    jumps = [i for i in ins if i.group(CS_GRP_JUMP)]
    if tail is not None:
        jump, = [i for i in jumps if i.operands[0].type != CS_OP_IMM]
        check(jump.bytes[:2] == b'\xff\x25' and jump.address+jump.size+jump.disp == tail, 'tail slot')
        print('peer tail', hex(jump.address), hex(tail), flush=True)
        jumps.remove(jump)
    check(all(i.operands[0].type == CS_OP_IMM and i.operands[0].imm in boundaries
              for i in jumps), 'branch')
    return ins, len(jumps)


def peer(folder, digest, va):
    base = ROOT / ('RE-002-node115-' + folder + '-link')
    rows = pinned(base/'linked-comparison.json', digest)['records']
    row, = [r for r in rows if r['id'].endswith(f'-{va:x}')]
    off = row['offset']
    code = (base/'linked-code.bin').read_bytes()[off:off+row['length']]
    check(sha(code) == row['sha256'] and code == native(va), 'peer')
    print('peer', hex(va), len(code), sha(code), flush=True)
    return row, code


def native(va):
    f.seek(text['sh_offset'] + va - text['sh_addr'])
    return f.read(frame(va))


def predict(body, va, fields, destinations):
    # Concatenate compiler spans and calculated ELF expressions only.
    pieces = []
    pos = 0
    for field, dest in zip(fields, destinations, strict=True):
        off = field['offset']
        check(off >= pos and body[off:off+4] == bytes(4), 'nonzero relocation input')
        pieces.extend([body[pos:off], struct.pack('<i', dest + field['addend'] - (va + off))])
        pos = off + 4
    return b''.join(pieces + [body[pos:]])


def verify(va, row, source, slot, other, literal):
    off = row['source_offset']
    body = placed[off:off+row['size']]
    check(sha(body) == row['source_body_sha256'] and len(body) == frame(va), 'compiler body')
    origin = json.loads(Path(source['relocations_path']).read_bytes())['records'][source['relocations_pointer'][1]]
    check(origin['source_body_sha256'] == row['prior_source_body_sha256'], 'provenance')
    fields = row['relocations']
    check([x['kind'] for x in fields] == [9, 2] and all(x['addend'] == -4 for x in fields), 'pair')
    check(all(x in origin['relocations'] for x in fields), 'original relocations')
    bindings = {b['offset']: b['symbol'] for b in origin['bindings']}
    check(bindings[fields[0]['offset']] == core[1][1] and
          bindings[fields[1]['offset']].startswith('anon'), 'pair symbols')
    check([x['symbol'] for x in row['placed'][:3]] == [core[i][1] for i in (0, 2, 4)], 'helper chain')
    expected = predict(body, va, fields, (slot, literal))
    ins, jumps = cfg(expected, va)
    refs = [i for i in ins if i.disp_size == 4 and
            i.address + i.disp_offset - va in {x['offset'] for x in fields}]
    check([i.mnemonic for i in refs] == ['call', 'lea'] and
          [i.address+i.size+i.disp for i in refs] == [slot, literal], 'xref')
    actual = native(va)
    diff = [i for i, (x, y) in enumerate(zip(body, actual)) if x != y]
    check(diff == [r['offset']+j for r in fields for j in range(4)], 'raw delta')
    check(expected == actual, 'full comparison')
    check(predict(body, va, fields, (other, literal)) != actual, 'wrong overload')
    check(predict(body, va, fields, (slot, literal+1)) != actual, 'wrong template')
    damaged = bytearray(body)
    damaged[fields[0]['offset']] ^= 1
    try:
        predict(damaged, va, fields, (slot, literal))
    except ValueError as err:
        check(str(err) == 'nonzero relocation input', 'control reason')
    else:
        raise ValueError('accepted corrupt compiler field')
    print(row['id'], hex(va), hex(va+len(body)), 'branches', jumps, 'diff', diff,
          'equal', len(body)-len(diff), '->', len(body), 'controls PASS', flush=True)
    for i in refs:
        print(hex(i.address), i.bytes.hex(), i.mnemonic, hex(i.address+i.size+i.disp), flush=True)
    print('linked', sha(expected), expected.hex(), flush=True)

print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip(), flush=True)
with tempfile.TemporaryDirectory(dir='work') as tmp:
    core, template = probe(Path(tmp))
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
with open('work/index/node-115-fde.tsv') as table:
    index = {int(r['start_va'], 16): r for r in csv.DictReader(table, delimiter='\t')
             if int(r['start_va'], 16) in STARTS + (0x141e960, 0x141e540, 0x5c78cd0)}
with TARGET.open('rb') as f:
    digest = hashlib.file_digest(f, 'sha256').hexdigest()
    check(digest == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', 'digest')
    print('node115', digest, flush=True)
    elf = ELFFile(f)
    text = elf.get_section_by_name('.text')
    eh_frame = elf.get_section_by_name('.eh_frame')
    eh, eh_base = eh_frame.data(), eh_frame['sh_addr']
    got = elf.get_section_by_name('.got')
    slots = {a: v for a, t, v in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data())
             if t == 8 and v in (0x141e960, 0x141e540) and
             0 <= a - got['sh_addr'] < got['sh_size']}
    for entry in (0x141e960, 0x141e540):
        peer('thinlto-import', '188b9d67891ffb61f92f40567f6ebeccd186a61cedfe00d2300af806d00592b9', entry)
    anchor = 0x5c78cd0
    row, code = peer('openssl-probe', '049dc005585094d9df121b2d41c8a1185424176db6524acdbf3a64b9dedb2a61', anchor)
    off, kind, sym, _, add = row['builds'][0]['fields'][0]
    check((kind, sym, add) == core[1], 'FileAttr overload')
    tail, = {dest for _, _, name, dest, _ in row['builds'][0]['fields'] if name == '_rjem_sdallocx'}
    call, = [i for i in cfg(code, anchor, tail)[0] if i.address == anchor+off-2]
    check(call.bytes[:2] == b'\xff\x15', 'FileAttr call')
    slot = call.address + call.size + call.disp
    other, = set(slots) - {slot}
    check(slots[slot] == 0x141e960 and slots[other] == 0x141e540, 'relative slots')
    print('FileAttr', hex(call.address), call.bytes.hex(), 'RELATIVE', hex(slot), hex(slots[slot]),
          'alternate', hex(other), hex(slots[other]), flush=True)
    ro = elf.get_section_by_name('.rodata')
    data = ro.data()
    check(data.count(template) == 1, 'template uniqueness')
    literal = ro['sh_addr'] + data.index(template)
    print('template', hex(literal), len(template), template.hex(), flush=True)
    rows = pinned(WAVE/'comparison.json', 'ac7d4fa73f643e0b777c4bc2062fe5e084b877078555c25dde07ba49356afd04')
    inputs = pinned(WAVE/'inputs.json', '6411fdcfa3a1e0892e3c4fe821a032c7310d1f2887d47844ef772a7da0186759')
    placed = (WAVE/'placed.bin').read_bytes()
    check(sha(placed) == rows['placed_sha256'], 'wave4')
    for va in STARTS:
        row, = [r for r in rows['records'] if r['start'] == va]
        source, = [r for r in inputs['targets'] if r['start'] == va]
        verify(va, row, source, slot, other, literal)
