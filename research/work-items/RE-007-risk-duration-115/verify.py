# SPDX-License-Identifier: MIT
"""RE-007 #3916. Build the Rust duration check twice and audit its #115 operands."""
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
PRIOR = HERE.parent / 'RE-007-risk-oracle-special-duration'
sys.path.insert(0, 'tools')
from byte_progress import compare
from fde_extents import eh_frame_records

old = runpy.run_path(str(PRIOR / 'verify.py'))
decode, require, provider = (old[k] for k in ('decode', 'require', 'provider'))
NODE = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '7f21f18d2f99514a8d8d5c84635931ecb883bada'
VA, END = 0x366f900, 0x366fbe4
PATH = 'l1/src/clearinghouse/oracle/reference_oracle.rs'
LOCATION = struct.pack('<QQII', 0, len(PATH), 211, 25)
FLAGS = 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256'
COMMANDS = [
    FLAGS + ' --crate-type=rlib books.rs',
    FLAGS + ' --crate-type=rlib fixtures.rs --extern books=libbooks.rlib',
    FLAGS + ' --extern books=libbooks.rlib --extern fixtures=libfixtures.rlib -Csave-temps '
            '--remap-path-prefix=evaluate.rs=' + PATH + ' evaluate.rs',
]
EXPECTED = 'cases=2520 disabled=504 cleared=576 updated=1440 alerts=160'
# Offset of the relocation field -> role, GOT slot (if present), destination, FDE size.
CALLS = {
    0x022: ('current', 0x64e8cc8, 0x4209430, 665),
    0x040: ('discard', None, 0x36dae30, 842),
    0x068: ('config', 0x64e8cc0, 0x4209a50, 290),
    0x0d0: ('search_tree', None, 0x35bf030, 338),
    0x10d: ('binary_search_by', None, 0x4558710, 761),
    0x1e7: ('clear', None, 0x3ce7650, 747),
    0x211: ('entry', None, 0x3cc83c0, 994),
    0x219: ('ensure', None, 0x3f15c10, 416),
    0x249: ('elapsed', 0x64e0fc0, 0x162a290, 411),
    0x2cc: ('alert', 0x64e4ea8, 0x4524e40, 369),
}
# Check full constant-pool objects, even the unused high half of the first load.
DATA = {
    0x18a: (0x451210, struct.pack('<4I', 0x43300000, 0x45300000, 0, 0)),
    0x196: (0x450170, struct.pack('<dd', 2.**52, 2.**84)),
    0x1cb: (0x458dc8, struct.pack('<d', -1.)),
    0x281: (0x458d50, struct.pack('<d', 1e9)),
    0x295: (0x459010, struct.pack('<d', float('inf'))),
    0x2c1: (0x6468b20, LOCATION),
}
FIELDS = sorted(CALLS.keys() | DATA.keys())


def sha(data):
    return sha256(data).hexdigest()


def read(elf, addr, size):
    offset, = elf.address_offsets(addr, size)
    elf.stream.seek(offset)
    result = elf.stream.read(size)
    require(len(result) == size, 'file extent')
    return result


def relmap(elf):
    result = {}
    for r in elf.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_info_type'] == 8 and not r['r_info_sym']:
            require(r['r_offset'] not in result, 'duplicate relative relocation')
            result[r['r_offset']] = r['r_addend']
    return result


def code(blob, start):
    ins = list(decode(blob, start))
    require(sum(i.size for i in ins) == len(blob), 'decode')
    return ins


def references(blob, start):
    sites = {}
    for i in code(blob, start):
        next_pc = i.address + i.size
        if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM:
            kind, offset, dst = 4, i.imm_offset, i.operands[0].imm
        elif 'rip' in i.op_str:
            kind, offset = (9 if i.mnemonic == 'call' else 2), i.disp_offset
            dst = next_pc + i.disp
        else:
            require(i.mnemonic != 'call', 'unexpected call')
            continue
        # Capstone 5.0.7 reports disp_size=2 for two 66-prefixed ops. Verify
        # the complete trailing signed field from bytes and next-PC arithmetic.
        require(offset+4 == i.size and next_pc + struct.unpack_from('<i', i.bytes, offset)[0]
                == dst, 'field geometry')
        sites[i.address - start + offset] = (kind, dst)
    require(sorted(sites) == FIELDS, 'field positions')
    return sites


def check_target(blob, slots):
    sites = references(blob, VA)
    for pos, (_, slot, addr, _) in CALLS.items():
        require(sites[pos] == ((9, slot) if slot else (4, addr)), 'call target')
        if slot:
            require(slots.get(slot) == addr, 'call slot')
    for pos, (addr, _) in DATA.items():
        require(sites[pos] == (2, addr), 'data target')
    require(slots.get(0x6468b20) == 0x447094, 'location slot')


def target_evidence(image, fdes, slots):
    text = image.get_section_by_name('.text')

    def extent(start, size):
        require(text['sh_addr'] <= start < start + size <= text['sh_addr'] + text.data_size
                and fdes[start]['end'] == start + size, 'text FDE')
        blob = read(image, start, size)
        print('FDE', hex(start), hex(start + size), 'file', hex(next(image.address_offsets(start))),
              'sha256', sha(blob), 'LSDA', hex(fdes[start]['lsda'] or 0))
        return blob

    node = extent(VA, END - VA)
    check_target(node, slots)
    trace = code(node, VA)
    starts = {i.address for i in trace}
    for i in trace:
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == capstone.CS_OP_IMM and
                    i.operands[0].imm in starts, 'branch leaves extent')
    require(trace[-1].mnemonic == 'ret' and sum(i.mnemonic == 'ret' for i in trace) == 1,
            'return boundary')
    caller = code(extent(0x53811a0, 0x3a6), 0x53811a0)
    uses = [i.address for i in caller if i.mnemonic == 'call' and 'rip' in i.op_str
            and i.address + i.size + i.disp == 0x64e64a8]
    require(slots[0x64e64a8] == VA and uses == [0x538141e, 0x5381496], 'caller slots')
    for i in caller:
        if 0x53813f9 <= i.address < 0x538143b or 0x5381474 <= i.address < 0x53814af:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)

    targets = {}
    for pos, (role, slot, addr, size) in CALLS.items():
        b = extent(addr, size)
        targets[role] = dict(field=pos, slot=slot, **fdes[addr], sha256=sha(b))
        if role == 'current':
            # Reuse the prior CFG check on the actual provider, including both
            # required fallthrough edges at the success and nonzero guards.
            provider(b)
        if role == 'config':
            stores = [(i.address, i.op_str) for i in code(b, addr)
                      if i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [rbx')]
            require(stores == [(0x4209b40, 'byte ptr [rbx + 0x10], cl'),
                               (0x4209b4b, 'byte ptr [rbx + 0x11], dil'),
                               (0x4209b4f, 'byte ptr [rbx + 0x12], dl')], 'policy layout')
            print('policy stores', stores)
    for i in trace:
        print(f'{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}'.rstrip())
    return node, targets


def frame_bytes(data, at):
    size, = struct.unpack_from('<I', data, at)
    require(16 <= size <= 256 and at + size + 4 <= len(data), 'unwind length')
    return data[at:at+4+size]


def frames(obj, sym, image, descriptor):
    tab = obj.get_section_by_name('.rela.eh_frame')
    syms = obj.get_section(tab['sh_link'])
    r, = (r for r in tab.iter_relocations()
          if syms.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx'])
    require((r['r_info_type'], r['r_addend'], syms.get_symbol(r['r_info_sym'])['st_value']) ==
            (2, 0, 0), 'unwind relocation')
    data = obj.get_section_by_name('.eh_frame').data()
    off = r['r_offset'] - 8
    src = frame_bytes(data, off)
    cie = frame_bytes(data, off + 4 - struct.unpack_from('<I', src, 4)[0])
    require(cie == read(image, descriptor['cie'], len(cie)), 'CIE')
    addr = descriptor['fde']
    dst = read(image, addr, 4 + int.from_bytes(read(image, addr, 4), 'little'))
    # The object has section-relative pointers and up to one extra alignment word.
    require(src[8:12] == bytes(4) and src[12:] in (dst[12:], dst[12:] + bytes(4))
            and descriptor['lsda'] is None and not obj.get_section_by_name('.gcc_except_table.'+sym.name),
            'CFI program')
    return dict(cie=cie.hex(), source_fde=src.hex(), target_fde=dst.hex())


def symbol_body(obj, sym):
    sec = obj.get_section(sym['st_shndx'])
    require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size and
            sec.name == '.text.' + sym.name and sec['sh_flags'] & 4, 'complete STT_FUNC')
    return sec.data()


def object_fields(obj, body):
    tab = obj.get_section_by_name('.rela.text.evaluate')
    symbols = obj.get_section(tab['sh_link'])
    sites = references(body, 0)
    rows, literals = [], {}
    for r in tab.iter_relocations():
        pos, kind = r['r_offset'], r['r_info_type']
        dst = symbols.get_symbol(r['r_info_sym'])
        name = dst.name or obj.get_section(dst['st_shndx']).name
        require(sites[pos] == (kind, pos + 4) and body[pos:pos+4] == bytes(4)
                and r['r_addend'] == -4, 'source field')
        rows.append(dict(offset=pos, width=4, kind=kind, addend=-4, symbol=name))
        if pos in CALLS:
            role, slot, _, _ = CALLS[pos]
            require(kind == (9 if slot else 4) and (name == role if slot else
                    f'{len(role)}{role}17h' in name) and dst['st_value'] == 0, 'call role')
            continue
        sec = obj.get_section(dst['st_shndx'])
        start = dst['st_value']
        addr, expected = DATA[pos]
        require(kind == 2 and sec.name.startswith('.rodata.' if expected != LOCATION
                                                  else '.data.rel.ro.'), 'literal section')
        literals[pos] = sec.data()[start:start+len(expected)]
        if expected == LOCATION:
            rel = obj.get_section_by_name('.rela' + sec.name)
            ptr, = rel.iter_relocations()
            path = obj.get_section(rel['sh_link']).get_symbol(ptr['r_info_sym'])
            require((start, sec.data_size, ptr['r_offset'], ptr['r_info_type'], ptr['r_addend'],
                     path['st_value']) == (0, 24, 0, 1, 0, 0), 'location R_X86_64_64')
            section = obj.get_section(path['st_shndx'])
            require(section.name.startswith('.rodata.'), 'path section')
            literals['path'] = section.data()[:len(PATH)+1]
    require([r['offset'] for r in rows] == FIELDS, 'all RELAs')
    return rows, literals


def check_literals(literals, elf, addresses, slots):
    for pos, (_, want) in DATA.items():
        require(literals[pos] == want == read(elf, addresses[pos], len(want)), 'literal value')
    path = slots[addresses[0x2c1]]
    require(literals['path'] == PATH.encode() + b'\0' == read(elf, path, len(PATH)+1), 'path value')


def inspect_linked(root, body, rows, literals):
    # Check the very executable used by the offline fixture harness. Its placement
    # is irrelevant to the registered comparison, which uses the unlinked object.
    elf = ELFFile(io.BytesIO((root/'evaluate').read_bytes()))
    syms = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']}
    fn = syms['evaluate']
    addr = fn['st_value']
    linked = read(elf, addr, fn['st_size'])
    require(compare(body, linked, rows)['relocation_qualified'], 'fixture code')
    refs = references(linked, addr)
    slots = relmap(elf)
    for row in rows:
        pos = row['offset']
        kind, dst = refs[pos]
        require(kind == row['kind'], 'fixture kind')
        if pos in CALLS:
            name = row['symbol'].removeprefix('.text.')
            require((slots[dst] if kind == 9 else dst) == syms[name]['st_value'], 'fixture target')
    check_literals(literals, elf, {p: refs[p][1] for p in DATA}, slots)


def projected_source(source):
    # Render only whitespace at the observed diagnostic coordinates. The
    # filename is set separately by rustc --remap-path-prefix.
    line = '        alert(8);'
    require(source.count(line) == 1, 'alert site')
    prefix, suffix = source.split(line)
    require(prefix.count('\n') < 211, 'line budget')
    return '\n' * (210 - prefix.count('\n')) + prefix + ' ' * 24 + line.strip() + suffix


def compile_probe(source, image, fdes, mutation=None):
    scratch = Path(os.environ.get('W', 'work'))
    with tempfile.TemporaryDirectory(dir=scratch) as tmp:
        root = Path(tmp).resolve()
        for name in ('books.rs', 'fixtures.rs'):
            shutil.copyfile(HERE/name, root/name)
        projected = projected_source(source)
        if mutation:
            before, after = mutation
            require(projected.count(before) == 1, 'mutation site')
            projected = projected.replace(before, after)
        (root/'evaluate.rs').write_text(projected)
        for command in COMMANDS:
            subprocess.run(command.split(), cwd=root, check=True)
        funcs = {}
        for path in sorted(root.glob('evaluate.evaluate*.rcgu.o')):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            require(obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64', 'object')
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs[sym.name] = (obj, sym)
        obj, sym = funcs['evaluate']
        body = symbol_body(obj, sym)
        run = subprocess.run(['./evaluate'], cwd=root, text=True, capture_output=True,
                             env=dict(os.environ, RUST_BACKTRACE='0'))
        if mutation:
            require(run.returncode != 0 and 'assertion' in run.stderr, 'fixture negative')
            print('rejected Rust control', before, '->', after, len(body), sha(body))
            return body
        require(run.returncode == 0 and run.stdout.strip() == EXPECTED and not run.stderr,
                'fixture failed: ' + run.stderr)
        rows, literals = object_fields(obj, body)
        inspect_linked(root, body, rows, literals)
        cfi = {'evaluate': frames(obj, sym, image, fdes[VA])}
        for pos in (0x0d0, 0x10d):
            role, _, va, size = CALLS[pos]
            name = next(r['symbol'] for r in rows if r['offset'] == pos)
            helper, fn = funcs[name]
            require(symbol_body(helper, fn) == read(image, va, size) and
                    not helper.get_section_by_name('.rela.text.' + name), 'raw search helper')
            cfi[role] = frames(helper, fn, image, fdes[va])
        print(sha(body), 'evaluate', len(body), 'linked fixture PASS', run.stdout.strip())
        return body, rows, literals, cfi, sha(projected.encode())


def fail_if_accepted(label, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        require(str(exc) == label, 'unexpected negative result: ' + str(exc))
        return
    raise ValueError('missed corruption: ' + label)


def flip(blob, pos):
    return blob[:pos] + bytes([blob[pos] ^ 1]) + blob[pos+1:]


def controls(node, body, rows, slots, literals, image, addresses):
    for pos in FIELDS:
        fail_if_accepted('call target' if pos in CALLS else 'data target', check_target,
                         flip(node, pos), slots)
    for _, slot, addr, _ in CALLS.values():
        if slot:
            fail_if_accepted('call slot', check_target, node, {**slots, slot: addr+1})
    fail_if_accepted('location slot', check_target, node, {**slots, 0x6468b20: 0x447095})
    for pos in DATA:
        altered = {**literals, pos: flip(literals[pos], 16 if pos == 0x2c1 else 0)}
        fail_if_accepted('literal value', check_literals, altered, image, addresses, slots)
    fail_if_accepted('path value', check_literals, {**literals, 'path': flip(literals['path'], 0)},
                     image, addresses, slots)
    for pos in (0x47, 0x99, 0x1d3, 0x2b2):
        require(compare(flip(body, pos), node, rows)['non_relocation_difference_offsets'] == [pos],
                'unmasked mutation')
    fail_if_accepted('Unequal/empty comparison extent', compare, body[:-1], node, rows)
    require(not compare(body, node, rows[1:])['relocation_qualified'], 'missing field')
    print('rejected 16 target field flips, 5 RELATIVE addends, 6 constants/location, path, '
          '4 unmasked changes, truncation and omitted field')


def main():
    data = NODE.read_bytes()
    require(sha(data) == SHA, 'node digest')
    print('RE-007 #3916 risk duration #115', SHA, 'base', BASE)
    print('python3 -B research/work-items/RE-007-risk-duration-115/verify.py')
    print('Linux x86-64 Python', platform.python_version(), 'Capstone', capstone.__version__,
          'pyelftools', elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['cc', '--version'], text=True).splitlines()[0])
    image = ELFFile(io.BytesIO(data))
    fdes = {r['start']: r for r in eh_frame_records(data)[1]}
    slots = relmap(image)
    node, targets = target_evidence(image, fdes, slots)
    prior = (PRIOR/'evaluate.bin').read_bytes()
    require(sha(prior) == '33f11530a91d0c3026e757833f7d90cd281421abaf4cfbcd12717274c715458a'
            and compare(prior, node, [])['raw_equal_bytes'] == 464, 'baseline')
    print('baseline raw 464/740 no masks', sha(prior))
    hashes = {name: sha((HERE/name).read_bytes()) for name in ('books.rs','fixtures.rs','evaluate.rs')}
    print(hashes)
    for command in COMMANDS:
        print(command)
    print('./evaluate')
    source = (HERE/'evaluate.rs').read_text()
    first = compile_probe(source, image, fdes)
    require(first == compile_probe(source, image, fdes), 'repeat')
    body, rows, literals, cfi, projected_sha = first
    addresses = {p: DATA[p][0] for p in DATA}
    check_literals(literals, image, addresses, slots)
    metric = compare(body, node, rows)
    require(metric['relocation_qualified'] and metric['raw_equal_bytes'] == 681
            and metric['equal_non_relocation_bytes'] == 676, 'full comparison')
    print('object', body.hex())
    print('raw 681/740, outside RELA 676/676, raw search helpers 338/338 + 761/761')
    for row in rows:
        pos = row['offset']
        dest = addresses[pos] if pos in DATA else CALLS[pos][1] or CALLS[pos][2]
        # Confirm the actual signed displacements, without changing any bytes.
        require(struct.unpack_from('<i', node, pos)[0] == dest + row['addend'] - (VA + pos),
                'PC-relative expression')
        print(hex(pos), row['kind'], row['symbol'], row['addend'], '->', hex(dest))
    controls(node, body, rows, slots, literals, image, addresses)
    for before, after in [
        ('deviation < tolerance', 'deviation <= tolerance'),
        ('duration > tracker.limit', 'duration >= tracker.limit'),
        ('tag == 418', 'tag == 417'),
        ('1 => false', '1 => policy.enabled'),
        ('alert(8);', 'alert(9);'),
    ]:
        modified = compile_probe(source, image, fdes, (before, after))
        require(len(modified) != len(body) or not compare(modified, node, rows)['relocation_qualified'],
                'Rust control matches')
    record = dict(target_sha256=SHA, reference=BASE, start=VA, end=END, target_body_sha256=sha(node),
                  source_body_sha256=sha(body), source_length=len(body), source_sha256=hashes,
                  projected_evaluate_sha256=projected_sha, calls=targets, relocations=rows,
                  data=[dict(offset=p, target_address=addr, object_hex=literals[p].hex())
                        for p, addr in addresses.items()],
                  location_path=dict(address=0x447094, object_hex=literals['path'].hex(),
                                     source_relocation='R_X86_64_64 +0', target_slot=0x6468b20),
                  unwind=cfi, fixtures=EXPECTED, comparison=metric)
    for name, blob in [('evaluate.bin', body), ('records.json', (json.dumps(record, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
        print(name, sha(blob))


if __name__ == '__main__':
    main()
