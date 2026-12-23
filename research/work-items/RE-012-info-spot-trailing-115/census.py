"""RE-012 #3921. ThinLTO comparison of the complete #115 spot trailing converter."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
WINDOW_PREFIX = 'node115-info-spot-trailing-'
A, N = 0x23E02C0, 1890
LOCATIONS = {'token': ('meta.rs', 9, 25), 'spot1': ('mapped.rs', 55, 24),
             'spot2': ('mapped.rs', 89, 35), 'diff': ('mapped.rs', 98, 15)}


def examine(folder, plan, node, tools):
    price = tools['price']
    text, require, sha = price.text, tools['require'], tools['sha']
    files = [ELFFile(io.BytesIO(f.read_bytes())) for f in sorted(folder.glob('mapped.*.o'))]
    obj, = [o for o in files if o.get_section_by_name('.text.mapped')]
    symbol, = text.symbols(obj).get_symbol_by_name('mapped')
    section = obj.get_section(symbol['st_shndx'])
    raw = section.data()
    require(len(files) == 5 and section.name == '.text.mapped' and symbol['st_value'] == 0
            and symbol['st_info']['type'] == 'STT_FUNC' and symbol['st_size'] == len(raw) == N, 'extent')
    rel = obj.get_section_by_name('.rela.text.mapped')
    require(rel['sh_info'] == symbol['st_shndx'], 'relocation owner')
    fields, data = [], {}
    for r, old in zip(rel.iter_relocations(), plan['fields'], strict=True):
        sym = text.symbols(obj).get_symbol(r['r_info_sym'])
        name = text.stable(text.name_of(obj, sym))
        role = old['role']
        require((r['r_info_type'], r['r_addend']) == (old['kind'], old['addend']), 'field ' + role)
        if role in LOCATIONS:
            require(text.source_location(files, obj, sym) == LOCATIONS[role], 'source ' + role)
            require(old['base'] == price.LOC[role], 'Location reference')
        else:
            require(name == old['symbol'], 'symbol ' + role)
        if role in price.DATA:
            dest, length = price.DATA[role]
            owner, z = text.definition(files, obj, sym)
            start = z['st_value']+r['r_addend']+4
            literal = owner.get_section(z['st_shndx']).data()[start:start+length]
            require(literal == node.read(dest, length, '.rodata'), 'literal ' + role)
            data[role] = dict(address=dest, size=length, sha256=sha(literal))
        if role in ('normal', 'describe', 'vector'):
            owner, z = text.definition(files, obj, sym)
            helper = owner.get_section(z['st_shndx']).data()
            require(helper.hex() == plan['notes'][role]['local'], 'helper ' + role)
        fields.append(dict(old, offset=r['r_offset'], symbol=name, width=4))
    cie, fde, lsda = price.frame_parts(obj, symbol['st_shndx'])
    head, frame = price.linked_frame(cie, fde, node.frame(A), 0x64EFA28)
    require((head.hex(), frame.hex(), lsda.hex()) ==
            (plan['cie'], plan['frame_linked'], plan['lsda']), 'unwind')
    return raw, fields, data, fde.hex()


def census(folder):
    tools = runpy.run_path(str(HERE/'verify.py'))
    require, sha, q = tools['require'], tools['sha'], tools['q']
    plan = tools['compare'](folder)
    require(json.dumps(plan, indent=2)+'\n' == (HERE/'comparison.json').read_text(), 'control')
    node = q['Image'](q['NODE'])
    target = node.code(A)
    for name in ('meta.rs', 'mapped.rs'):
        require(len({(folder/w/name).read_bytes() for w in ('1024','1200','2000')}) == 1, 'source drift')
    baseline = examine(folder/'2000', plan, node, tools)
    require(baseline[0].hex() == plan['raw'], 'uniform weight control')
    raw, fields, data, fde = examine(folder/'1024', plan, node, tools)
    require((raw, fields, data, fde) == examine(folder/'1200', plan, node, tools), 'second weight')
    place = tools['price'].place
    require(place(raw, fields) == target, 'full placement')
    stats = q['compare'](raw, target, fields)
    require(stats['relocation_qualified'] and len(fields) == 58, 'non-field difference')
    operands = {}
    for i in node.instructions(A):
        if 'rip' in i.op_str:
            operands[i.address-A+i.disp_offset] = i.address+i.size+i.disp
        if i.mnemonic == 'call' and i.imm_size == 4:
            operands[i.address-A+i.imm_offset] = i.operands[0].imm
    require(operands == {r['offset']: r['base']+r['addend']+4 for r in fields}, 'operand census')
    mask = {r['offset']+j for r in fields for j in range(4)}
    for i in set(range(N))-mask:
        bad = bytearray(raw)
        bad[i] ^= 1
        require(place(bad, fields) != target, 'non-field mutation')
    for i, row in enumerate(fields):
        bad = fields.copy()
        bad[i] = dict(row, base=row['base']+1)
        require(place(raw, bad) != target, 'incorrect destination')
    candidates = [a for a, frames in node.frames.items() if len(frames) == 1 and frames[0]['end']-a == N]
    matches = [a for a in candidates if all(i in mask or x == y for i, (x,y)
                                           in enumerate(zip(raw, node.code(a), strict=True)))]
    require(matches == [A], 'unique after masking')
    print(hex(A), 'split', stats['raw_equal_bytes'], '/', N, 'raw, placed', N, 'fields', len(fields),
          'fixed', N-len(mask), 'masked matches', list(map(hex,matches)), 'of', len(candidates))
    row = dict(start=A, end=A+N, source_offset=0, target_sha256=sha(target), source_body_sha256=sha(raw), stats=stats,
               relocations=fields, data=data, locations=LOCATIONS, callers=plan['sites'], frame=plan['frame'],
               object_fde=fde, linked_fde=plan['frame_linked'], cie=plan['cie'], lsda=plan['lsda'],
               bindings=plan['bindings'], candidates=candidates, matches=matches,
               controls_sha256=sha((HERE/'comparison.json').read_bytes()))
    return (json.dumps(dict(target_sha256=q['SHA'], records=[row]), indent=2)+'\n').encode(), raw


def build_delta(records, bodies_sha, census_sha):
    row, = records
    if (row['start'], row['end'], row['matches'], row['source_body_sha256']) != (A,A+N,[A],bodies_sha):
        raise ValueError('unexpected registration')
    path = HERE.relative_to(HERE.parents[2]).as_posix()
    evidence, source = path+'/census.json', path+'/bodies.bin'
    window = dict(id=WINDOW_PREFIX+'23e02c0', component='info-api', target='node115', start=A, end=A+N,
                  label='Open orders spot trailing and normal trigger conversion',
                  evidence=evidence, target_body_sha256=row['target_sha256'],
                  source_kind='Independent Rust spot market projection',
                  boundary_basis='Complete #115 FDE, five direct calls, rustc 1.95.0 STT_FUNC and unwind match',
                  source=dict(path=source, encoding='binary', offset=0, body_sha256=bodies_sha),
                  relocations=dict(path=evidence, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={evidence:census_sha, source:bodies_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('folder', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in zip(('census.json', 'bodies.bin'), census(args.folder), strict=True):
        if args.write:
            (HERE/name).write_bytes(data)
        if (HERE/name).read_bytes() != data:
            raise SystemExit('drift in '+name)
