"""RE-008 #3926. Bind timeout admission to the verifier and both cleanup paths."""
import argparse
from io import BytesIO
import json
from pathlib import Path
import runpy

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
g = runpy.run_path(str(HERE.parent / 'RE-008-i3926-forward-drop-5a3ad30/census.py'))
uw, base, require, compare, digest = (g[k] for k in ('uw', 'base', 'require', 'compare', 'digest'))
WINDOW_PREFIX = 'node115-re008-tc-admit-'
BUILD, VERIFY, DROP, MAP = 0x5b2b460, 0x5960390, 0x5b1e320, 0x5b14c20
RESUME, PANIC, FREE = g['RESUME'], g['PANIC'], g['FREE']
COPY, STAKES, QUORUM, ENTRY = 0x64df508, 0x64e64b0, 0x64e8780, 0x64e8748
SLOTS = {ENTRY: BUILD, STAKES: 0x595e5c0, QUORUM: 0x595bc40, PANIC: 0x1680cab, FREE: 0x635de30}
g['SLOTS'].update(SLOTS | {COPY: 'memcpy'})
g['EDGES'].update({
    BUILD: [VERIFY, COPY, DROP, DROP, RESUME, PANIC],
    VERIFY: [STAKES, 0x4dffc40, 0x51354a0, 0x51354a0, QUORUM, 0x595fd20, 0x4da8e80,
             0x564b510, 0x5242510, 0x51dc470, 0x5242510, RESUME, PANIC],
    DROP: [FREE, 0x51dda90, 0x524e570, FREE, MAP, RESUME, PANIC],
    MAP: [0x524e570, FREE],
})
g['ROLES'].update({
    VERIFY: 'rules..Tc$u20$as$u20$node..timeout..Validate$GT$8validate',
    DROP: 'drop_in_place$LT$rules..Tc$GT$', MAP: 'rules..TimeoutSignature$GT$$GT$',
    COPY: 'memcpy', STAKES: 'Validators6stakes', QUORUM: 'Validators6quorum',
    0x4dffc40: 'timeout7signers', 0x51354a0: '3map4step', 0x595fd20: 'rules..Qc$u20$as$u20$node..timeout',
    0x4da8e80: '3map7entries', 0x564b510: 'TimeoutSignature$GT$$C$F$GT$3run',
    0x5242510: 'Drop$GT$4drop', 0x524e570: 'Drop$GT$4drop',
    0x51dc470: '10dying_next', 0x51dda90: '10dying_next',
})


def caller(node, im):
    base['check_resume'](node, RESUME)
    for slot, addr in SLOTS.items():
        require(node.slots[slot] == hex(addr), slot)
        print('RELATIVE', hex(slot), hex(addr))
    elf = ELFFile(BytesIO(node.data))
    rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == COPY]
    require(rel['r_info_type'] == 6 and rel['r_addend'] == 0 and
            elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == 'memcpy', 'GLOB_DAT')
    print('GLOB_DAT', hex(COPY), 'memcpy')
    start = 0x2e098e0
    require(im.ends[start] == 0x2e11140, 'caller FDE')
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    code = {i.address: i for i in dis.disasm(im.body(start), start)}
    loc = base['location'](node, 0x6451b88)
    require(loc == ('node/src/consensus/state.rs', 550, 17) and code[0x2e0ab42].mnemonic == 'lea'
            and im.operand(0x2e0ab42, 3) == 0x6451b88, 'state location')
    print(hex(start), loc)
    for va, i in code.items():
        if 0x2e0c11b <= va <= 0x2e0c159:
            print(hex(va), i.bytes.hex(), i.mnemonic, i.op_str)
    require(code[0x2e0c12f].bytes[:2] == b'\xff\x15' and im.operand(0x2e0c12f, 2) == ENTRY, 'entry')
    require(code[0x2e0c135].operands[1].imm % (1 << 64) == 1 << 63 and
            code[0x2e0c13f].op_str == 'rax, [r14 + 1]' and code[0x2e0c143].mnemonic == 'cmp'
            and code[0x2e0c14b].op_str == '0x2e0e40f' and code[0x2e0c159].op_str == '0x2e0f466', 'result')


def functions(path):
    result = {}
    for file in sorted(path.glob('node.node.*.rcgu.o')):
        obj = uw.Object(file.read_bytes())
        for names, sec, pos, size in obj.functions():
            for name in names:
                if pos == 0:
                    result[name] = (obj, sec, size) if name not in result else None
    return result


def check(path):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('node #115', base['SHA'])
    caller(node, im)
    funcs = functions(path/'probe/out')
    linked = uw.Image((path/'probe/out/node').read_bytes())
    name, = [k for k in funcs if '4node5admit17' in k]
    bindings = {BUILD: name}
    records = []
    for va in [BUILD, VERIFY, DROP, MAP]:
        sym = bindings[va]
        data, row = g['measure'](node, im, funcs, linked, bindings, va, sym)
        if va == BUILD:
            raw = data
        records.append(row)
        addr = linked.symbols[sym]
        actual = linked.body(addr, len(data))
        require(compare(actual, im.body(va), row['relocations'])['relocation_qualified'], 'linked')
        for field, dest in zip(row['relocations'], row['destinations'], strict=True):
            if field['kind'] == 4 and dest != RESUME:
                ref = bindings[dest]
                require(base['destination'](actual, addr, field['offset']) == linked.symbols[ref], ref)
    require(len(set(bindings.values())) == len(bindings), 'alias')
    control = functions(path/'extra/out')
    sym, = [k for k in control if '4node5admit17' in k]
    obj, sec, size = control[sym]
    fields = records[0]['relocations']
    require(size == len(raw) and sorted(obj.relocations(sec)) == [x['offset'] for x in fields], 'control')
    offsets = compare(obj.section(sec), im.body(BUILD), fields)['non_relocation_difference_offsets']
    print('extra error', digest(obj.section(sec)), offsets, obj.section(sec)[24])
    require(offsets == [24] and obj.section(sec)[24] == 47, 'error tag')
    return raw, dict(target_sha256=base['SHA'], records=records, bindings={hex(k):v for k,v in bindings.items()})


def build_delta(records, bodies_sha, census_sha):
    directory = HERE.relative_to(HERE.parents[2]).as_posix()
    body, report = directory+'/bodies.bin', directory+'/census.json'
    row = records[0]
    require(row['start'] == BUILD and row['end'] == BUILD+147 and row['comparison']['relocation_qualified']
            and row['source_body_sha256'] == bodies_sha, 'admission')
    window = dict(id=WINDOW_PREFIX+format(BUILD, 'x'), component='consensus', target='node115',
                  label='Consensus timeout certificate admission (0x5b2b460)', start=BUILD, end=BUILD+147,
                  target_body_sha256=row['target_body_sha256'], source_kind='Rust 1.95.0',
                  source=dict(path=body, encoding='binary', offset=0, body_sha256=bodies_sha),
                  boundary_basis='Complete #115 .text FDE and Rust STT_FUNC', evidence=report,
                  relocations=dict(path=report, pointer=['records', 0, 'relocations']))
    return dict(windows=[window], evidence_sha256={body: bodies_sha, report: census_sha})


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('directory', type=Path)
    parser.add_argument('--record', action='store_true')
    args = parser.parse_args()
    body, report = check(args.directory)
    for name, data in [('bodies.bin', body), ('census.json', (json.dumps(report, indent=2, sort_keys=True)+'\n').encode())]:
        print(name, digest(data))
        if args.record:
            (HERE/name).write_bytes(data)
        else:
            require((HERE/name).read_bytes() == data, name)
