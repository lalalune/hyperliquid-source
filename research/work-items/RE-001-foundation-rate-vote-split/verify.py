"""RE-001 #3906. Rebuild and place the variable-period vote split on Linux #115."""
import argparse
import importlib.util
import io
import json
from pathlib import Path
import re
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
PACKET = ITEMS / 'RE-001-foundation-rate-vote-split'
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
VA, END = 0x36740c0, 0x367466d
FDE, CIE, LSDA = 0x11ee530, 0x103d604, 0x2b9d18

spec = importlib.util.spec_from_file_location(
    'count_reader', ITEMS / 'RE-012-node115-startup-count-1500e50/census.py')
startup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(startup)
bp, require = startup.bp, startup.require

# Each role has a unique operand kind, set of sites and destination. Every resolved
# word is computed from the object, the function start and these binding rules.
CONSTANTS = {
    0x04d: (0x451210, struct.pack('<4I', 0x43300000, 0x45300000, 0, 0)),
    0x05e: (0x450170, struct.pack('<4I', 0, 0x43300000, 0, 0x45300000)),
    0x072: (0x459a60, struct.pack('<d', 1000.0)),
    0x07a: (0x459010, struct.pack('<d', float('inf'))),
    0x09d: (0x459400, struct.pack('<d', 1.1)),
}
DATE = struct.pack('<III', 0x7fffd6de, 86399, 999999999)
DATE_ADDENDS = {0x3db: 0, 0x3e2: 4, 0x3e9: -4}
GOT = {
    0x2de: (0x64e0f70, 0x15ed960, '_ZN12node115_base7cadence21duration_from_seconds'),
    0x32e: (0x64e0f78, 0x162a9a0, '_ZN6chrono5naive4time9NaiveTime22overflowing_add_signed'),
    0x3a0: (0x64e0aa0, 0x16290d0, '_ZN6chrono5naive4date9NaiveDate8add_days'),
    **{site: (0x64e6918, 0x43bc3d0, '_ZN5alloc7raw_vec19RawVec$LT$T$C$A$GT$8grow_one')
       for site in (0x455, 0x500)},
    **{site: (0x64df4a0, 0x635de30, '_rjem_sdallocx') for site in (0x583, 0x5a1)},
}
DIRECT = {0x20d: 0x37c3960, 0x56e: 0x63f0a50, 0x5a9: 0x63f0a50}
SITES = sorted([*CONSTANTS, *DATE_ADDENDS, *GOT, *DIRECT])
FN_HASH = r'17h[0-9a-f]{16}E'


def references(elf, sec):
    rels = elf.get_section_by_name('.rela' + sec.name)
    if rels:
        require(elf.get_section(rels['sh_info']).name == sec.name, 'section identity')
        tab = elf.get_section(rels['sh_link'])
        for r in rels.iter_relocations():
            s = tab.get_symbol(r['r_info_sym'])
            field = dict(offset=r['r_offset'], kind=r['r_info_type'], addend=r['r_addend'],
                         symbol=s.name or elf.get_section(s['st_shndx']).name)
            yield field, s


def literal(elf, sym, objects):
    if sym['st_shndx'] == 'SHN_UNDEF':
        (elf, sym), = objects[sym.name]
    sec = elf.get_section(sym['st_shndx'])
    start = sym['st_value']
    length = sym['st_size'] or sec.data_size
    if sec.name in ('.rodata.cst8', '.rodata.cst16'):
        length = int(sec.name.split('cst')[-1])
    value = sec.data()[start:start+length]
    require(sec.name.startswith('.rodata') and len(value) == length and
            not list(references(elf, sec)), 'object literal')
    return value.hex()


def method(elf, sym):
    sec = elf.get_section(sym['st_shndx'])
    require(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and
            sym['st_size'] == sec.data_size, 'STT_FUNC extent')
    return sec


def extract(folder):
    objects = {}
    for path in sorted(folder.glob('split.*.rcgu.o')):
        elf = ELFFile(io.BytesIO(path.read_bytes()))
        for s in elf.get_section_by_name('.symtab').iter_symbols():
            if isinstance(s['st_shndx'], int) and s.name:
                objects.setdefault(s.name, []).append((elf, s))
    name, = [k for k in objects if re.fullmatch('_ZN5split14partition_rate' + FN_HASH, k)]
    (elf, sym), = objects[name]
    sec = method(elf, sym)
    fields = []
    for r, dst in references(elf, sec):
        require(r['kind'] in (2, 4, 9), 'PC-relative operand')
        if r['kind'] == 2:
            r['literal'] = literal(elf, dst, objects)
        fields.append(dict(r, width=4))

    # The wrapper itself must tail-call the standard BTreeMap iterator.
    ref, = [r for r in fields if '14tree_next_rate' in r['symbol']]
    (tree_elf, tree_sym), = objects[ref['symbol'].removeprefix('.text.')]
    wrapper = method(tree_elf, tree_sym)
    (jump, _), = references(tree_elf, wrapper)
    (next_elf, next_sym), = objects[jump['symbol']]
    tree = dict(wrapper=wrapper.data().hex(), jump=jump,
                iter_size=method(next_elf, next_sym).data_size)

    lsda = elf.get_section_by_name('.gcc_except_table.' + sym.name)
    require(lsda is not None and not list(references(elf, lsda)), 'raw LSDA section')
    eh = elf.get_section_by_name('.eh_frame')
    refs = list(references(elf, eh))

    def pointer(to):
        r, = [r for r, s in refs if s['st_shndx'] == to]
        require((r['kind'], r['addend']) == (2, 0), 'FDE object link')
        return r['offset']

    at = pointer(sym['st_shndx']) - 8
    require(pointer(elf.get_section_index(lsda.name)) == at+17, 'LSDA link')
    fde = startup.rep.record(eh.data(), at)
    require([r['offset'] for r, _ in refs if at <= r['offset'] < at+len(fde)] == [at+8, at+17],
            'FDE relocation fields')
    cie_at = at + 4 - struct.unpack_from('<I', fde, 4)[0]
    cie = startup.rep.record(eh.data(), cie_at)
    personality, = [r for r, _ in refs if cie_at <= r['offset'] < cie_at+len(cie)]
    require(personality == dict(offset=cie_at+19, kind=2, addend=0, symbol='DW.ref.rust_eh_personality')
            and struct.unpack_from('<I', fde, 12)[0] == sec.data_size, 'CIE and range')
    return dict(symbol=sym.name, body=sec.data().hex(), relocations=fields, tree=tree,
                fde=fde.hex(), cie=cie.hex(), lsda=lsda.data().hex(), fde_at=at, cie_at=cie_at)


def bind(r):
    off, symbol, kind = r['offset'], r['symbol'], r['kind']
    require(r['addend'] == DATE_ADDENDS.get(off, -4), 'RELA addend')
    if off in CONSTANTS:
        dest, data = CONSTANTS[off]
        require(kind == 2 and re.fullmatch(r'\.LCPI\d+_\d+', symbol) and
                r.get('literal') == data.hex(), 'conversion constant')
        return dest
    if off in DATE_ADDENDS:
        require(kind == 2 and re.fullmatch(r'anon\.[0-9a-f]{32}\.\d+\.llvm\.\d+', symbol) and
                r.get('literal') == DATE.hex(), 'maximum date')
        return 0x4679d0
    require('literal' not in r, 'unexpected literal')
    if off in GOT:
        dest, _, name = GOT[off]
        pattern = re.escape(name) + (FN_HASH if name.startswith('_ZN') else '')
        require(kind == 9 and re.fullmatch(pattern, symbol), 'GOT symbol')
        return dest
    require(kind == 4 and off in DIRECT, 'direct call')
    if off == 0x20d:
        require(re.fullmatch(r'\.text\._ZN5split14tree_next_rate' + FN_HASH, symbol),
                'tree iterator call')
    else:
        require(symbol == '_Unwind_Resume', 'resume PLT symbol')
    return DIRECT[off]


def place(source):
    code = bytearray.fromhex(source['body'])
    require(len(code) == END-VA and re.fullmatch('_ZN5split14partition_rate' + FN_HASH,
                                                source['symbol']), 'complete split')
    fields = source['relocations']
    require([r['offset'] for r in fields] == SITES, 'RELA sites')
    dests = []
    for r in fields:
        off = r['offset']
        dest = bind(r)
        require(r['width'] == 4 and code[off:off+4] == bytes(4), 'empty RELA field')
        struct.pack_into('<i', code, off, dest + r['addend'] - (VA+off))
        dests.append(dest)
    for group in (DATE_ADDENDS, (0x455, 0x500)):
        require(len({r['symbol'] for r in fields if r['offset'] in group}) == 1,
                'shared source symbol')
    return bytes(code), dests


def check_native(image, tree):
    require(startup.rep.readers.SHA == TARGET and bp.digest(image.data) == TARGET, 'Linux #115')
    require(list(startup.output.direct_calls(image.data, VA)) == [0x422c9bd] and
            VA not in image.relative.values(), 'split references')
    for caller, end, site, callee in [(0x3673a10, 0x3673b80, 0x3673b63, 0x422c960),
                                      (0x422c960, 0x422cfee, 0x422c9bd, VA)]:
        require(image.fdes[caller] == end and caller <= site < end and
                image.read(site, 5) == b'\xe8'+struct.pack('<i', callee-site-5), 'caller edge')
    require(image.read(0x7bb4e3, 21, '.rodata') == b'median_risk_free_rate', 'observer name')
    for addr, value in [*CONSTANTS.values(), (0x4679d0, DATE)]:
        require(image.read(addr, len(value), '.rodata') == value, 'target literal')
    for slot, dst, _ in GOT.values():
        require(image.relative[slot] == dst and dst in image.fdes, 'GOT and callee FDE')
    jump = tree['jump']
    require(tree['wrapper'] == 'e900000000' and
            (jump['offset'], jump['kind'], jump['addend']) == (1, 4, -4) and
            'alloc..collections..btree..map..Iter' in jump['symbol'] and
            re.search(r'Iterator\$GT\$4next' + FN_HASH + '$', jump['symbol']), 'tree tail call')
    require(image.fdes[DIRECT[0x20d]] == 0x37c3b7a and tree['iter_size'] == 506,
            'tree callee extents')
    require(image.read(0x63f0a50, 6) == b'\xff\x25'+struct.pack('<i', 0x64ee178-0x63f0a56),
            'resume PLT')
    elf = ELFFile(io.BytesIO(image.data))
    rel = elf.get_section_by_name('.rela.plt')
    imp, = [r for r in rel.iter_relocations() if r['r_offset'] == 0x64ee178]
    name = elf.get_section(rel['sh_link']).get_symbol(imp['r_info_sym']).name
    require((imp['r_info_type'], imp['r_addend'], name) == (7, 0, '_Unwind_Resume'), 'JUMP_SLOT')


def check_unwind(image, source, frame):
    require(frame == dict(start=VA, end=END, fde=FDE, cie=CIE, lsda=LSDA), 'native FDE range')
    obj = bytearray.fromhex(source['cie'])
    require(len(obj) == 32 and obj[19:23] == bytes(4) and image.relative[0x64efa28] == 0x5cad7b0,
            'CIE personality')
    struct.pack_into('<i', obj, 19, 0x64efa28 - (CIE+19))
    require(obj == image.read(CIE, len(obj)), 'CIE placement')
    raw = bytearray.fromhex(source['fde'])
    actual = startup.rep.record(image.read(FDE, 128), 0)
    require(len(raw) == len(actual) == 84 and raw[8:12] == raw[17:21] == bytes(4)
            and struct.unpack_from('<I', raw, 4)[0] == source['fde_at']+4-source['cie_at'],
            'FDE pointer fields')
    struct.pack_into('<Ii', raw, 4, FDE+4-CIE, VA-(FDE+8))
    struct.pack_into('<i', raw, 17, LSDA-(FDE+17))
    require(raw == actual, 'CFI and padding')
    require(bytes.fromhex(source['lsda']) == image.read(LSDA, 20), 'LSDA')
    return dict(cie=obj.hex(), fde=actual.hex(), lsda=source['lsda'])


def compare(source, target):
    placed, dests = place(source)
    raw = bp.compare(bytes.fromhex(source['body']), target, source['relocations'])
    result = bp.compare(placed, target, [])
    require(raw['relocation_qualified'] and result['raw_equal'], 'placed body')
    return dict(unplaced=raw, placed=result, destinations=dests), placed


def replay(source, control, direct, image):
    check_native(image, source['tree'])
    _, frames = startup.output.pool.counter.eh_frame_records(image.data)
    frame, = [f for f in frames if f['start'] < END and f['end'] > VA]
    unwind = check_unwind(image, source, frame)
    target = image.read(VA, END-VA, '.text')
    result, placed = compare(source, target)
    control_code = bytes.fromhex(control['body'])
    require(len(control_code) == 1469 and len(control['relocations']) == 18 and
            control_code[:0x45] == target[:0x45] and control_code[0x45] != target[0x45],
            'ordinary-branch control')
    alternative, _ = place(direct)
    direct_result = bp.compare(alternative, target, [])
    require(direct_result['raw_difference_offsets'] ==
            [0x51a, 0x51f, 0x527, 0x530, 0x537, 0x53b, 0x540], 'direct-call control')
    print('Linux x86-64 node #115', TARGET, flush=True)
    print('Direct-call control', direct_result['raw_equal_bytes'], '/', END-VA, 'placed bytes', flush=True)
    print('Two ordinary branches', len(control_code), 'vs', END-VA, 'bytes, extent mismatch', flush=True)
    print('Split', hex(VA), 'raw', result['unplaced']['raw_equal_bytes'], '/', END-VA, 'RELA',
          len(source['relocations']), 'outside fields', result['unplaced']['equal_non_relocation_bytes'],
          'placed', result['placed']['raw_equal_bytes'], 'CIE 32 FDE 84 LSDA 20 exact', flush=True)
    print('Tree next source', source['tree']['iter_size'], 'vs', 0x37c3b7a-0x37c3960,
          'bytes, external call binding only', flush=True)
    record = dict(start=VA, end=END, source=source, label='Variable-period median_risk_free_rate split',
                  target_sha256=bp.digest(target), placed_sha256=bp.digest(placed),
                  offset=0, frame=frame, unwind=unwind, **result)
    return dict(target_sha256=TARGET, records=[record], control=control,
                direct=direct, direct_placed=direct_result), placed


def registration(report, binary):
    evidence, path = str(PACKET / 'records.json'), str(PACKET / 'body.bin')
    r, = bp.loads_evidence(report)['records']
    sha = bp.digest(binary)
    require(len(binary) == END-VA and sha == r['placed_sha256'] == r['target_sha256'] and
            r['placed']['raw_equal'] and (r['start'], r['end']) == (VA, END), 'placed digest')
    row = dict(id='node115-i3906-rate-vote-split-36740c0', component='foundation', target='node115',
               label=r['label'], start=VA, end=END,
               source_kind='Rust 1.95.0 ThinLTO with symbol and literal placement',
               boundary_basis='Timed caller, complete STT_FUNC, unique complete FDE, CIE, CFI and LSDA',
               target_body_sha256=sha, evidence=evidence,
               source=dict(path=path, encoding='binary', offset=0, length=len(binary), body_sha256=sha))
    return dict(windows=[row], evidence_sha256={path: sha, evidence: bp.digest(report)})


def stable_export(data):
    """Ignore only Cargo path fingerprints when comparing to the archived export."""
    def visit(obj):
        if isinstance(obj, list):
            return [visit(x) for x in obj]
        if isinstance(obj, dict):
            result = {key: visit(v) for key, v in obj.items()}
            if 'symbol' in obj:
                symbol = re.sub(FN_HASH + '$', '17h{rustc}E', obj['symbol'])
                if re.fullmatch(r'anon\.[0-9a-f]{32}\.\d+\.llvm\.\d+', symbol):
                    require(obj.get('literal') == DATE.hex(), 'anonymous date literal')
                    symbol = 'anon.{date}'
                result['symbol'] = symbol
            return result
        return obj

    return visit(data)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--builds', nargs=4, type=Path)
    parser.add_argument('--rows', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    report, body = HERE / 'records.json', HERE / 'body.bin'
    if args.builds:
        require(len({p.resolve() for p in args.builds}) == 4, 'independent builds')
        a, b, c, d = args.builds
        source = extract(a)
        require(source == extract(b), 'repeat export')
        print('Two independent ThinLTO exports agree', flush=True)
        control = extract(c)
        direct = extract(d)
    else:
        require(not args.write, 'fresh builds required')
        saved = bp.loads_evidence(report.read_bytes())
        source = saved['records'][0]['source']
        control = saved['control']
        direct = saved['direct']
    result, binary = replay(source, control, direct, startup.rep.readers.Image())
    encoded = (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()
    if args.write:
        report.write_bytes(encoded)
        body.write_bytes(binary)
    saved = report.read_bytes()
    require(body.read_bytes() == binary, 'retained body')
    if saved != encoded:
        require(args.builds and stable_export(bp.loads_evidence(saved)) == stable_export(result),
                'retained exports')
        print('Only symbol fingerprints differ between build and archive', flush=True)
    rows = registration(saved, binary)
    if args.rows:
        args.rows.write_text(json.dumps(rows, indent=2)+'\n')


if __name__ == '__main__':
    main()
