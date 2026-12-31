"""#3917. Epoch pruning, seven direct callees and the distinct split cleanup copy."""
import hashlib
import io
import json
import struct
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
import byte_progress
import unwind_compare_115 as uc
from unwind_compare_115 import require

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
BASE = '4bd2781f0f5c0b39d2a719a14629b924f7257042'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
W7 = P.parent/'RE-011-i3917-bridge-fde-wave7'
OLD = P.parent/'RE-010-i3917-bridge-epoch-prune'
ROOT = 0x368a570
SPLIT, DEQUE, TREE, SLICE = 0x3cecbf0, 0x458c2b0, 0x393f900, 0x4532250
ENTRY, ITER, MAP = 0x36d44f0, 0x36d9080, 0x36d8df0
PAIR, GUARD, TAIL, PART = 0x4531830, 0x38f6030, 0x4533b50, 0x4550fd0
ITEM, INNER, NEXT = 0x452ef20, 0x393a980, 0x390c0c0
FREE, PANIC, RESUME = 0x64df4a0, 0x64df4c0, 0x63f0a50
LITERAL, RING_LOC, TREE_LOC = 0x7bc540, 0x6478190, 0x646eba8
# Three neighbors in the preceding split specialization give the data references.
LEAS = {LITERAL: 0x3cec6fe, RING_LOC: 0x3cec705, TREE_LOC: 0x3cecb65}
GOT = {FREE: ('_rjem_sdallocx', 0x635de30), PANIC: ('panic_in_cleanup', 0x1680cab),
       0x64df498: ('handle_error', 0x141e264), 0x64df480: ('_rjem_malloc', 0x6355830),
       0x64df508: ('memcpy', 'memcpy'), 0x64df6b8: ('panic_fmt', 0x1680e80),
       0x64df830: ('unwrap_failed', 0x1680c10)}
# PLT32 names are checked against the symbols in the independent shared link.
FAMILY = {DEQUE:'VecDeque', TREE:'IntoIter', SLICE:'$u5b$$LP$u64', ENTRY:'38drop_in_place',
          ITER:'base_stub..IntoIter', MAP:'base_stub..L1Map', SPLIT:'9split_off',
          PAIR:'52drop_in_place', GUARD:'DropGuard', TAIL:'Dropper', PART:'partition_point',
          ITEM:'Inner64A', INNER:'IntoIter', NEXT:'dying_next', 0x3537310:'split_off',
          0x3535930:'calc_split_length', 0x3dd9230:'SpecFromIter', 0x3d03da0:'L1Map'}
LABEL = {SPLIT: 'Split epoch map at cutoff', TREE: 'Drop epoch tree iterator',
         SLICE: 'Drop slice of epoch pairs', MAP: 'Drop displaced epoch map',
         ENTRY: 'Drop one epoch entry', ITER: 'Drop epoch map iterator',
         DEQUE: 'Drop deque of unit keys and paired voter maps',
         0x3d03da0: 'Drop epoch map during split cleanup'}
OUTER_DROP = [TREE, SLICE, SLICE, FREE, SLICE, FREE, RESUME, PANIC]
PLAN = {
    DEQUE: [ITEM, ITEM, ITEM, PANIC, ITEM, TAIL, RESUME, PANIC, PANIC],
    TREE: [NEXT, FREE, INNER, NEXT, DEQUE, FREE, GUARD, RESUME, PANIC],
    SLICE: [FREE, INNER, DEQUE, FREE, PAIR, RESUME, PANIC],
    MAP: OUTER_DROP, ENTRY: [DEQUE, FREE, INNER, FREE, RESUME], ITER: OUTER_DROP,
    SPLIT: [0x3537310, 0x3535930, PART, 0x64df498, 0x64df480, 0x3dd9230, TREE,
            0x3dd9230, TREE, 0x64df508, 0x64df508, LITERAL, RING_LOC, 0x64df6b8,
            TREE_LOC, 0x64df830, 0x64df498, 0x3d03da0, RESUME, PANIC],
    0x3d03da0: OUTER_DROP,
}
# Already raw-equal siblings validate internal symbol bindings without extra credit.
WITNESSES = {TAIL: [ITEM, ITEM, RESUME, PANIC], PART: [],
             GUARD: [NEXT, FREE, INNER, NEXT, DEQUE, FREE, RESUME],
             PAIR: [DEQUE, FREE, INNER, FREE, RESUME]}
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def encode(obj):
    return (json.dumps(obj, indent=2, default=bytes.hex, sort_keys=True)+'\n').encode()


def one(seq):
    value, = seq
    return value


def rel32(data, pc, off):
    return pc + off + 4 + struct.unpack_from('<i', data, off)[0]


def check_code(body, pc):
    code = list(DIS.disasm(body, pc))
    starts = {i.address for i in code}
    require(sum(i.size for i in code) == len(body), 'partial disassembly')
    for i in code:
        if i.mnemonic.startswith('j') and i.op_str.startswith('0x'):
            if int(i.op_str, 16) not in starts:
                require(i.address == 0x36d90d4 and i.mnemonic == 'jmp'
                        and int(i.op_str, 16) == TREE, 'external jump')
    return code


class Image:
    def __init__(self, path):
        self.file = path.open('rb')
        self.elf = ELFFile(self.file)
        self.sections = {s.name: s for s in self.elf.iter_sections()}
        self.dynamic = {}
        symbols = self.sections['.dynsym']
        for at, info, add in struct.iter_unpack('<QQq', self.sections['.rela.dyn'].data()):
            if info == 8:
                self.dynamic[at] = add
            elif info & 0xffffffff == 6:
                self.dynamic[at] = symbols.get_symbol(info >> 32).name
        self.plt = self.sections['.plt']['sh_addr'] + 16 * (1 + one(
            n for n, r in enumerate(self.sections['.rela.plt'].iter_relocations())
            if r['r_info_type'] == 7 and symbols.get_symbol(r['r_info_sym']).name == '_Unwind_Resume'))

    def read(self, va, n, name='.text'):
        s = self.sections[name]
        off = va - s['sh_addr']
        require(0 <= off <= s['sh_size'] - n, name)
        self.file.seek(s['sh_offset'] + off)
        return self.file.read(n)


class Node(Image):
    def __init__(self):
        path = Path(uc.TARGET)
        with path.open('rb') as f:
            require(hashlib.file_digest(f, 'sha256').hexdigest() == SHA, 'node #115')
        super().__init__(path)
        hdr = self.sections['.eh_frame_hdr']
        base, blob = hdr['sh_addr'], hdr.data()
        enc, frame, n = struct.unpack_from('<4siI', blob)
        require(enc.hex() == '011b033b' and base+4+frame == self.sections['.eh_frame']['sh_addr'],
                'header encoding')
        self.index = {base+a: base+b for a, b in struct.iter_unpack('<ii', blob[12:])}
        require(len(self.index) == n and self.plt == RESUME, 'header count / PLT')
        for addr, (_, dest) in GOT.items():
            require(self.dynamic.get(addr) == dest, 'GOT binding')

    def record(self, addr):
        n, = struct.unpack('<I', self.read(addr, 4, '.eh_frame'))
        return self.read(addr, n+4, '.eh_frame')

    def frame(self, pc):
        at = self.index[pc]
        fde = self.record(at)
        back, disp, length = struct.unpack_from('<IiI', fde, 4)
        require(at+8+disp == pc and length > 0, 'FDE start')
        c = at+4-back
        cie = self.record(c)
        info = uc.parse_cie(cie, 0, 8, len(cie), c, 0)
        require(info['fde_encoding'] == 0x1b, 'function pointer encoding')
        return dict(fde_va=at, fde=fde, cie_va=c, cie=cie, length=length)

    def body(self, pc):
        return self.read(pc, self.frame(pc)['length'])

    def check_unwind(self, pc, compiler):
        f = self.frame(pc)
        raw, cie = f['fde'], f['cie']
        require(f['length'] == compiler['range'], 'compiler FDE extent')
        if raw[16] == 4:
            lsda = rel32(raw, f['fde_va'], 17) - 4
            blob = self.read(lsda, 512, '.gcc_except_table')
            table = uc.parse_lsda(blob, 0, len(blob), lambda *_: None)
            require(not table['types'] and table['raw'] == compiler['lsda']
                    and table['sites'] == compiler['sites'], 'LSDA')
            require(compiler['personality'] == 'rust_eh_personality' and
                    self.dynamic[rel32(cie, f['cie_va'], 19) - 4] == 0x5cad7b0, 'personality')
            f.update(lsda_va=lsda, lsda=table['raw'], sites=table['sites'])
        else:
            require(raw[16] == 0 and compiler['lsda'] is None, 'unexpected LSDA')
        f['compiler_cfa'] = compiler['cfa']
        target_cfa = uc.strip_lsda(raw[16:], 27 if raw[16] else None)
        f['same_cfa'] = compiler['cfa'] == target_cfa
        if not f['same_cfa']:
            require(pc == SPLIT and compiler['cfa'] == target_cfa + bytes(4), 'CFA drift')
        return f


class Probe(Image):
    def __init__(self, directory, mode):
        super().__init__(directory/(mode+'.so'))
        self.names = {s['st_value']: (s.name, s['st_size'])
                      for s in self.sections['.symtab'].iter_symbols()
                      if s['st_info']['type'] == 'STT_FUNC' and s['st_size']}
        self.root = one(a for a, (name, _) in self.names.items() if '12prune_before' in name)
        self.objs = {}
        for path in sorted((directory/mode).glob('*.o')):
            obj = uc.Object(path.read_bytes())
            for names, sec, off, n in obj.functions():
                for name in names:
                    self.objs.setdefault(name, []).append((path.name, obj, sec, off, n))

    def function(self, pc):
        name, size = self.names[pc]
        linked = self.read(pc, size)
        choices = self.objs[name]
        if len(choices) > 1:
            # Local copies may have the same Rust symbol in different CGUs.
            # Use the calling CGU for each of the two map-drop copies.
            require('L1Map' in name and size == 309, 'unhandled duplicate')
            caller = self.root if pc == self.map_drop else self.split
            parent = one(self.objs[self.names[caller][0]])[0]
            choices = [x for x in choices if x[0] == parent]
        file, obj, sec, off, n = one(choices)
        raw = obj.section(sec)
        require(off == 0 and len(raw) == n == size, 'complete compiler section')
        fields = []
        for pos, (kind, sym, add) in sorted(obj.relocations(sec).items()):
            symbol = obj.symbol(sym)
            dest = rel32(linked, pc, pos)
            if kind == 4:
                if symbol == '_Unwind_Resume':
                    require(dest == self.plt, 'probe PLT')
                else:
                    require(self.names[dest][0] == symbol, 'direct link')
            elif kind == 9:
                require(self.dynamic[dest] == symbol, 'probe GOT')
            else:
                require(kind == 2, 'unexpected relocation')
            fields.append(dict(offset=pos, kind=kind, addend=add, symbol=symbol,
                               link=dest, width=4))
        require(place(raw, pc, fields, 'link') == linked, 'unmodified link')
        return dict(symbol=name, object=file, pc=pc, raw=raw, linked=linked, fields=fields,
                    frame=obj.frame(sec, off))

    def parent(self, node, target_fields):
        parent = self.function(self.root)
        require(len(parent['fields']) == len(target_fields) == 27, 'parent calls')
        edges = {}
        for obj, obs in zip(parent['fields'], target_fields, strict=True):
            dst, kind = obs['destination'], obs['kind']
            require(kind == obj['kind'] and dst == rel32(node.body(ROOT), ROOT, obs['offset']),
                    'parent references')
            if kind == 4 and dst != RESUME:
                require(edges.setdefault(dst, obj['link']) == obj['link'], 'same caller target')
            obj.update(target_site=obs['site'], target=dst)
        self.map_drop, self.split = edges[MAP], edges[SPLIT]
        return parent, edges


def place(raw, pc, fields, key='target'):
    result = bytearray(raw)
    last = 0
    for field in fields:
        off = field['offset']
        require(field['width'] == 4 and field['addend'] == -4 and field['kind'] in (2, 4, 9)
                and last <= off <= len(raw)-4 and raw[off:off+4] == bytes(4), 'bad RELA')
        struct.pack_into('<i', result, off, field[key]+field['addend']-pc-off)
        last = off+4
    return bytes(result)


def data_proof(node, probe, va, pos):
    site = LEAS[va]
    sibling = check_code(node.body(0x3cec4e0), 0x3cec4e0)
    lea = one(i for i in sibling if i.address == site)
    require(lea.mnemonic == 'lea' and lea.size == 7 and rel32(lea.bytes, site, 3) == va,
            'independent data reference')
    info = dict(site=site, lea=bytes(lea.bytes))
    if va == LITERAL:
        data = b'`at` out of bounds'
        require(node.read(va, len(data), '.rodata') == probe.read(pos, len(data), '.rodata')
                == data, 'panic literal')
        return dict(info, data=data)
    left = node.read(va, 24, '.data.rel.ro')
    right = probe.read(pos, 24, '.data.rel.ro')
    length, line, col = struct.unpack_from('<QII', left, 8)
    require(left[8:] == right[8:] and length < 256, 'location operands')
    path = node.read(node.dynamic[va], length, '.rodata')
    require(path == probe.read(probe.dynamic[pos], length, '.rodata'), 'source path')
    return dict(info, node_location=left, link_location=right, path=path.decode(),
                line=line, column=col, node_file=node.dynamic[va], link_file=probe.dynamic[pos])


def bind(field, dst, edges, node, probe):
    kind, symbol, link = field['kind'], field['symbol'], field['link']
    if dst in GOT:
        tag, resolution = GOT[dst]
        require(kind == 9 and symbol.endswith(tag), 'GOT symbol')
        field['resolves_to'] = resolution
    elif dst == RESUME:
        require(kind == 4 and symbol == '_Unwind_Resume', 'unwind import')
    elif dst in LEAS:
        require(kind == 2, 'data relocation')
        field['support'] = data_proof(node, probe, dst, link)
    else:
        require(kind == 4 and FAMILY[dst] in symbol, 'direct symbol '+hex(dst))
        require(edges.setdefault(dst, link) == link, 'inconsistent specialization')
        require(one(t for t, p in edges.items() if p == link) == dst, 'aliased targets')
        field['node_length'] = node.frame(dst)['length']
        field['link_length'] = probe.names[link][1]
    field['target'] = dst


def match(raw, pc, fields, expected):
    require(len(raw) == len(expected), 'extent mismatch')
    placed = place(raw, pc, fields)
    require(placed == expected, 'placement mismatch')
    return placed


def reject(*args):
    try:
        match(*args)
    except ValueError:
        return
    raise ValueError('corruption accepted')


def controls(raw, va, fields, target):
    for i in range(len(raw)):
        bad = bytearray(raw)
        bad[i] ^= 1
        reject(bad, va, fields, target)
    for j, row in enumerate(fields):
        reject(raw, va, fields[:j]+fields[j+1:], target)
        for change in (dict(target=row['target']+1), dict(addend=-3)):
            bad = fields.copy()
            bad[j] = dict(row, **change)
            reject(raw, va, bad, target)
    reject(raw[:-1], va, fields, target)
    reject(raw+b'\x00', va, fields, target)
    reject(raw, va+1, fields, target)


def baseline(row, body, mask):
    src = row['source']
    with open(src['path'], 'rb') as f:
        f.seek(src['offset'])
        before = f.read(src['length'])
    require(row['target'] == 'node115' and sha(before) == src['body_sha256']
            and sha(body) == row['target_body_sha256'] and len(before) == len(body)
            == row['end']-row['start'], 'historical evidence')
    diff = [i for i, (a,b) in enumerate(zip(before, body)) if a != b]
    require(bool(diff) and set(diff) <= mask, 'historical differences')
    return diff


def check_inputs(node):
    src = W7/'bridge_w7_harness'
    inputs = [src/'main_stub/src/bin/w7_split.rs', src/'base_stub/src/lib.rs',
              P.parent/'RE-010-i3917-bridge-rebuild-word-collector/allocator.rs',
              OLD/'records.json', W7/'comparison.json', P/'rounds.rs', P/'baseline.json']
    hashes = {str(f): sha(f.read_bytes()) for f in inputs}
    old = json.loads((OLD/'records.json').read_bytes())
    require(old['node_sha256'] == SHA and old['target']['sha256'] == sha(node.body(ROOT)),
            'previous prune')
    call = node.read(0x44d8105, 5)
    require(node.frame(0x44d7f10)['length'] == 1234 and call[0] == 232
            and rel32(call, 0x44d8105, 1) == ROOT, 'incoming epoch call')
    w7 = json.loads((W7/'comparison.json').read_bytes())
    require(w7['target_sha256'] == SHA, 'wave 7 identity')
    for row in w7['records']:
        if row['start'] in PLAN:
            for placement in row['placements']:
                require(placement['target_va'] == w7['witnesses'][placement['witness']]['va'],
                        'wave 7 witness')
    return hashes, old['target']['fields'], w7


def compare(directory, node):
    hashes, previous, wave = check_inputs(node)
    base = json.loads((P/'baseline.json').read_bytes())
    prior = {r['start']: r for r in base['windows']}
    require(base['base'] == BASE and prior.keys() == PLAN.keys(), 'base selection')
    old = Probe(directory, 'old')
    probe = Probe(directory, 'typed')
    control, ctrl_edges = old.parent(node, previous)
    parent, edges = probe.parent(node, previous)
    old_drop = old.function(ctrl_edges[DEQUE])
    require(len(old_drop['raw']) == 530 and len(parent['raw']) == len(control['raw']) == 1885
            and node.frame(ROOT)['length'] == 1884, 'before and after')
    # No score for the unequal parent. Correlate its actual calls by order and opcode.
    for fn in (control, parent):
        for row in fn['fields']:
            site = row['target_site']
            width = 5 if row['kind'] == 4 else 6
            start = row['offset']+4-width
            require(fn['raw'][start:row['offset']] == node.read(site, width-4)
                    and node.read(site, width-4) in (b'\xe8', b'\xff\x15'), 'call encoding')
    require(parent['raw'] == control['raw'], 'unexpected parent change')
    old_child = dict(pc=old_drop['pc'], symbol=old_drop['symbol'], raw=old_drop['raw'],
                     linked=old_drop['linked'], fields=old_drop['fields'])
    report = dict(packet=P.name, base=BASE, node_sha256=SHA, inputs=hashes,
                  objects={str(f.relative_to(directory)): sha(f.read_bytes())
                           for f in sorted(directory.rglob('*'))
                           if f.suffix in {'.o','.so','.rs'}},
                  parent=dict(start=ROOT, target_frame=node.frame(ROOT), raw=parent['raw'],
                              linked=parent['linked'], pc=parent['pc'], fields=parent['fields'],
                              target=node.body(ROOT), old_pc=control['pc'], old_raw=control['raw'],
                              old_fields=control['fields'], old_deque=old_child),
                  witnesses=[], records=[])
    candidates = []
    compiled, final = bytearray(), bytearray()
    for va, targets in (PLAN | WITNESSES).items():
        fn = probe.function(edges[va])
        raw, fields = fn['raw'], fn['fields']
        require(FAMILY[va] in fn['symbol'] and len(fields) == len(targets), 'callee identity')
        for field, dst in zip(fields, targets, strict=True):
            bind(field, dst, edges, node, probe)
        target = node.body(va)
        code = check_code(target, va)
        rip = {i.address+i.size-4-va for i in code
               if 'rip' in i.op_str or i.address == 0x36d90d4 or i.mnemonic == 'call' and i.op_str.startswith('0x')}
        require(rip == {f['offset'] for f in fields}, 'operand coverage')
        unwind = node.check_unwind(va, fn['frame'])
        placed = match(raw, va, fields, target)
        require(byte_progress.compare(raw, target, fields)['relocation_qualified']
                and byte_progress.compare(placed, target, [])['raw_equal'], 'registry comparison')
        mask = {f['offset']+i for f in fields for i in range(4)}
        diffs = [i for i, (a,b) in enumerate(zip(raw, target)) if a != b]
        require(set(diffs) <= mask and len(mask) == 4*len(fields), 'non-relocation difference')
        record = dict(start=va, end=va+len(raw), symbol=fn['symbol'], object=fn['object'],
                      linked_pc=fn['pc'], linked=fn['linked'], raw_sha256=sha(raw),
                      placed_sha256=sha(placed), target_sha256=sha(target),
                      raw_equal=len(raw)-len(diffs), fixed_equal=len(raw)-len(mask),
                      raw_differences=diffs, fields=fields, frame=unwind, instructions=len(code))
        if va == DEQUE:
            # First and second callbacks enter different landing pads. Only the
            # first pad needs to invoke Dropper on the untouched second slice.
            pads = []
            for off in (109, 141, 188, 221, 237):
                a, n, pad, action = one(s for s in unwind['sites'] if s[0] <= off < s[0]+s[1])
                require(raw[off] == 232 and off+5 <= a+n, 'protected call')
                pads.append((pad, action))
            require(pads == [(204, 0), (166, 0), (198, 1), (256, 1), (250, 1)], 'drop pads')
            record['call_pads'] = pads
        if va == SPLIT:
            # A symbol-only resolver cannot distinguish these two local copies.
            swapped = [dict(x, target=MAP) if x['target'] == 0x3d03da0 else x for x in fields]
            reject(raw, va, swapped, target)
        if va in WITNESSES:
            record['raw'] = raw
            report['witnesses'].append(record)
            continue
        controls(raw, va, fields, target)
        for row in wave['records']:
            if row['start'] == va:
                require(sha(raw) == row['unlinked_sha256'], 'earlier unlinked bytes')
                refs = {x['offset']: x['target'] for x in fields}
                for placement in row['placements']:
                    require(refs[placement['offset']] == placement['target_va'], 'existing placement')
        before = baseline(prior[va], target, mask)
        record.update(offset=len(compiled), prior_id=prior[va]['id'], prior_differences=before,
                      prior_equal=len(raw)-len(before), placed_equal=len(placed))
        report['records'].append(record)
        candidate = {k:v for k,v in prior[va].items() if k not in ('shard','source','evidence')}
        candidate.update(label=LABEL[va] + ' (' + hex(va) + ')',
                         source=dict(path=str(P/'placed.bin'), encoding='binary', offset=len(final),
                                     length=len(placed), body_sha256=sha(placed)),
                         evidence=str(P/'records.json'), relocations=None,
                         source_kind='Rust 1.95.0 ThinLTO epoch map with two voter maps, all RELA placed',
                         boundary_basis='Complete #115 FDE and complete Rust symbol, reached from prune_before')
        candidates.append(candidate)
        compiled.extend(raw)
        final.extend(placed)
    require(edges[MAP] != edges[0x3d03da0] and
            probe.names[edges[MAP]] == probe.names[edges[0x3d03da0]], 'map copy binding')
    report['control_counts'] = dict(map_copy_swaps=1, byte_flips=len(final), shifted_starts=len(PLAN),
        extent_edits=2*len(PLAN), omissions=sum(map(len, PLAN.values())),
        wrong_addends=sum(map(len, PLAN.values())), shifted_destinations=sum(map(len, PLAN.values())))
    require(sum(len(r['prior_differences']) for r in report['records']) == 126, 'baseline delta')
    report['summary'] = dict(
        physical_windows=len(PLAN), distinct_unlinked_bodies=len({r['raw_sha256'] for r in report['records']}),
        bytes=len(final), fields=sum(map(len, PLAN.values())),
        changed_fields=sum(any(i in r['prior_differences'] for i in range(f['offset'],f['offset']+4))
                           for r in report['records'] for f in r['fields']),
        **{k: sum(r[k] for r in report['records'])
           for k in ('raw_equal', 'fixed_equal', 'prior_equal', 'placed_equal')})
    return {'raw.bin':bytes(compiled), 'placed.bin':bytes(final), 'records.json':encode(report),
            'replacements.json':encode(dict(schema_version=1, windows=candidates))}


def main():
    run = Path(sys.argv[1])
    node = Node()
    print(P.name, BASE, 'node #115', SHA)
    result = compare(run/'a', node)
    require(result == compare(run/'b', node), 'two builds disagree')
    for name, data in result.items():
        if sys.argv[2:] == ['--write']:
            (P/name).write_bytes(data)
        require(data == (P/name).read_bytes(), 'drift '+name)
    rows = json.loads(result['records.json'])
    print('Two builds identical. Parent 1884 target vs 1885 compiled. Deque 530 -> 262.')
    print('start, bytes, raw, fixed, baseline, placed, RELA, same CFA')
    for row in rows['records']:
        print(hex(row['start']), row['end']-row['start'], row['raw_equal'], row['fixed_equal'],
              row['prior_equal'], row['placed_equal'], len(row['fields']), row['frame']['same_cfa'])
    print('summary', rows['summary'])
    print('rejected controls', rows['control_counts'])


if __name__ == '__main__':
    main()
