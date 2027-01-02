"""RE-009 #3910. Test DB ownership placements without the measured code or open_cf group."""
from collections import defaultdict
from pathlib import Path
import argparse
import json
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
sys.path[:0] = [str(WORK / ('RE-009-i3910-' + p)) for p in ('family-link', 'home-placement')]
from verify_family_link import (ERASE as FAMILY, get_record, material, metadata,
                                operands, record)
from replay import (Image, SHA, SOURCES, Witnesses, bind, check, check_fields, compare_all,
                    nearest, only, rel32, sha, source)
from byte_progress import compare, compare_data

ERASE = (
    0x1697ab0, 0x1697b60, 0x169a880, 0x169ae80, 0x38fbf60, 0x3d81c20, 0x3d92480,
    0x452bc00, 0x45346c0, 0x4534ac0, 0x563bed0, 0x57d6b90, 0x57e2c00, 0x57e2fe0,
    0x57e55a0, 0x5b09f60, 0x5b21a70, 0x5b23500, 0x5b9ae60,
)
BLOCKED = ERASE + FAMILY
EVM, CORE, CORE_PEER = 0x4524660, 0x57c6530, 0x5828160


def erase(img, fill):
    text = img.sections['.text']
    data = bytearray(img.data)
    for a in BLOCKED:
        n = img.frames[a]['end'] - a
        pos = text['offset'] + a - text['address']
        data[pos:pos+n] = bytes([fill]) * n
    img.data = bytes(data)


class Scan(Witnesses):
    def __init__(self, img, compiler):
        super().__init__(img, {})
        self.compiler = compiler
        self.sizes = defaultdict(list)
        self.all_sizes = defaultdict(list)
        for a, f in img.frames.items():
            n = f['end'] - a
            self.all_sizes[n].append(a)
            if all(a >= img.frames[b]['end'] or f['end'] <= b for b in BLOCKED):
                self.sizes[n].append(a)
        self.peers_checked = {}
        self.evidence = {}
        self.candidates = {}
        self.shapes = {}

    def peers(self):
        records = json.loads((HERE / 'peers.json').read_bytes())
        names = {}
        for role, peer in records.items():
            a = peer['start']
            target = self.text(a)
            raw, fields = material(peer)
            check(peer['end'] == a + len(target) and sha(target) == peer['target_body_sha256'],
                  'registered bytes ' + role)
            result = compare(raw, target, fields)
            check(result['relocation_qualified'], 'peer mismatch ' + role)
            if role.startswith(('rocksdb_', '_rjem_')) or role in ('panic_in_cleanup', 'handle_error'):
                check(peer['label'].endswith(role), 'registered name')
            if role == 'evm_map':
                check(raw == bytes.fromhex(self.compiler[role]['raw']), 'SingleThreaded section')
                check([r['offset'] for r in fields] == [p for p, *_ in self.compiler[role]['fields']],
                      'SingleThreaded RELAs')
            names[role] = a
            self.peers_checked[role] = dict(address=hex(a), size=len(target),
                                           raw_equal=result['raw_equal_bytes'], fields=len(fields))
        return names

    def matches(self, name):
        if name in self.candidates:
            return self.candidates[name]
        row = self.compiler[name]
        raw, fields = bytes.fromhex(row['raw']), row['fields']
        mask = check_fields(raw, fields)
        parts, previous = [], 0
        for p, *_ in sorted(fields):
            parts.append((previous, raw[previous:p]))
            previous = p + 4
        parts.append((previous, raw[previous:]))
        parts.sort(key=lambda t: -len(t[1]))
        hits = []
        for a in self.sizes[len(raw)]:
            code = self.text(a)
            if all(code[p:p+len(seq)] == seq for p, seq in parts):
                hits.append(a)
        check(hits, 'no disjoint match ' + name)
        self.comparisons[name] = dict(size=len(raw), unmasked=len(raw)-len(mask),
                                      sha256=sha(raw), hits=list(map(hex, sorted(hits))))
        self.candidates[name] = sorted(hits)
        return self.candidates[name]

    def frame_matches(self, name):
        """The frame and LSDA are available even for withheld code."""
        if name in self.shapes:
            return self.shapes[name]
        row = self.compiler[name]
        n = len(bytes.fromhex(row['raw']))
        table = bytes.fromhex(row['lsda'])
        at = 21 if table else 17
        fde = bytes.fromhex(row['fde'])
        compatible = []
        for a in self.all_sizes[n]:
            frame = self.img.frames[a]
            if bool(frame['lsda']) != bool(table):
                continue
            if table and self.img.read('.gcc_except_table', frame['lsda'], len(table)) != table:
                continue
            other = record(self.img, frame['fde'])
            if fde[at:] == other[at:] and fde[12:17] == other[12:17]:
                compatible.append(a)
        check(compatible, 'no matching unwind record ' + name)
        self.shapes[name] = sorted(compatible)
        return self.shapes[name]


def resolve_slots(scan, peers):
    edge, img = scan.edge, scan.img
    slots = {k: only(scan.dyn[v]) for k, v in peers.items()
             if k not in ('drop', 'clear', 'evm_map', 'reserve')}
    stubs = []
    plt = img.sections['.plt']
    for pos in range(plt['address'], plt['address'] + plt['size'], 16):
        code = img.read('.plt', pos, 6)
        if code[:2] == b'\xff\x25' and img.imports.get(rel32(code, pos, 2)) == '_Unwind_Resume':
            stubs.append(pos)
    slots['_Unwind_Resume'] = only(stubs)
    for name in ('env', 'cache'):
        check(edge(peers['arc_' + name], 10) == slots['rocksdb_' + name + '_destroy'] and
              edge(peers['arc_' + name], 40) == slots['_rjem_sdallocx'], 'Arc payload ' + name)
    check(edge(EVM, 975) == edge(EVM, 1129) == edge(CORE, 2706) == edge(CORE, 2930) ==
          slots['owner'], 'directory owner')
    check(edge(EVM, 389) == edge(CORE, 392) == slots['arc_cache'] and
          edge(EVM, 670) == edge(CORE, 1513) == slots['rocksdb_block_based_options_destroy'] and
          edge(EVM, 628) == edge(CORE, 1470) == slots['rocksdb_options_destroy'], 'native options')
    check(edge(0x5a3e6f0, 30) == edge(0x2a98450, 30) == slots['rocksdb_close'],
          'database close')
    return slots


def options_copies(scan, slots):
    """Fit the backward block edge on every disjoint identical Options specialization."""
    edge = scan.edge
    siblings = scan.matches('options')
    block_matches = scan.matches('block')
    check(len(siblings) == len(block_matches) == 4, 'unexpected sibling set')
    # Short leaf frames alone admit many unrelated functions. For non-erased
    # candidates require the complete unrelocated body, including the guard.
    pool = set(block_matches) | (set(scan.frame_matches('block')) & set(BLOCKED))
    routes = {}
    for a in siblings:
        check(edge(a, 28) == slots['arc_env'] and
              edge(a, 53) == edge(a, 94) == edge(a, 135) == slots['arc_cache'],
              'disjoint option slots')
        check(edge(a, 151) == slots['_Unwind_Resume'] and edge(a, 157) == slots['panic_in_cleanup'],
              'disjoint unwind')
        b = max(v for v in pool if v < a)
        check(b in block_matches and edge(a, 143) == b and edge(b, 26) == slots['arc_cache'],
              'preceding block options')
        routes[hex(a)] = hex(b)
    check(len(set(routes.values())) == 4, 'local copy reuse')
    scan.evidence['training_edges'] = routes
    return sorted(pool)


def referent(role, p, k, add, label):
    """Classify each public compiler relocation before selecting an instance."""
    check(add == -4 and k in (4, 9), 'x86-64 call form')
    if k == 9:
        if label.startswith(('rocksdb_', '_rjem_')):
            return label
        if '9drop_slow17h' in label:
            if role in ('arc', 'inner'):
                return 'owner'
            return 'arc_env' if role == 'options' and p == 28 else 'arc_cache'
        return only(token for token in ('panic_in_cleanup', 'handle_error') if label.endswith(token))
    if label == '_Unwind_Resume':
        return label
    if 'BlockBasedOptionsMustOutliveDB' in label:
        return 'block'
    if 'OptionsMustOutliveDB' in label:
        return 'vec' if 'vec..Vec' in label else 'options'
    return only(target for token, target in [
        ('5clear17h', 'clear'), ('4drop17h', 'map'), ('SingleThreaded', 'map'),
        ('ColumnFamilyDescriptor', 'release'), ('do_reserve_and_handle', 'reserve')]
                if token in label)


def predict(img, compiler):
    w = Scan(img, compiler)
    edge = w.edge
    peers = w.peers()
    slots = resolve_slots(w, peers)
    pool = options_copies(w, slots)

    # Root the three cleanup chains in existing disjoint drops or constructor calls.
    arc = only(w.frame_matches('arc'))
    check(img.got[edge(0x29e2cf0, 44)] == img.got[edge(0x29e3dc0, 44)] == arc, 'Arc dispatch')
    final_vec = nearest(w.frame_matches('vec'), arc)
    check((final_vec + len(bytes.fromhex(compiler['vec']['raw'])) + 15) & ~15 == arc and
          img.frames[final_vec]['fde'] + len(bytes.fromhex(compiler['vec']['fde'])) ==
          img.frames[arc]['fde'], 'adjacent Arc and vector, code and CFI')
    final_opt = nearest(w.frame_matches('options'), arc)
    evm, core = edge(0x37befd0, 314), edge(0x543e5b0, 425)
    check(edge(0x37befd0, 61) == EVM and edge(0x543e5b0, 143) == CORE and
          sorted((evm, core)) == w.frame_matches('inner'), 'paired opens')
    vecs = w.matches('vec')
    evm_vec, core_vec = [nearest(vecs, a) for a in (evm, core)]
    evm_opt, core_opt = [edge(v, 46) for v in (evm_vec, core_vec)]
    check(edge(evm_vec, 126) == edge(0x3dc2360, 586) == edge(0x3dc2360, 621) == evm_opt,
          'disjoint EVM options')
    check(edge(core_vec, 126) == edge(0x5a3e6f0, 94) == edge(0x5a3e6f0, 237) == core_opt and
          {edge(CORE, i) for i in (1762, 2206, 2414, 2477)} ==
          {edge(CORE_PEER, i) for i in (654, 718, 1533, 1565)} == {core_opt},
          'disjoint core options')
    opt_e, opt_c = edge(EVM, 638), edge(CORE, 1480)
    check(opt_e == edge(EVM, 1036) == edge(0x37bee70, 320) and
          opt_c == edge(CORE, 2822), 'local options')
    opts = [final_opt, evm_opt, core_opt, opt_e, opt_c]
    blocks = {a: max(b for b in pool if b < a) for a in opts}
    natives = [edge(EVM, 1101), edge(CORE, 2902)]
    check(len(set(blocks.values())) == len(opts) and len(set(natives)) == 2, 'independent leaves')

    # The optimized SingleThreaded drop is larger in one codegen unit. Both
    # variants must operate on native family handles, as does clear().
    clear = only(w.matches('clear'))
    check(clear == peers['clear'] == edge(0x5a3e6f0, 20) == edge(0x2a98450, 20),
          'map clear')
    extended = only(w.matches('evm_map'))
    maps = sorted(w.matches('drop') + [extended])
    check(extended == peers['evm_map'] and all(
        edge(m, 97 if m == extended else 122) == edge(clear, 137) ==
        slots['rocksdb_column_family_handle_destroy'] for m in maps), 'native handles')
    arc_map, evm_map, core_map = [nearest(maps, a) for a in (arc, evm, core)]
    check(arc_map == peers['drop'] and evm_map == extended and
          core_map == edge(0x5a3e6f0, 38) == edge(0x5a3e6f0, 169), 'map family')
    descriptors = edge(CORE, 2795)
    release = nearest(w.frame_matches('release'), core_opt)
    collect = edge(CORE, 780)
    check(descriptors == edge(CORE_PEER, 1608) and collect == edge(CORE_PEER, 201),
          'descriptor and collector calls')
    reserve = edge(0x5b9aba0, 583)
    check(reserve in w.matches('reserve') and reserve == edge(0x5b9b0f0, 1449) ==
          peers['reserve'], 'neighboring reserve calls')
    collect_vec = nearest(vecs, core_opt)
    check(edge(collect_vec, 46) == edge(collect_vec, 126) == core_opt, 'collector destructor')

    choices = {}
    forms = {}

    def assign(a, role, **local):
        check(a not in choices and a in w.frame_matches(role), 'assignment ' + role)
        form = [[p, k, add, referent(role, p, k, add, s)]
                for p, k, add, s in compiler[role]['fields']]
        bindings = {key: (slots | local)[key] for *_, key in form}
        check(local.items() <= bindings.items(), 'unused local')
        forms[a] = role, form
        choices[a] = bindings

    for a, m, opt, vec in [(arc, arc_map, final_opt, final_vec), (evm, evm_map, evm_opt, evm_vec),
                           (core, core_map, core_opt, core_vec)]:
        assign(a, 'arc' if a == arc else 'inner', map=m, clear=clear, options=opt, vec=vec)
    assign(final_vec, 'vec', options=final_opt)
    for a, block in blocks.items():
        assign(a, 'options', block=block)
        assign(block, 'block')
    for a in natives:
        assign(a, 'block_native')
    assign(descriptors, 'descriptors', options=core_opt, release=release)
    assign(release, 'release', options=core_opt)
    assign(collect, 'collect', reserve=reserve, vec=collect_vec, options=core_opt)
    check(sorted(choices) == sorted(ERASE), 'scope drift')
    placed = {a: bind(bytes.fromhex(compiler[role]['raw']), a, fields, choices[a])
              for a, (role, fields) in forms.items()}
    candidates = dict(block=pool, map=maps, options=w.frame_matches('options'),
                      vec=w.frame_matches('vec'), release=w.frame_matches('release'),
                      reserve=w.matches('reserve'), clear=w.matches('clear'),
                      arc_cache=[slots['arc_cache'], slots['arc_env'], slots['owner']],
                      arc_env=[slots['arc_env'], slots['arc_cache'], slots['owner']],
                      owner=[slots['owner'], slots['arc_cache'], slots['arc_env']])
    def printable(v):
        return {k: list(map(hex, seq)) for k, seq in v.items()}

    evidence = dict(held_out=list(map(hex, BLOCKED)), witnesses=w.reads, peers=w.peers_checked,
                    slots={k: hex(v) for k, v in slots.items()},
                    choices={hex(a): {k: hex(v) for k, v in local.items()}
                             for a, local in choices.items()},
                    candidates=printable(candidates), frame_matches=printable(w.shapes),
                    disjoint=w.comparisons, **w.evidence)
    return forms, choices, placed, evidence


def baseline(a, role, raw):
    """Read predecessor candidates only after the two placement predictions agree."""
    if role == 'block':
        root = WORK / ('RE-009-node115-native-hub-fold' if a == 0x5b09f60
                       else 'RE-009-node115-owned-native-open')
        table = json.loads(source(root / 'records.json'))['records']
        row = only(t for t in table if t['start'] == a)
        pos = row['source_offset']
        code = bytes.fromhex(source(root / 'rebuilt.hex').decode())[pos:pos+len(raw)]
        check(code == raw, 'earlier block section')
    else:
        wave = 3 if role in ('descriptors', 'release') else 4
        root = WORK / f'RE-009-i3910-storage-relocations-wave{wave}'
        table = json.loads(source(root / 'comparison.json'))['records']
        row = only(t for t in table if t['start'] == a)
        pos = row['source_offset']
        code = source(root / 'placed.bin')[pos:pos+len(raw)]
        check(row['prior_source_body_sha256'] == sha(raw), 'unplaced section')
    check(row['source_body_sha256'] == sha(code), 'earlier section')
    return code, row['relocations']


def validate_layout(ops, a, role):
    ins = {op.address - a: op for op in ops}
    disp = lambda pc: ins[pc].operands[-1].mem.disp
    if role in ('arc', 'inner'):
        check([disp(pc) for pc in (12, 24, 63, 67, 86, 128)] ==
              [72, 64, 48, 56, 32, 96], 'family map, DB, vector, stride, owner')
    if role == 'options':
        check([disp(pc) for pc in (7, 32, 63, 114)] == [16, 24, 8, 24] and
              [pc for pc, op in ins.items() if op.mnemonic == 'lock dec'] == [16, 41, 72, 123],
              'Options offset / reference-count sequence')
    if role == 'block':
        check(ins[0].op_str == 'byte ptr [rdi], 0' and disp(5) == 8 and
              ins[3].operands[0].imm == ins[12].operands[0].imm == ins[18].operands[0].imm == a + 30,
              'conditional cache')
    if role == 'block_native':
        check(disp(4) == 0 and disp(13) == 8 and ins[7].mnemonic == 'call', 'native block')
    if role == 'descriptors':
        check([disp(pc) for pc in (48, 54, 78, 87, 165)] == [32, 64, 40, 48, 64] and
              ins[105].operands[1].imm == ins[191].operands[1].imm == 6,
              'descriptor stride and field offsets')
    if role == 'release':
        check([disp(pc) for pc in (4, 13, 25)] == [40, 48, 32] and
              ins[39].mnemonic == 'jmp', 'descriptor cleanup')


def compare_code(img, compiler, prediction):
    forms, choices, placed, evidence = prediction
    out, rows, listing = bytearray(), [], []
    for a, (role, fields) in sorted(forms.items()):
        code, bindings, item = placed[a], choices[a], compiler[role]
        raw = bytes.fromhex(item['raw'])
        target = img.read('.text', a, img.frames[a]['end'] - a)
        flips = compare_all(code, target)
        check(all(code != img.read('.text', a+i, len(code)) for i in (-1, 1)), 'shifted window')
        ops, decoded = operands(code, a, fields)
        validate_layout(ops, a, role)
        mask = check_fields(raw, fields)
        prior, remain = baseline(a, role, raw)
        diff = [i for i in range(len(code)) if raw[i] != target[i]]
        before = [i for i in range(len(code)) if prior[i] != target[i]]
        check(set(diff) <= mask and compare(prior, target, remain)['relocation_qualified'],
              'non-relocation mismatch')
        check({(r['offset'], r['kind'], r['addend']) for r in remain} <=
              {(p, k, add) for p, k, add, _ in fields}, 'mask drift')
        frame = metadata(img, a, item)
        inst = {}
        for p, k, add, name in fields:
            op = decoded[p]
            check(rel32(code, a, p) == bindings[name] + add + 4, 'operand decode')
            for shift in (-1, 1):
                changed = bytearray(code)
                struct.pack_into('<i', changed, p, bindings[name] + add + shift - a - p)
                check(changed != target, 'missed field shift')
            inst[op.address] = f'  [{p} {name} {bindings[name]:#x} addend {add}]'
        alternates = {}
        for name in set(bindings) & evidence['candidates'].keys():
            possible = {int(v, 16) for v in evidence['candidates'][name]}
            check(bindings[name] in possible, 'omitted candidate')
            for alt in possible - {bindings[name]}:
                check(bind(raw, a, fields, bindings | {name: alt}) != target, 'alternative binding')
            alternates[name] = len(possible) - 1
        listing.append(f'{role}  {a:#x}..{a+len(code):#x}')
        listing += [f'{op.address:08x}  {bytes(op.bytes).hex():<28}  {op.mnemonic} {op.op_str}'
                    .rstrip() + inst.get(op.address, '') for op in ops]
        listing.append('')
        row = dict(start=a, end=a+len(code), role=role, symbol=item['symbol'], size=len(code),
                   source_offset=len(out), raw_body_sha256=sha(raw), prior_body_sha256=sha(prior),
                   source_body_sha256=sha(code), target_body_sha256=sha(target),
                   raw_equal=len(raw)-len(diff), raw_differences=diff, unmasked_bytes=len(raw)-len(mask),
                   prior_equal=len(code)-len(before), prior_differences=before,
                   prior_masks=[r['offset'] for r in remain], prior_masked=len(remain),
                   placed_equal=len(code), relocations=[], fields=len(fields), bindings=fields,
                   instructions=len(ops), unwind=frame, controls=dict(
                       bit_flips=flips, shifts=2, truncations=2, field_shifts=2*len(fields),
                       alternate_bindings=alternates))
        rows.append(row)
        out.extend(code)
        print(f"{a:#x}..{a+len(code):#x} {role} raw {row['raw_equal']} prior {row['prior_equal']} "
              f"placed {len(code)}/{len(code)} RELAs {len(fields)} masks {len(remain)} -> 0 "
              f"FDE {frame['fde_bytes']} LSDA {frame['lsda_bytes']}")
    totals = {k: sum(r[k] for r in rows) for k in
              ('raw_equal', 'unmasked_bytes', 'prior_equal', 'placed_equal', 'size',
               'fields', 'prior_masked', 'instructions')}
    totals.update(alternatives=sum(sum(r['controls']['alternate_bindings'].values()) for r in rows),
                  fde_bytes=sum(r['unwind']['fde_bytes'] for r in rows),
                  lsda_bytes=sum(r['unwind']['lsda_bytes'] for r in rows),
                  distinct_cie_bytes=sum({r['unwind']['cie']: r['unwind']['cie_bytes']
                                          for r in rows}.values()))
    check([totals[k] for k in ('raw_equal', 'prior_equal', 'size', 'fields', 'prior_masked',
                               'fde_bytes', 'lsda_bytes')] == [2795, 3011, 3239, 126, 65, 1028, 452],
          'totals changed')
    print('totals', totals)
    return dict(records=rows, totals=totals, placed_sha256=sha(out)), bytes(out), '\n'.join(listing)


def compare_metadata(img, compiler, result):
    """Only four functions' FDEs and exception tables are additional data windows."""
    records, data = [], bytearray()
    dynamic = {addr: (info & 0xffffffff, add) for addr, info, add in img.relas('.rela.dyn')}
    for row in result['records']:
        role, frame = row['role'], row['unwind']
        if role not in ('arc', 'inner', 'collect'):
            continue
        for kind, section, raw in [('fde', '.eh_frame', frame['placed_fde']),
                                   ('lsda', '.gcc_except_table', compiler[role]['lsda'])]:
            address, body = int(frame[kind], 16), bytes.fromhex(raw)
            target = img.read(section, address, len(body))
            flips = compare_all(body, target)
            comp = compare_data(body, target, [], dynamic, address)
            check(comp['raw_equal'] and comp['relocation_qualified'], 'file object')
            check(all(img.read(section, address + i, len(body)) != body for i in (-1, 1)),
                  'shifted file object')
            records.append(dict(role=role + '_' + kind, owner=row['start'], address=address,
                                size=len(body), section=section, source_offset=len(data),
                                source_body_sha256=sha(body), target_body_sha256=sha(target),
                                relocations=[], bit_flips=flips, comparison=comp))
            data.extend(body)
    check(len(data) == 536 and len(records) == 8, 'supplementary extents')
    print('supplementary data', len(records), 'records', len(data), 'bytes')
    result.update(data_records=records, data_sha256=sha(data))
    return bytes(data)


def load_compiler(path):
    """Only Rust/LLVM symbol hashes may differ between independent build directories."""
    raw = (HERE / 'compiler.json').read_bytes()
    canonical = json.loads(raw)
    sample = json.loads(path.read_bytes())
    renames, inverse = {}, {}

    def match_name(left, right):
        # Require a bijection for symbol names, including the two anonymous
        # data labels in the disjoint 965-byte map template.
        def stripped(name):
            s = re.sub(r'17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$', '17hE', name)
            return re.sub(r'\.Lanon\.[0-9a-f]{32}\.', '.Lanon.H.', s)
        check(stripped(left) == stripped(right) and
              renames.setdefault(left, right) == right and inverse.setdefault(right, left) == left,
              'fresh symbol mismatch')
        return left

    check(canonical.keys() == sample.keys(), 'compiler roles')
    for name, row in sample.items():
        expected = canonical[name]
        row['symbol'] = match_name(expected['symbol'], row['symbol'])
        for r, e in zip(row['fields'], expected['fields'], strict=True):
            r[3] = match_name(e[3], r[3])
    check(sample == canonical, 'compiler bytes, units or RELAs differ')
    print('compiler', sha(path.read_bytes()), 'renamed symbols',
          sum(a != b for a, b in renames.items()), 'capstone', capstone.__version__)
    return sample, sha(raw)


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--compiler', type=Path, default=HERE / 'compiler.json')
    parser.add_argument('--registry', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    print('RE-009 #3910 Linux #115 SHA-256', SHA)
    compiler, canonical_hash = load_compiler(args.compiler)
    img = Image(Path('artifacts/node/115/hl-node'), target=True)
    original = img.data
    erase(img, 0)
    prediction = predict(img, compiler)
    erase(img, 0xcc)
    check(prediction == predict(img, compiler), 'prediction depends on erased code')
    print('two simultaneous', len(BLOCKED), 'range erasures agree, disjoint fields',
          len(prediction[-1]['witnesses']))
    img.data = original
    result, code, listing = compare_code(img, compiler, prediction)
    data_bytes = compare_metadata(img, compiler, result)
    if args.registry:
        peers = json.loads((HERE / 'peers.json').read_text())
        for path in sorted({v['registry'] for v in peers.values()}):
            registry = json.loads(Path(path).read_bytes())['windows']
            for row in peers.values():
                if row['registry'] == path:
                    get_record(row, registry)
        print('registry matches', len(peers), 'disjoint peers')
    summary = dict(target_sha256=SHA, compiler_sha256=canonical_hash,
                   peers_sha256=sha((HERE / 'peers.json').read_bytes()),
                   inputs=SOURCES, **prediction[-1], **result)
    for path, data in {'placed.bin': code, 'data.bin': data_bytes, 'disassembly.txt': listing.encode(),
                       'comparison.json': (json.dumps(summary, indent=2, sort_keys=True) + '\n').encode()}.items():
        if args.write:
            (HERE / path).write_bytes(data)
        check((HERE / path).read_bytes() == data, 'packet drift ' + path)
        print(sha(data), path)
    print('PASS code, layout and unwind comparisons, disjoint assignments, negative controls')


if __name__ == '__main__':
    main()
