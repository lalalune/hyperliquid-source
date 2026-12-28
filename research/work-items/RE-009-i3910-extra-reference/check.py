"""Replay #3910's ten additional roots against the pinned ELF. Run from the repository root."""
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
from runpy import run_path
import struct
import sys

import capstone

from review import HERE, ROOTS, SAVE, SHA, canonical, check, digest, frame, inputs, refs, require, summary

WAVE = run_path(str(refs.WI / 'RE-009-i3910-storage-relocations-wave2' / 'rebuild.py'))
STARTS = sorted(k for group in ROOTS.values() for k in group)
KEYS = list(map(hex, STARTS))
SPEC = {w: fields for w, _, fields in WAVE['WINDOW_SPECS']}


def same(a, b):
    require(a == b, 'comparison failed')


def reject(test, *args):
    try:
        test(*args)
    except (ValueError, SystemExit, AssertionError):
        return
    raise ValueError('accepted damage')


def load(path):
    return json.loads(path.read_bytes())


def catalogue():
    # Only load the registry shards used in this replay. Limit address inputs to starts and owner.
    selected = ('fp-storage storage-a-tracker-name fp-abci fp-transport dep-native-libraries-02 '
                'dep-rust-std dep-rust-core-01 dep-rust-alloc-01 dep-vendored-crates-01 dep-vendored-crates-05')
    index = load(Path('research/byte-windows.json'))
    same(index['targets']['node115']['sha256'], SHA)
    by_id, roots = {}, {}
    for stem in selected.split():
        p = Path('research/byte-windows') / (stem + '.json')
        require(str(p) in index['shards'], 'missing registry shard')
        for w in load(p)['windows']:
            if w['target'] != 'node115':
                continue
            by_id[w['id']] = dict(start=w['start'], component=w['component'])
            if w['start'] in STARTS:
                same(w['component'], 'storage')
                require(not w.get('dependency') and hex(w['start']) not in roots, 'first-party root')
                roots[hex(w['start'])] = w
    same(sorted(roots, key=lambda k: int(k, 16)), KEYS)
    for parent in (refs.WI / 'RE-009-i3910-storage-integration/baseline', refs.WI / 'RE-009-i3910-save-reference'):
        prior = load(parent / 'records.json')
        require(set(roots).isdisjoint(r['start'] for r in prior), 'existing classification')
    return by_id, roots


def prior_code(w, source):
    """The earlier, unplaced Rust bytes and relocation lists, before the two placement waves."""
    prior = w.get('prior_candidate', w)
    size = w['end'] - w['start']
    raw = WAVE['load_source_body'](refs.ROOT, {'start': w['start'], 'end': w['end'], 'source': prior['source']})
    same(len(raw), size)
    same(raw.hex(), source['raw'])
    fields = prior.get('relocations') or []
    if isinstance(fields, dict):
        path = fields
        fields = load(refs.ROOT / path['path'])
        for key in path['pointer']:
            fields = fields[key]
    same([[f['offset'], f['kind'], f['addend']] for f in fields], source['relocations'])
    require(all(f.get('width', 4) == 4 for f in fields), 'field width')


def verify_input(projection, source):
    same(digest(canonical(projection)), source['inputs_sha256'])
    raw = bytes.fromhex(source['raw'])
    same(len(raw), projection['bytes'])
    offsets = [(at, 4) for at, _, _ in source['relocations']]
    same([(f['offset'], f['kind']) for f in projection['fields']],
         [(at, k) for at, k, _ in source['relocations']])
    for at, width in offsets:
        same(raw[at:at + width], bytes(width))
    same(digest(refs.raw_equal.closure.masked(raw, offsets)), projection['sha256'])


def blind(image, projects, fill):
    buf = bytearray(image.data)
    text = image.secs['.text']
    for row in projects:
        pc = int(row['start'], 16)
        i = text['offset'] + pc - text['address']
        same(row['bytes'], image.fdes[pc]['end'] - pc)
        buf[i:i + row['bytes']] = bytes([fill]) * row['bytes']
    return bytes(buf)


def place(blind_elf, by_id, identifiers, projects, compiler):
    """No record destinations, classes, target digests or registered placed bodies here."""
    idx = WAVE['ElfIndex'](blind_elf, by_id)
    roots = set(identifiers.values())
    bodies, lines = {}, []
    for row in projects:
        key, source = row['start'], compiler[row['start']]
        pc = int(key, 16)
        raw = bytearray.fromhex(source['raw'])
        rules = SPEC.get(identifiers[key], [])
        if pc == 0x27731f0:
            rules = [(14, -4, 'visitor-text')]
        for (offset, kind, add), (at, extra, rule), f in zip(
                source['relocations'], rules, row['fields'], strict=True):
            same((offset, add), (at, extra))
            if rule == 'visitor-text':
                # Two exact byte prefixes. Reject the longer serde error,
                # then independently anchor on the preceding visitor's operand.
                literal = bytes.fromhex(f['compiled']['data'])
                reject(idx.resolve_rodata_unique, literal)
                ro, data = idx.rodata_bytes()
                same(data.count(literal), 2)
                (candidate,) = [ro + i for i in (data.find(literal), data.rfind(literal))
                                if not data.startswith(b' with ', i + len(literal))]
                start = 0x27731d0
                operand = idx.va_to_off(start + 14)
                sibling = start + 18 + struct.unpack_from('<i', blind_elf, operand)[0]
                before = (b'struct variant NodeInfoRequest::UserRateLimit'
                          b'struct variant NodeInfoRequest::Aqav2InterestHistory')
                same(idx.resolve_rodata_unique(before + literal + b'variant identifier'), sibling)
                base = sibling + len(before)
                same(base, candidate)
            else:
                base = idx.resolve_key(rule, roots)
            val = base + add - (pc + offset)
            struct.pack_into('<i', raw, offset, val)
            lines.append([key, hex(offset), kind, add, rule, hex(base), raw[offset:offset + 4].hex()])
        bodies[key] = bytes(raw)
    return bodies, lines


def decode(bodies, compiler):
    """Recover the field boundaries from the predicted instructions, independently of their masks."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    log = []
    for key, code in bodies.items():
        pc = int(key, 16)
        end, offsets = pc, []
        for op in md.disasm(code, pc):
            same(op.address, end)
            end += op.size
            field = ''
            if any(x.type == capstone.CS_OP_MEM and x.mem.base == capstone.x86_const.X86_REG_RIP
                   for x in op.operands):
                same(op.disp_size, 4)
                field = op.address - pc + op.disp_offset
            elif ((op.group(capstone.CS_GRP_CALL) or op.group(capstone.CS_GRP_JUMP))
                  and op.operands[0].type == capstone.CS_OP_IMM and not pc <= op.operands[0].imm < pc + len(code)):
                same(op.imm_size, 4)
                field = op.address - pc + op.imm_offset
            if field != '':
                offsets.append(field)
            text = (op.mnemonic + ' ' + op.op_str).strip()
            log.append(f'{key}\t{op.address:#x}\t{op.bytes.hex()}\t{field if field == "" else hex(field)}\t{text}\n')
        same(end - pc, len(code))
        same(offsets, [at for at, _, _ in compiler[key]['relocations']])
    print('Decoded', len(log), 'instructions. All compiler fields and widths recovered.')
    return 'root\taddress\tplaced_hex\tfield_offset\tinstruction\n' + ''.join(log)


def compare(source, fields, image, pc, placed):
    raw = bytes.fromhex(source['raw'])
    goal = image.body(pc, image.fdes[pc]['end'] - pc)
    mask = [(at, 4) for at in fields]
    require(refs.uc.same_code(raw, mask, goal), 'non-relocation bytes')
    diff = [i for i, (a, b) in enumerate(zip(raw, goal, strict=True)) if a != b]
    same(refs.uc.differences(source['frame'], frame(image.frame(pc))), [])
    result = dict(bytes=len(raw), raw_equal=len(raw) - len(diff), raw_difference_offsets=diff,
                  outside_fields=len(raw) - 4 * len(mask), raw_sha256=digest(raw),
                  target_sha256=digest(goal), fde=image.fdes[pc], unwind_differences=[])
    if placed is not None:
        same(placed, goal)
        result['placed_sha256'] = digest(placed)
        for i, b in enumerate(placed):
            reject(same, placed[:i] + bytes([b ^ 1]) + placed[i + 1:], goal)
        reject(same, placed[:-1], goal)
        reject(same, placed + b'\0', goal)
    print(hex(pc), 'raw', result['raw_equal'], 'outside', result['outside_fields'],
          'of', len(raw), 'fields', len(mask), 'unwind equal')
    return result


def controls(target, rows):
    rejected = Counter()
    for row in rows:
        for i, field in enumerate(row['fields']):
            bad = deepcopy(row)
            bad['fields'][i]['to'] = 'wrong'
            reject(check, target, bad)
            rejected['destination'] += 1
            bad = deepcopy(row)
            del bad['fields'][i]
            reject(check, target, bad)
            rejected['removed'] += 1
            bad = deepcopy(row)
            f = bad['fields'][i]
            ref, kind = f['compiled'], f['class']
            if kind == 'code':
                ref['sha256'] = '0' * 64
            elif kind == 'data':
                if ref['pointers']:
                    continue
                data = bytes.fromhex(ref['data'])
                ref['data'] = (bytes([data[0] ^ 1]) + data[1:]).hex()
            elif kind == 'location':
                ref['location'][1] += 1
            elif kind == 'symbol':
                ref['undefined'] = 'unknown'
            elif kind == 'cell':
                f['class'] = 'data'
            else:
                raise ValueError('unexpected class')
            reject(check, target, bad)
            rejected[kind] += 1
    return rejected


def save_control(target, row, source):
    old, = load(HERE / 'control-records.json')
    negative = load(HERE / 'control-compiler.json')[hex(SAVE)]
    verify_input(inputs(old), negative)
    check(target, old)
    print('Original', summary([old]))
    for key in ('raw', 'relocations', 'frame'):
        same(source[key], negative[key])
    pairs = {0x312: (0x1692ca0, 236, 841), 0x335: (0x1692ff0, 4114, 560)}
    helpers = {}
    for i, (a, b) in enumerate(zip(old['fields'], row['fields'], strict=True)):
        for k in ('offset', 'kind', 'delta', 'to'):
            same(a[k], b[k])
        if a['offset'] not in pairs:
            same(a, b)
            continue
        same((a['class'], b['class']), ('other', 'code'))
        name = hex(a['offset'])
        pc, before, after = pairs[a['offset']]
        same((b['to'], a['compiled']['size'], b['compiled']['size']), (hex(pc), before, after))
        bad = deepcopy(old)
        bad['fields'][i]['class'] = 'code'
        reject(check, target, bad)
        for field, file in [(a, negative), (b, source)]:
            ref = field['compiled']
            body = bytes.fromhex(file['callees'][name]['raw'])
            same(len(body), ref['size'])
            mask = [(at, 4) for at in ref['fields']]
            same(digest(refs.raw_equal.closure.masked(body, mask)), ref['sha256'])
        helpers[name] = compare(source['callees'][name], b['compiled']['fields'], target.elf, pc, None)
        helpers[name]['original_bytes'] = before
    same(set(helpers), set(map(hex, pairs)))
    return helpers


def writable(target, row):
    entries = [(f['offset'], int(f['to'], 16)) for f in row['fields'] if f['class'] == 'cell']
    base, callback = 0x64f01c0, 0x1568de0
    same(entries, [(0x43, base + 24), (0x3bc, base), (0x3db, base + 24)])
    same([(at, i, add) for at, i, add in target.node._rela('.rela.dyn') if base <= at < base + 32],
         [(base, 8, callback)])
    same(target.elf.fdes[callback]['end'] - callback, 2364)
    cells = load(HERE / 'cells.json')
    for label, size in [('original', 46), ('joined', 47)]:
        entry = cells[label]
        same(entry['pointer'], [0, 1, 0])
        same(entry['alignment'], 8)
        same(bytes.fromhex(entry['raw']), target.read(base, 32))
        same(target.read(base + 24, 8), struct.pack('<Q', 3))
        same(len(bytes.fromhex(entry['code'])), size)
        require(all(entry['section'] == f['compiled']['cell'] for f in row['fields']
                    if f['class'] == 'cell'), 'writable section')
    print('BUILD_MODE initial 32 bytes agree. Unresolved callback sizes 46 and 47 versus 2364.')
    return dict(base=hex(base), callback=hex(callback), callback_bytes=2364, runtime_equal=None)


def main(write):
    same(SHA, WAVE['TARGET_SHA256'])
    print('Linux x86-64 node #115', SHA)
    rows, compiler = load(HERE / 'records.json'), load(HERE / 'compiler.json')
    same([r['start'] for r in rows], KEYS)
    same(set(compiler), set(KEYS))
    by_id, roots = catalogue()
    projects = [inputs(r) for r in rows]
    for row in projects:
        key = row['start']
        verify_input(row, compiler[key])
        prior_code(roots[key], compiler[key])
    print('Compiler inputs agree with ten prior unplaced candidates including all RELA triples')
    ids = {s: w['id'] for s, w in roots.items()}
    image = refs.uc.load_target()
    same(digest(image.data), SHA)
    trials = [place(blind(image, projects, fill), by_id, ids, projects, compiler) for fill in (0, 0xcc)]
    same(*trials)
    bodies, lines = trials[0]
    same((sum(map(len, bodies.values())), len(lines)), (3329, 100))
    print('Both joint erasures agree for 100 fields in ten roots')
    instructions = decode(bodies, compiler)
    results = {}
    for row in rows:
        key = row['start']
        results[key] = compare(compiler[key], [f['offset'] for f in row['fields']], image, int(key, 16), bodies[key])
        same(results[key]['target_sha256'], roots[key]['target_body_sha256'])
    print('Full equality rejected 3329 byte flips and 20 length changes')
    del image
    target = refs.Target()
    for row in rows:
        check(target, row)
    print('Final', summary(rows))
    counts = Counter(f['class'] for r in rows for f in r['fields'])
    same(counts, dict(code=38, symbol=40, data=16, location=3, cell=3))
    save, = (r for r in rows if r['start'] == hex(SAVE))
    helpers = save_control(target, save, compiler[hex(SAVE)])
    limits = writable(target, save)
    rejected = controls(target, rows)
    print('verify.check rejected both wrapper promotions and', sum(rejected.values()), 'mutations', dict(rejected))
    report = dict(target_sha256=SHA, roots=results, save_callees=helpers, writable=limits, rejected=rejected)
    tsv = 'root\toffset\tkind\taddend\tbasis\tbase\tencoded_hex\n'
    tsv += ''.join('\t'.join(map(str, line)) + '\n' for line in lines)
    for name, text in [('comparison.json', json.dumps(report, sort_keys=True, indent=2) + '\n'),
                       ('placements.tsv', tsv), ('disassembly.tsv', instructions)]:
        if write:
            (HERE / name).write_text(text, encoding="utf-8")
        same((HERE / name).read_text(encoding="utf-8"), text)
    print('PASS')


if __name__ == '__main__':
    main(sys.argv[1:] == ['--write'])
