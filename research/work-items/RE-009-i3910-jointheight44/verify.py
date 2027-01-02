"""RE-009 #3910. Static selector-pair proof. Neither ELF is run."""
import argparse
import collections
import copy
import inspect
import json
from pathlib import Path
import sys

import capstone

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
LOAD = WORK/'RE-009-i3910-load-reference'
sys.path.insert(0, str(LOAD.resolve()))
import check as c  # noqa: E402
from check import field_target, mask, refs, require, sha, uc, verify  # noqa: E402

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOW, HIGH, SCAN, OUTER = 0x25d3f20, 0x59ffa30, 0x4468e30, 0x4468c20
ROOTS = (LOW, HIGH, SCAN)
INIT = 0x1568de0
PREFIX = '_ZN15checkpoint_scan'
LIB = PREFIX + '9by_height'
SYMBOL = {LOW: PREFIX+'5exact', HIGH: LIB+'5exact', SCAN: LIB+'4scan', OUTER: LIB+'5exact',
          INIT: PREFIX+'10build_mode8from_env'}
SIZES = {LOW: 3467, HIGH: 3467, SCAN: 2960, OUTER: 518}
CLEANUP = {LOW: (0x2a02000, 0x2a020b0, 0x29e1900, 159),
           HIGH: (0x4ece230, 0x4ece2a0, 0x4e4e1f0, 90),
           SCAN: (0x43030c0, 0x4303220, 0x4230e90, 90)}
TREE = {LOW: (0x2472d50, 0x24495b0), HIGH: (0x524ebc0, 0x51ded00),
        SCAN: (0x392f780, 0x3909c40)}
INBOUND = ((0x2adce40, 0x2add106, LOW), (0x2cc1120, 0x2cc15de, LOW),
           (0x56467d0, 0x5646a27, HIGH), (OUTER, 0x4468c51, SCAN))
RECORDS = HERE/'records.json'
WITNESS = HERE/'witnesses.json'


def read(name, digest):
    data = (WORK/('RE-009-i3910-'+name)).read_bytes()
    require(sha(data) == digest, 'input changed '+name)
    return data


def rows_by_addr(rows):
    return {int(row['start'], 16): row for row in rows}


def inputs(target):
    require(sha(target.elf.data) == TARGET == c.TARGET, 'node #115')
    read('storage-reference-check/refs.py', '2d7c70993f0045805ba31866d258618438f5004a213172433ae9e03b2006d1c1')
    require(sha(inspect.getsource(verify.check).encode()) ==
            '3eb1b283412837c9b298fb409c6f1657c47538b6fccf99487f3e00fce020346c', 'verify.check')
    initial = rows_by_addr(json.loads(read('storage-integration/baseline/records.json',
        '90a4b20ea87220510c25e02d5b68985dbca5bd79a864c5224c66967359447342')))
    prior = rows_by_addr(json.loads(read('save-reference/context.json',
        '389f7b449f87e245fabd716613774dfcaedcb15056c6b392d27c3f6274afb143'))['scanners'])
    prior.update(rows_by_addr(json.loads(read('save-followup/records.json',
        'a9601ae7005951a5640fa2e883fcee15af51ea94223ba3e64b36419e4186a37e'))))
    home = read('home-placement/placed.bin', '47285305370b491bd26c9e89a38a4e8c57b2c7665fd0ce62a1b98bdde340a092')
    placed = {a: home[k:k+n] for a, (group, k, n) in c.ROOTS.items() if group == 'scan'}
    for a in ROOTS:
        c.check(target, placed, initial, prior[a])
    return placed, initial, prior


def frame(image, address):
    record = image.elf.frame(address)
    if record['lsda'] is not None:
        return c.frame(image, address)
    return {'cfa': sha(record['cfa']), 'cie': sha(record['cie']), 'personality': record['personality'],
            'lsda': None, 'types': [], 'sites': 0}


def extent(image, start):
    return image.elf.fdes[start]['end']-start


def direct(start, code, offset):
    require(offset > 0 and code[offset-1] == 0xe8, 'direct opcode')
    return field_target(start, code, offset)


def calls(start, code):
    """Instruction-boundary check for direct inbound calls."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result, end = {}, start
    for pc, n, op, _ in md.disasm_lite(code, start):
        end = pc+n
        if op == 'call' and n == 5:
            result[pc] = direct(start, code, pc-start+1)
    require(end == start+len(code), 'incomplete caller decode')
    return result


def object_helpers(folder, link, addresses):
    """A full post-LTO definition must explain every helper's linked code."""
    wanted = collections.defaultdict(list)
    for addr in addresses:
        wanted[refs.plain(link.elf.names[addr]), extent(link, addr)].append(addr)
    found = collections.defaultdict(set)
    for path in sorted(folder.glob('*.o')):
        obj = uc.Object(path.read_bytes())
        for names, section, pos, n in obj.functions():
            for symbol in {refs.plain(name) for name in names}:
                for addr in wanted.get((symbol, n), ()):
                    body, rels = obj.body(section, pos, n)
                    offsets = [o for o, width in sorted(rels) if width == 4]
                    if len(rels) != len(offsets) or body != mask(link.read(addr, n), offsets):
                        continue
                    fields = tuple((at-pos, kind) for at, (kind, _, _) in sorted(obj.relocations(section).items())
                                   if pos <= at < pos+n)
                    require([o for o, _ in fields] == offsets, 'helper relocations')
                    found[addr].add((symbol, fields, sha(body)))
    result = {}
    for addr in sorted(addresses):
        require(len(found[addr]) == 1, f'nonunique helper {addr:#x} {link.elf.names[addr]}')
        (name, fields, digest), = found[addr]
        result[hex(addr)] = {'symbol': name, 'relocations': list(map(list, fields)),
                             'object_sha256': digest, 'code': link.read(addr, extent(link, addr)).hex(),
                             'frame': frame(link, addr), 'cfa': link.elf.frame(addr)['cfa'].hex()}
    return result


def find(row, offset):
    item, = (f for f in row['fields'] if f['offset'] == offset)
    return item


def target_of(field):
    return int(field['linked']['to'], 16)


def collect(folder, target, plain):
    link = c.Link(folder/'probe')
    digest = sha(link.elf.data)
    rows = refs.windows(folder, target, (*ROOTS, OUTER, INIT), refs.placer.library())
    require(len(rows) == (8 if plain else 9), 'missing or additional candidates')
    chosen, wrong, addresses, redirects = {}, {}, set(), {}
    for row in rows:
        del row['body']  # never use or publish the classifier's operand overlay
        verify.check(target, row)
        addr = int(row['start'], 16)
        start = link.caller(row)
        row['object'] = c.original(folder, row)
        row['link'] = {'image_sha256': digest, 'start': hex(start), 'code': link.read(start, row['bytes']).hex(),
                       'frame': frame(link, start)}
        if row['symbol'] != SYMBOL[addr]:
            wrong[addr] = row
            continue
        for f in row['fields']:
            f['linked'] = c.linked_field(link, start, f, target)
            slot = int(f['linked']['operand_target'], 16)
            if link.section(slot) == '.got':
                redirects[hex(slot)] = link.imports.get(slot) or hex(link.node.pointer[slot])
            elif slot in link.plt:
                redirects[hex(slot)] = link.plt[slot]
            if f['class'] == 'code' and addr in ROOTS:
                addresses.add(target_of(f))
        if addr in ROOTS:
            msg = target_of(find(row, 0xf5 if addr == SCAN else 0x14b))
            for off in (66, 149):
                msg = direct(msg, link.read(msg, extent(link, msg)), off)
                addresses.add(msg)
        chosen[addr] = row
    driver, = (v for n, v in link.elf.symbols.items() if refs.plain(n) == PREFIX+'4main')
    extra = {'redirects': redirects, 'driver': {'start': hex(driver), 'code': link.read(driver, extent(link, driver)).hex()},
             'helpers': object_helpers(folder, link, addresses), 'outer': chosen[OUTER],
             'alternatives': [wrong[a] for a in (*ROOTS, OUTER)]}
    if not plain:
        extra['initializer'] = chosen[INIT]
        extra['initializer_cfa'] = link.elf.frame(int(chosen[INIT]['link']['start'], 16))['cfa'].hex()
    return [chosen[a] for a in ROOTS], extra
def check_helper(target, catalog, linked, node, ref=None):
    """Do not discard padding. Separately count the observed DW_CFA_nops."""
    require(hex(linked) in catalog, 'linked helper missing')
    helper = catalog[hex(linked)]
    code = bytes.fromhex(helper['code'])
    offsets = [k for k, _ in helper['relocations']]
    n = extent(target, node)
    require(len(code) == n and offsets == sorted(set(offsets)) and
            all(0 <= k <= n-4 for k in offsets) and
            all(b >= a+4 for a, b in zip(offsets, offsets[1:])), 'helper extent')
    require(helper['object_sha256'] == sha(mask(code, offsets)) ==
            sha(mask(target.read(node, n), offsets)), 'helper code')
    if ref is not None:
        require((ref['function'], ref['size'], ref['sha256'], ref['fields']) ==
                (helper['symbol'], n, helper['object_sha256'], offsets), 'compiler helper definition')
    expected = frame(target, node)
    cfa = bytes.fromhex(helper['cfa'])
    require(sha(cfa) == helper['frame']['cfa'], 'helper CFI')
    if helper['frame'] != expected:
        require(node in (0x141e3a0, 0x5223620, 0x391def0) and cfa == target.elf.frame(node)['cfa'] + bytes(4) and
                {**helper['frame'], 'cfa': expected['cfa']} == expected, 'helper unwind')
        return False
    return True


def nested(target, cat, addr, row):
    """Use actual PLT32 relocations at both levels, including the repeated map cleanup."""
    msg, ctor, drop, n = CLEANUP[addr]
    tree, dying = TREE[addr]
    entry = row['link']
    start = int(entry['start'], 16)
    body = bytes.fromhex(entry['code'])
    offsets = (0xf5, 0x706, 0x8b4) if addr == SCAN else (0x14b, 0x73b, 0x8e4)
    tree_drop = 0xb61 if addr == SCAN else 0xd5c
    advances = (0x99e, 0x9ea, 0xa18, 0xa6a) if addr == SCAN else (0x9be, 0xa0b, 0xae1, 0xb2a)
    va = {}
    for dest, sites in ((msg, offsets), (tree, (tree_drop,)), (dying, advances)):
        for k in sites:
            f = find(row, k)
            actual = direct(start, body, k)
            require(f['kind'] == 4 and f['delta'] == 0 and f['to'] == hex(dest)
                    and target_of(f) == actual == va.setdefault(dest, actual), 'repeated helper')
    for src, k, dest in ((msg, 66, ctor), (ctor, 149, drop), (tree, 98, dying), (tree, 135, dying)):
        h = cat[hex(va[src])]
        require([k, 4] in h['relocations'], 'nested PLT32')
        child = direct(va[src], bytes.fromhex(h['code']), k)
        require(direct(src, target.read(src, extent(target, src)), k) == dest and
                child == va.setdefault(dest, child), 'nested destination')
        require(check_helper(target, cat, child, dest), 'nested unwind')
    require(extent(target, msg) == 110 and extent(target, ctor) == 167 and
            extent(target, drop) == n and extent(target, tree) == 196 and
            extent(target, dying) == 938, 'helper sizes')
    return va


def distinct(rows):
    a, b, s = rows
    require(len({r['link']['start'] for r in rows}) == 3, 'folded selector')
    require(len({r['link']['image_sha256'] for r in rows}) == 1, 'mixed images')
    differing, split = {}, []
    for f, g in zip(a['fields'], b['fields'], strict=True):
        k = f['offset']
        require(k == g['offset'], 'selector relocation order')
        x, y = f['linked']['to'], g['linked']['to']
        if f['to'] != g['to']:
            require(x != y, 'coalesced selector role')
            key = (f['to'], g['to'])
            require((x, y) == differing.setdefault(key, (x, y)), 'repeated role')
        elif x != y:
            split.append(k)
    require(len(differing) == len({x for pair in differing.values() for x in pair})//2 == 16,
            'pair identities')
    require(sum(f['to'] != g['to'] for f, g in zip(a['fields'], b['fields'])) == 23 and
            split == [0x4f7] and find(a, 0x4f7)['to'] == '0x1696b90', 'marker counterexample')
    display = [find(a, 0x39), find(b, 0x39), find(s, 0x23)]
    require([f['to'] for f in display] == ['0x25eb3b0', '0x5a2edc0', '0x44dbed0'] and
            all(f['compiled']['size'] == 61 and 'Display' in f['compiled']['function'] for f in display),
            'Display identities')
    require(target_of(display[1]) == target_of(display[2]) != target_of(display[0]), 'scanner Display sharing')
    return differing


def direct_inputs(target, proof, rows):
    for root, call, expected in INBOUND:
        body = target.read(root, extent(target, root))
        require(calls(root, body).get(call) == expected, 'node incoming call')
    driver = proof['driver']
    body = bytes.fromhex(driver['code'])
    destinations = calls(int(driver['start'], 16), body)
    result = []
    for r in rows[:2]:
        pc, = (p for p, dest in destinations.items() if dest == int(r['link']['start'], 16))
        result.append(pc)
    return result


def outer(target, proof, scan):
    item = proof['outer']
    verify.check(target, item)
    link = item['link']
    start = int(link['start'], 16)
    code = bytes.fromhex(link['code'])
    offs = [f['offset'] for f in item['fields']]
    require(item['symbol'] == SYMBOL[OUTER] and int(item['start'], 16) == OUTER and
            link['image_sha256'] == scan['link']['image_sha256'] and
            len(code) == SIZES[OUTER] and len(offs) == 18 and
            mask(code, offs) == bytes.fromhex(item['object']) == mask(target.read(OUTER, 518), offs)
            and link['frame'] == frame(target, OUTER), 'out-of-line parent')
    for f in item['fields']:
        require(f['class'] in (*refs.SAME, 'cell') and
                hex(field_target(start, code, f['offset'], f['delta'])) == f['linked']['operand_target'],
                'parent displacement')
    edge = find(item, 0x32)
    require(edge['to'] == hex(SCAN) and edge['kind'] == 4 and
            direct(start, code, 0x32) == target_of(edge) == int(scan['link']['start'], 16) and
            edge['compiled']['sha256'] == scan['sha256'], 'out-of-line scan call')


def competitors(target, rows, proof):
    wrong = proof['alternatives']
    require(len(wrong) == 4, 'alternative count')
    for addr, chosen, rejected in zip((*ROOTS, OUTER), [*rows, proof['outer']], wrong, strict=True):
        verify.check(target, rejected)
        expected = {LOW: SYMBOL[HIGH], HIGH: SYMBOL[LOW], SCAN: PREFIX+'4scan', OUTER: PREFIX+'5exact'}
        require(rejected['symbol'] == expected[addr], 'competitor role')
        alt = rejected['link']
        at, code = int(alt['start'], 16), bytes.fromhex(alt['code'])
        require(alt['image_sha256'] == chosen['link']['image_sha256'] and
                alt['frame'] == frame(target, addr) and len(code) == SIZES[addr] and
                rejected['object'] == chosen['object'] and
                mask(code, [f['offset'] for f in rejected['fields']]) == bytes.fromhex(chosen['object']),
                'alternative caller')
        if addr in (LOW, HIGH):
            require(alt == rows[int(addr == LOW)]['link'], 'different competing selector')
        if addr == SCAN:
            require(direct(at, code, 0xf5) == target_of(find(rows[0], 0x14b)), 'wrong scan chain')
        if addr == OUTER:
            require(direct(at, code, 0x32) == int(wrong[2]['link']['start'], 16), 'wrong parent call')
        require(rejected['start'] == chosen['start'] and rejected['sha256'] == chosen['sha256']
                and rejected['bytes'] == chosen['bytes'], 'competitor extent')
        missed = [f['offset'] for f in rejected['fields'] if f['class'] == 'callees']
        wanted = {SCAN: [0xf5, 0x706, 0x8b4], OUTER: []}.get(addr, [0x14b, 0x73b, 0x8e4])
        require(missed == wanted and all(f['class'] in (*refs.SAME, 'cell', 'callees')
                                        for f in rejected['fields']), 'competing cleanup')
        for a, b in zip(chosen['fields'], rejected['fields'], strict=True):
            require(all(a[k] == b[k] for k in ('offset', 'to', 'kind', 'delta')), 'competitor relocation')
            if addr in (LOW, HIGH):
                other = rows[1] if addr == LOW else rows[0]
                require(b['compiled'] == find(other, b['offset'])['compiled'], 'swapped compiler input')
def initializer(target, extra, cell, image_sha):
    ref = json.loads(read('arguments-proof/records.json',
        '2b7469512bfeeb9b85bc0a5ecb8bd77dd22a5edc89fad680f4f16c3800c138ca'))
    placed = read('arguments-proof/placed.bin', 'c87c9590e5ab4cebd4a7110f74eda4a33237fac3843105dab89bc132924ac41c')
    row = extra['initializer']
    link = row['link']
    require(cell['init_size'] == 2364 and cell['init'] == link['start'] and
            c.state(target, c.LIVE)['init'] == hex(INIT) and row['symbol'] == SYMBOL[INIT] and
            int(row['start'], 16) == INIT and link['image_sha256'] == image_sha, 'initializer binding')
    verify.check(target, row)
    fields, code = row['fields'], bytes.fromhex(link['code'])
    offsets = [f['offset'] for f in fields]
    require(len(code) == 2364 and len(fields) == 54 and
            placed == target.read(INIT, 2364) and mask(placed, offsets) ==
            mask(code, offsets) == bytes.fromhex(row['object']), 'initializer bytes')
    for f, before in zip(fields, ref['fields'], strict=True):
        k = f['offset']
        require(f['class'] in refs.SAME and k == before['offset'] and f['kind'] == before['kind'] and
                field_target(INIT, placed, k) == before['destination'] and
                hex(field_target(int(link['start'], 16), code, k, f['delta'])) == f['linked']['operand_target'],
                'initializer field')
    cfa = bytes.fromhex(extra['initializer_cfa'])
    candidate = link['frame']
    expected = frame(target, INIT)
    require(sha(cfa) == candidate['cfa'] and
            cfa in (target.elf.frame(INIT)['cfa'], target.elf.frame(INIT)['cfa'] + bytes(4)) and
            {**candidate, 'cfa': expected['cfa']} == expected, 'initializer unwind')
    return sum(x == y for x, y in zip(code, placed)), len(cfa)-len(target.elf.frame(INIT)['cfa'])


def verify_all(target, inputs_, rows, extra, verbose):
    placed, initial, prior = inputs_
    require(tuple(int(r['start'], 16) for r in rows) == ROOTS, 'wrong roots')
    catalog = extra['helpers']
    distinct(rows)
    outer(target, extra, rows[2])
    competitors(target, rows, extra)
    inbound = direct_inputs(target, extra, rows)
    used, dones, differences, redirects = set(), set(), set(), set()
    cells, expected = [], (87, 87, 75)
    for row in [*rows, extra['outer']] + ([extra['initializer']] if 'initializer' in extra else []):
        for f in row['fields']:
            detail = f['linked']
            slot = detail['operand_target']
            if slot in extra['redirects']:
                redirects.add(slot)
            require(extra['redirects'].get(slot, slot) == detail['to'], 'linked destination')
            if f['class'] == 'cell':
                cells.append(detail['cell'])
    require(redirects == set(extra['redirects']), 'unreferenced redirect')
    require(len(cells) == 45 and all(cell == cells[0] for cell in cells) and
            cells[0]['sha256'] == c.state(target, c.LIVE)['sha256'], 'argument cache')
    if 'initializer' in extra:
        raw, nops = initializer(target, extra, cells[0], rows[0]['link']['image_sha256'])
        if verbose:
            print(f'cache initializer {INIT:#x} <- {cells[0]["init"]}, raw linked {raw}/2364,'
                  f' non-RELA 2148, fields 54/54, LSDA sites 12, extra CFA padding {nops} B')
    else:
        require(cells[0]['init_size'] == 2399, 'plain initializer control')
    for row, addr, count in zip(rows, ROOTS, expected, strict=True):
        a, b = c.check(target, placed, initial, row)
        require(row['symbol'] == SYMBOL[addr] and row['object'] == prior[addr]['object'], 'selector input')
        fields = row['fields']
        require(sum(f['class'] in refs.SAME for f in fields) == count and
                all(f['class'] in (*refs.SAME, 'cell') for f in fields), 'direct class loss')
        for first, now in zip(prior[addr]['fields'], fields, strict=True):
            require(all(first[k] == now[k] for k in ('offset', 'kind', 'to', 'delta', 'class')), 'profile regression')
            if now['class'] == 'code':
                va, dest = target_of(now), int(now['to'], 16)
                used.add(hex(va))
                dones.add((va, dest))
                if not check_helper(target, catalog, va, dest, now['compiled']):
                    differences.add((va, dest))
        children = nested(target, catalog, addr, row)
        used.update(hex(va) for va in children.values())
        dones.update((va, dest) for dest, va in children.items())
        if verbose:
            print(f'{addr:#x} <- {row["link"]["start"]}  raw object {a} linked {b} / {row["bytes"]}'
                  f'  non-RELA {row["bytes"]-4*len(fields)}  fields {count}/{len(fields)}'
                  f'  LSDA sites {row["link"]["frame"]["sites"]}')
            print('  message chain', ' '.join(hex(children[k]) for k in CLEANUP[addr][:3]),
                  'cleanup bytes', CLEANUP[addr][3], 'tree drop + next', *(hex(children[k]) for k in TREE[addr]))
    require(set(catalog) == used and len(used) == 45 and len(dones) == 61 and
            len({d for _, d in dones}) == 60, 'helper identity count')
    if verbose:
        print('driver direct E8 calls', *(hex(k) for k in inbound))
        print('518-byte out-of-line parent', extra['outer']['link']['start'], 'calls', rows[2]['link']['start'],
              'at +0x31, 12/18 fields, 4 LSDA sites')
        print('pair destinations split 23/23, shared 78/79, separate marker at +0x4f7')
        print('alternative losses by target', [sum(f['class'] == 'callees' for f in r['fields'])
                                              for r in extra['alternatives']])
        print('distinct physical helpers', len(catalog), 'target functions', len({d for _, d in dones}),
              'comparisons', len(dones), 'strict frame differences', [(hex(k), hex(v)) for k, v in differences])
        print('linked argument cell', cells[0]['address'], 'initializer bytes', cells[0]['init_size'],
              'target', c.state(target, c.LIVE)['init_size'])
        print(verify.summary(rows))


def controls(target, base, rows, proof):
    def reject(name, mutate):
        r, e = copy.deepcopy((rows, proof))
        mutate(r, e)
        try:
            verify_all(target, base, r, e, False)
        except (ValueError, AssertionError) as failure:
            print('rejected', name, '-', failure)
        else:
            raise ValueError(f'accepted mutation {name}')

    def corrupt(item, offset):
        b = bytearray.fromhex(item['code'])
        b[offset] ^= 1
        item['code'] = b.hex()

    def drop(r, e):
        va = target_of(find(r[0], 0x14b))
        h = e['helpers'][hex(va)]
        ctor = direct(va, bytes.fromhex(h['code']), 66)
        corrupt(e['helpers'][hex(ctor)], 149)

    if 'initializer' in proof:
        reject('initializer operand', lambda r, e: corrupt(e['initializer']['link'], 58))
        reject('initializer CFI', lambda r, e: e.update(initializer_cfa='00'))
    reject('alias selectors', lambda r, e: r[0]['link'].update(start=r[1]['link']['start']))
    reject('separate links', lambda r, e: r[1]['link'].update(image_sha256='0'*64))
    reject('compiler opcode', lambda r, e: corrupt(r[1]['link'], 0))
    reject('relative operand', lambda r, e: corrupt(r[0]['link'], 0x39))
    reject('collapsed Display', lambda r, e: find(r[1], 0x39)['linked'].update(to=find(r[0], 0x39)['linked']['to']))
    reject('wrong exception table', lambda r, e: r[2]['link']['frame'].update(lsda='0'*64))
    reject('constructor cleanup', drop)
    reject('map drop successor', lambda r, e: corrupt(e['helpers'][find(r[1], 0xd5c)['linked']['to']], 98))
    reject('lost parent call', lambda r, e: corrupt(e['outer']['link'], 0x32))
    reject('split cache', lambda r, e: find(r[1], 0x1e)['linked']['cell'].update(address='0x0'))
    reject('false alternate equality', lambda r, e: find(e['alternatives'][0], 0x14b).update({'class': 'code'}))
    reject('wrong node address', lambda r, e: find(r[2], 0x4c7).update(to='0x1696b91'))
    reject('alternate parent edge', lambda r, e: corrupt(e['alternatives'][3]['link'], 0x32))


def portable(rows, proof):
    """Allow different ELF VAs. Every individual image must pass the graph checks."""
    normalized = c.portable([*rows, proof['outer'], proof['initializer']])
    helpers = sorted(json.dumps({k: v for k, v in h.items() if k != 'code'}, sort_keys=True)
                     for h in proof['helpers'].values())
    alternatives = copy.deepcopy(proof['alternatives'])
    for item in alternatives:
        item['frame'] = item.pop('link')['frame']
    return normalized, alternatives, helpers


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument('--link', type=Path)
    parser.add_argument('--save', action='store_true')
    parser.add_argument('--plain', action='store_true')
    args = parser.parse_args()
    require(not args.save or args.link, '--save needs a new link')
    require(not args.plain or args.link and not args.save, 'plain requires an unsaved comparison link')
    target = refs.Target()
    base = inputs(target)
    print('Linux x86-64 node #115', TARGET)
    if args.link:
        rows, proof = collect(args.link, target, args.plain)
    else:
        rows, proof = json.loads(RECORDS.read_bytes()), json.loads(WITNESS.read_bytes())
    require(('initializer' in proof) != args.plain, 'missing joint initializer')
    print('candidate', rows[0]['link']['image_sha256'])
    verify_all(target, base, rows, proof, True)
    controls(target, base, rows, proof)
    if args.save:
        for dest, value in ((RECORDS, rows), (WITNESS, proof)):
            dest.write_text(json.dumps(value, separators=(',', ':'))+'\n')
    elif args.link and not args.plain:
        saved = json.loads(RECORDS.read_bytes()), json.loads(WITNESS.read_bytes())
        verify_all(target, base, *saved, False)
        require(portable(rows, proof) == portable(*saved), 'different portable compiler evidence')
    print('PASS')


if __name__ == '__main__':
    main()
