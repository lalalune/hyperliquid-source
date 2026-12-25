"""Secondary checks against the same redaction. Does not alter the pilot."""
from bisect import bisect_right
from collections import Counter
import csv
import struct
from common import (ALL, CREATE, HERE, MODELS, OBJ, SHORT, canonical, cs, field_map,
                    one, require, u, unpack_frame, zeroed)
from plan import aliases, copies, ptr


def layout(v, table):
    require(v.in_section('.data.rel.ro', table, 40), 'receiver section')
    return list(struct.unpack_from('<QQ', v.image.data, v.image._offset('.data.rel.ro', table)+8))


def methods(v, table):
    return [ptr(v, table+32), ptr(v, table+24)]


def load(v, pc):
    fn = v.starts[bisect_right(v.starts, pc)-1]
    require(pc < v.image.fdes[fn]['end'], ('disjoint instruction', hex(pc)))
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    for address, size, m, arg in decoder.disasm_lite(v.body(fn), fn):
        if address == pc:
            return fn, m, arg, v.image.body(pc, size)
    raise ValueError(('not instruction boundary', hex(pc)))


def callers(v):
    hits, pcs, tables, direct = Counter(), set(), set(), set()
    for name, count in [('slots', 6), ('nested', 29)]:
        with (HERE/(name+'.tsv')).open() as f:
            rows = list(csv.DictReader(f, delimiter='\t'))
        require(len(rows) == count, 'row count')
        for row in rows:
            root = name == 'slots'
            descriptor = row['descriptor' if root else 'table']
            pair = [int(row['constructor' if root else 'create'], 16), int(row['visit'], 16)]
            sites = [0x26e1720, 0x26e16fa] if root else [int(row[k+'_site'], 16) for k in ('create','visit')]
            bases = []
            if descriptor != '-':
                table = int(descriptor, 16)
                tables.add(table)
                require(methods(v, table) == pair, 'RELATIVE method pointers')
            for p, pc, k in zip(pair, sites, (32, 24)):
                pcs.add(pc)
                f, op, arg, b = load(v, pc)
                require(op == 'call', hex(pc))
                if descriptor == '-':
                    field = field_map(b, pc)[2]
                    require(b[:2] == bytes.fromhex('ff15') and ptr(v, field[0]) == p, hex(pc))
                    direct.add(pc)
                else:
                    require(arg.startswith('qword ptr [') and arg.endswith(' + '+hex(k)+']'), hex(pc))
                    bases.append((f, arg.split(' + ')[0]))
                if p in ALL:
                    require((p in CREATE) == (k == 32), 'visit/create classification')
                    if descriptor != '-':
                        expected = (OBJ['traits'][MODELS[p]]['layout'] if p not in SHORT else
                                    [32 if MODELS[p].startswith('maps') else 24, 8])
                        require(layout(v, table) == expected, ('layout', hex(p)))
                    hits[hex(p)] += 1
            if bases:
                require(bases[0] == bases[1], 'shared method base')
    require(set(hits) == set(map(hex, ALL)), 'coverage')
    return dict(rows=35, stages=hits, call_sites=len(pcs), direct_got=len(direct),
                descriptors=len(tables))


def disjoint(v):
    instructions = {}
    sequence = [
        # Four independent layout measurements.
        (0x55e9f27, 'cmp r12, qword ptr [rsi + 0x3ad0]'),
        (0x55e9f44, 'mov r13, qword ptr [rsi + 0x3ac8]'), (0x55e9f4b, 'shl r12, 9'),
        (0x2c5372b, 'cmp r13, qword ptr [r14 + 0x3ae8]'),
        (0x2c53738, 'lea rdi, [r13*8]'), (0x2c53740, 'add rdi, r13'),
        (0x2c53743, 'shl rdi, 5'), (0x2c53747, 'add rdi, qword ptr [r14 + 0x3ae0]'),
        (0x2ac4820, 'mov rdi, qword ptr [rdi + 0x7c8]'),
        (0x2ac4846, 'lea r15, [rdi + 0x510]'), (0x2ac4850, 'call 0x230f810'),
        (0x2ac485a, 'mov rax, qword ptr [rbx + 0x7c0]'), (0x2ac486d, 'imul rsi, rax, 0x510'),
        (0x2c53701, 'lea rsi, [r14 + 0x4038]'), (0x2c5370b, 'call 0x3ce6d20'),
        (0x3ce6db0, 'lea rax, [rcx + rcx*4]'), (0x3ce6db4, 'shl rax, 4'),
        (0x430a16a, 'lea rcx, [rdi + 0x30]'), (0x430a17f, 'lea rcx, [rdi + 0x38]'),
        (0x430a194, 'lea rcx, [rdi + 0x40]'), (0x430a104, 'mov edi, 0x60'),
        # 4-byte name and nested newtype decoder. Staking result slots and optional word.
        (0x3732603, 'mov ecx, 4'), (0x31d003c, 'mov qword ptr [rsp + 0x240], rax'),
        (0x31d009c, 'mov qword ptr [rsp + 0x248], rax'), (0x22a0fd8, 'add rdi, 8'),
        (0x46f4590, 'lea r14, [rdi + 8]'), (0x46f3d43, 'movq xmm0, qword ptr [rsp + 8]'),
    ]
    for pc, offset in [(0x269a1d6,0x7c0), (0x269a2bf,0x3ac0), (0x269a2ce,0x3ad8),
                       (0x269a337,0x3f08), (0x269a355,0x4200), (0x269a391,0x4288),
                       (0x269a3a0,0x4294), (0x269a4cc,0x4038), (0x269a553,0x42a0)]:
        sequence.append((pc, f'lea rax, [r15 + {hex(offset)}]'))
    for pc, expected in sequence:
        fn, op, arg, b = load(v, pc)
        require(op+' '+arg == expected, ('layout', hex(pc), arg))
        instructions[hex(pc)] = [hex(fn), expected]
    arms = {}
    for slot, pc in [(9,0x2fd8436),(13,0x2fd8bf4),(17,0x2fd897d),(24,0x2fd85c8),
                     (36,0x2fd7d86),(37,0x2fd7b29)]:
        arm = 0x655820 + struct.unpack('<i', v.rodata(0x655820+4*slot,4))[0]
        require(arm == pc and load(v, arm)[0] == 0x2fd7260, 'exchange map arm')
        arms[str(slot)] = hex(pc)
    edges = [
        (0x2fd8459, 0x31cf310), (0x31d0025, 0x64e2580), (0x31d0085, 0x64e2580),
        (0x2fda20a, 0x64e2580), (0x2fda28e, 0x64e2580),
        (0x2fd7dac, 0x3302c50), (0x3302d85, 0x3732520), (0x3732617, 0x2f48380),
        (0x373263b, 0x3127230), (0x2f48496, 0x64dfeb0), (0x2fda1ad, 0x64dfeb0),
        (0x2fda091, 0x46f3cb0), (0x46f3d39, 0x64e2228),
    ]
    for pc, target in edges:
        fn, op, _, b = load(v, pc)
        require(op == 'call' and field_map(b, pc)[len(b)-4][0] == target, ('edge',hex(pc)))
        instructions[hex(pc)] = [hex(fn), op, hex(target)]
    for pc, text in [(0x3732610,b'Spot'), (0x46f3dd9,b'invalid Duration'),
                     (0x31d1429,b'active_epoch'), (0x31d1478,b'cur_epoch')]:
        fn, op, _, b = load(v, pc)
        target = field_map(b, pc)[3][0]
        require(op == 'lea' and v.rodata(target,len(text)) == text, ('name',hex(pc)))
        instructions[hex(pc)] = [hex(fn), op, hex(target), text.decode()]
    require([ptr(v,k) for k in (0x64dfeb0,0x64e2580,0x64e2228)] ==
            [0x14b7aa0,0x348e980,0x3423120], 'primitive helper identity')
    return dict(arms=arms, instructions=instructions)


def census(v):
    groups, summaries = {}, {}

    def save(tag, m):
        hit = copies(v, m)
        groups[tag] = hit
        unwind = Counter(u.cause(unpack_frame(m['frame']), v.image.frame(x)) for x in hit)
        require(set(unwind) <= {'equal', 'padding'}, ('callee CFI',tag,unwind))
        summaries[tag] = dict(length=len(m['code'])//2, fields=len(m['relocations']),
                              complete_shapes=list(map(hex, hit)), unwind=unwind)

    for category in ('writers','constructors'):
        for name, model in OBJ[category].items():
            if name != 'record':
                save(name, model)
    for t, cases in OBJ['containers'].items():
        for version, item in cases.items():
            if len(item['method']['code']) > 10:
                save(t+'/'+version, item['method'])
            if 'callee' in item:
                save(t+'/'+version+'/dispatch', item['callee'])
        chosen = 'pair' if t.startswith('maps') else 'forced'
        groups[t] = groups[t+'/'+chosen+'/dispatch']
        require(groups[t] == groups[t+'/plain'], 'plain visitor differs')
        if chosen == 'forced':
            require(not groups[t+'/pair'] and not groups[t+'/pair/dispatch'] and
                    summaries[t+'/pair']['length'] == 19, 'ABI control')
    require(not any(groups[x] for x in ('rlib','local','time','text','maps/wider')), 'negative models')
    require(len(groups['thin']) == 5 and len(groups['wide']) == 2 and len(groups['real']) == 1,
            'callee multiplicity')
    require(groups['index'] == groups['signed'] == groups['wide'] == groups['nonzero'] and
            sorted(OBJ['writers']['wide']['symbols']) == ['index','signed','wide'], 'compiler aliases')
    return groups, summaries


def containers(v, groups, plan):
    structural = {}
    for a in SHORT:
        key = MODELS[a]
        match = {}
        for p in groups[key]:
            tables = [t for t in v.refs(p).values() if v.in_section('.data.rel.ro',t)]
            reasons = []
            item = tables[0]
            if key == 'maps/reserve':
                key_t, value, count = tables
                require([layout(v,t) for t in tables] == [[8,8],[72,8],[8,8]], 'map strides')
                create, visit = methods(v, value)
                children = [t for t in v.refs(visit).values() if v.in_section('.data.rel.ro',t)]
                if [layout(v,t) for t in children] != [[8,8],[8,8],[8,8],[48,8]]:
                    reasons.append('value is not four expected fields')
                elif methods(v, key_t) != methods(v, children[0]):
                    reasons.append('map key and first value field differ')
                else:
                    require((create,visit) == (0x430a100,0x430a160) and children[0] == 0x6484e70,
                            'four-child constructor and visitor')
            else:
                width = {'lists/root_6':512,'lists/root_1':1296,'small/root_0':288}[key]
                require(layout(v,item) == [width,8], 'list stride')
                if key == 'small/root_0':
                    require(len(tables) == 1 and v.refs(p)[396] == aliases(v)['Index'][0] and
                            v.refs(p)[427] == aliases(v)['Index'][1], 'direct list length pair')
                    child = v.refs(methods(v,item)[1])[111]
                    require(methods(v,child) == methods(v,0x6484e70), 'common Spot field')
                    if p == v.refs(0x5967d80)[1]:
                        reasons.append('has disjoint five-byte caller at 0x5967d80')
            match[p] = dict(tables=list(map(hex,tables)), against=reasons)
        choice = one((p for p,e in match.items() if not e['against']), 'independent structural candidates')
        require(plan[a] == choice, 'pilot vs structural selection')
        structural[hex(a)] = {hex(k): r for k,r in match.items()}
    return structural


def primitive(v, groups, plan):
    pairs = aliases(v)
    peers = {}
    ff25 = copies(v, OBJ['traits']['Wide']['create'])
    require(len(ff25) == 108, 'disjoint GOT jumps')
    for tag, table in [('Wide',0x6477728), ('Index',0x6467960), ('Real',0x646a228),
                       ('Nonzero',0x6484d80), ('other-a',0x6475b88), ('other-b',0x6451988)]:
        jumps = methods(v, table)
        require(layout(v,table) == [8,8] and all(p in ff25 for p in jumps), 'primitive methods')
        slots = [v.refs(p)[2] for p in jumps]
        targets = [ptr(v,k) for k in slots]
        require(slots == pairs[tag] and targets[0] in groups['thin'] and
                targets[1] in groups['real' if tag=='Real' else 'wide'], 'paired receiver')
        peers[tag] = dict(descriptor=hex(table), methods=list(map(hex,jumps)),
                          slots=list(map(hex,slots)), targets=list(map(hex,targets)))
    require(v.rodata(0x459280,8) == struct.pack('<Q',1) and v.rodata(0x459348,8) == bytes(8),
            'option tag alternatives')
    require(methods(v,0x644b488) == [ptr(v,k) for k in pairs['Real']] and
            methods(v,0x644b500) == methods(v,0x644b5f0) == [ptr(v,k) for k in pairs['Wide']] and
            methods(v,0x644b500) == [ptr(v,k) for k in pairs['Index']], 'merged primitive pointers')
    require(v.refs(0x3713f30)[39] == 0x6468e90 and v.refs(0x15b4950)[15] == 0x6400110 and
            v.refs(0x3d2a000)[39] == 0x64793a8 and v.refs(0x3d2a000)[123] == 0x6479448,
            'descriptor materialization')
    for p, t in [(0x22a1cc0,0x6400110),(0x4d3f5c0,0x6400110),
                 (0x22a1400,0x6484e70),(0x4d3ed00,0x6484e70)]:
        offsets = list(v.refs(0x22a0fa0))
        require(zeroed(v.body(p),offsets) == zeroed(v.body(0x22a0fa0),offsets) and
                [ptr(v,v.refs(p)[k]) for k in (85,114)] == methods(v,t) and
                all(v.refs(p)[k] == v.refs(0x22a0fa0)[k] for k in offsets[2:]), 'option isomorph')
    common = pairs['Nonzero'][0]
    family = {}
    for table in [0x64514d8,0x648dda8,0x6477de0,0x64776d8,0x6451618,0x646f210,
                  0x64886b0,0x64518e8,0x6473e98,0x648cbb0,0x648e620]:
        c, w = methods(v,table)
        require(c in ff25 and v.refs(c)[2] == common, 'broad constructor family')
        family[hex(table)] = [layout(v,table),hex(c),hex(w)]
    for p in [0x26e6c90,0x5829540]:
        require(ptr(v,v.refs(p)[61]) == 0x141b3b0 and v.refs(p)[91] == pairs['Nonzero'][1],
                'incoming NonZero-like pair')
    for p in (0x14ce9f0,0x150d9e0,0x15433d0,0x44e7ed0):
        require(p in ff25 and v.refs(p)[2] == plan[0x41f8050], 'fixed 20 siblings')
    require(v.refs(0x156f3a0)[2] == plan[0x3d5e950], 'packed timestamp sibling')
    # Additional sibling compatibility, without counting any callee.
    for p, role in [(0x141b3c0,'nonzero'),(0x141b650,'byte'),(0x141b7c0,'digest'),
                    (0x141b9b0,'fixed20'),(0x4305850,'cached'),(0x430b920,'empty')]:
        require(p in groups[role], ('companion visit',role))
    require(len(v.body(0x141b610)) == 35 and v.refs(0x141b610) == {24:0x141a8c0}, 'string dissent')
    for a in set(ALL)-set(SHORT):
        k = plan[a]
        role = 'thin' if a in CREATE else OBJ['traits'][MODELS[a]]['visit']['relocations'][0][2]
        require(v.in_section('.got',k,8) and ptr(v,k) in groups[role], ('endpoint role',hex(a)))
    return dict(peers=peers, common=hex(common), witnesses=family, disjoint_jumps=len(ff25))


def audit(v, pilot):
    plan = {int(k,16): int(r['destination'],16) for k,r in pilot['predictions'].items()}
    groups, stats = census(v)
    out = dict(receivers=callers(v), layout_and_decoders=disjoint(v), candidates=stats,
               primitive=primitive(v,groups,plan), containers=containers(v,groups,plan))
    return canonical(out)
