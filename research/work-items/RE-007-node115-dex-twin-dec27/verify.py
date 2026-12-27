#!/usr/bin/env python3
"""RE-007 #3920. Static vote-step link experiment. No repository code imported."""
import argparse
import bisect
import json
import re
import struct
from collections import Counter, defaultdict
from functools import cache
from hashlib import sha256
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
A, B, C, N = 0x2beecd0, 0x54cae80, 0x54ca6b0, 1990
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TEXT, END, HDR = 0x1419300, 0x63f0a00, 0xb9ea40
PLT = 0x63f0a50
# Each manifest binds original Rust inputs, the compiler slice and object metadata.
INPUT = {
    'step': ('RE-009-i3923-abci-dec24-vote-step', 'd3af8399e17127b55726973f787bb5e39e2413ee76ee56955faa25481f87e94c'),
    'rec': ('RE-009-i3923-abci-dec25-vote-step-recording', 'c8eb656b935e9d46849165f814a2d92c19ad976d7f13ee1ff1480456ba2d20a1'),
    'dep': ('RE-010-node115-deposit-vote-entry', '256462635f627f397ec9093d57b6cab578e1146dd38bd9cf5659f22447e23200'),
    'own': ('RE-010-i3924-ad23-l1vote', 'dddd48b61661e5114e0a58fc3af98c50db08e6c69d1ec800f124e5752498a788'),
    'loop': ('RE-010-i3919-exchange-tracker-loop', '73afda28421a8f0b67a88ee1de44d3ec1923660a1bd59aab8a3d82d9e787b5d5'),
    'closure': ('RE-009-i3923-abci-dec25-vote-collector', '97098bb97485238c142affba46bfb0c0c16bf1c78deeb5a3b8e010a54c336149'),
    'iter': ('RE-001-node115-foundation-vec-drop-variants', '5d6dc6e1906e0095ac88ea0a7019461add14931663a90bca73153134e615140d'),
}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def only(items, why):
    items = list(items)
    check(len(items) == 1, f'{why}: {items}')
    return items[0]


def sha(b):
    return sha256(b).hexdigest()


def i32(b, off):
    return struct.unpack_from('<i', b, off)[0]


def disp(n):
    return struct.pack('<i', n)


def load(items, key):
    folder, pin = INPUT[key]
    base = items / folder
    manifest = (base / 'MANIFEST.sha256').read_bytes()
    check(sha(manifest) == pin, folder)
    meta = dict(dep='census', loop='census', iter='bodies').get(key, 'records') + '.json'
    obj = 'rebuilt.hex' if key == 'own' else 'bodies.bin'
    saved = {}
    for line in manifest.decode().splitlines():
        digest, path = line.split(maxsplit=1)
        if path in (meta, obj) or (not path.startswith('../') and path.endswith(('.rs', '.toml', '.lock'))):
            saved[path] = (base / path).read_bytes()
            check(sha(saved[path]) == digest, path)
    docs = json.loads(saved[meta])
    if key == 'iter':
        row = only((x for x in docs['bodies'] if (x['kind'], x['element_size'], x['field_offset']) ==
                    ('into_iter', 176, 0)), 'IntoIter object')
        start, n, digest = row['offset'], row['length'], row['body_sha256']
    else:
        check(docs['node_sha256' if key == 'dep' else 'target_sha256'] == NODE, key)
        row = docs['records'][dict(own=1, dep=1, closure=2).get(key, 0)]
        start, n, digest = row['source_offset'], row['end']-row['start'], row['source_body_sha256']
    data = bytes.fromhex(saved[obj].decode()) if key == 'own' else saved[obj]
    src = data[start:start+n]
    check(sha(src) == digest, key + ' compiler source')
    rel = row.get('object_relocations', row['relocations'])
    # Deliberately discard all observed links, parent records and target hex.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    sites = {i.address+i.size-4: i for i in md.disasm(src, 0)}
    fields = {}
    for x in rel:
        p = x['offset']
        check(p >= max(fields, default=-4) + 4 and x['width'] == 4 and src[p:p+4] == bytes(4), key)
        i = sites[p]
        if x['kind'] == 4:
            check(i.mnemonic == 'call' and i.imm_size == 4 and i.bytes[0] == 0xe8, 'PLT32')
        else:
            allowed = {2: ('lea',), 9: ('call', 'mov', 'jmp')}
            check(i.mnemonic in allowed[x['kind']] and i.disp_size == 4 and 'rip' in i.op_str, 'RIP')
        fields[p] = (x['kind'], x['addend'], x.get('symbol', ''))
    return src, fields, row.get('arms'), row.get('lsda')


def index(image):
    check(image[:6] == b'\x7fELF\x02\x01' and image[18:20] == b'>\0', 'ELF64 LE x86-64')
    check(image[HDR:HDR+4] == b'\x01\x1b\x03\x3b' and i32(image, HDR+8) == 135313, 'hdr')
    fdes = {}
    end = TEXT
    for key, val in struct.iter_unpack('<ii', image[HDR+12:0xca6ed4]):
        s, f = HDR + key, HDR + val
        size = i32(image, f + 12)
        check(0xca6ed8 <= f < 0x1418254 and s == f + 8 + i32(image, f+8), 'FDE PC')
        check(end <= s < s + size <= END, 'FDE extent')
        fdes[s] = (size, f)
        end = s + size
    check(all(fdes[x][0] == N for x in (A, B, C)), 'step extents')
    return fdes


def predict(parts, fdes, objs, log):
    # No whole image or held-out function available here. All executable
    # offsets below are ELF VAs. The two text fragments have a 1990-byte hole.
    ro, before, after = parts
    length = {s: n for s, (n, _) in fdes.items()}
    starts = list(length)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    @cache
    def body(s):
        n = length[s]
        check(s+n <= A or s >= A+N, 'held-out read')
        buf, base = (before, TEXT) if s < A else (after, A+N)
        return buf[s-base:s-base+n]

    @cache
    def ins(s):
        code = body(s)
        decoded = list(md.disasm_lite(code, s))
        seq = {pc-s: (op, arg) for pc, _, op, arg in decoded}
        check(seq and sum(size for _, size, _, _ in decoded) == len(code), 'decode '+hex(s))
        return seq

    @cache
    def calls(s):
        return {p: int(arg, 16) for p, (op, arg) in ins(s).items()
                if op == 'call' and arg.startswith('0x') and int(arg, 16) in length}

    def ref(s, p):
        return s + p + 4 + i32(body(s), p)

    def witness(key, s):
        # Identify a disjoint witness by an object and its typed external edges.
        # These observed operands are evidence only for OTHER functions.
        src, fields, _, _ = objs[key]
        if length[s] != len(src):
            return False
        last, seen = 0, {}
        for p, (kind, addend, sym) in fields.items():
            if body(s)[last:p] != src[last:p]:
                return False
            dst = ref(s, p)
            if kind == 4 and dst not in length and dst != PLT:
                return False
            if kind == 9 and not 0x64df458 <= dst < 0x64ee158:
                return False
            if kind == 2 and not 0x430400 <= dst < 0xb9ea40:
                return False
            if sym and seen.setdefault(sym, dst-4-addend) != dst-4-addend:
                return False
            last = p+4
        return body(s)[last:] == src[last:]

    def pool(key):
        return {s for s in starts if s != A and witness(key, s)}

    def fmt(xs):
        return ','.join(map(hex, sorted(xs))) or '-'

    src, fields, arms, _ = objs['step']
    check(len(src) == N and len(fields) == 26 and witness('step', B) and witness('rec', C), 'peers')
    check(objs['rec'][1].keys() == fields.keys(), 'peer positions')
    handlers, deposits, loops, drops = map(pool, ('own', 'dep', 'loop', 'iter'))
    closure = only(pool('closure'), 'compiler closure')
    ready, collect = (calls(closure)[k] for k in (0x74, 0xb0))
    log(f'Object candidates  owned={fmt(handlers)} deposit={fmt(deposits)} loop={fmt(loops)}')
    log(f'IntoIter={fmt(drops)} closure={hex(closure)} calls={hex(ready)},{hex(collect)}')

    # Enumerate potential E8 references in both fragments. Accept only actual
    # instruction starts in fully decoded caller FDEs.
    wanted = {A, ready, collect} | handlers | deposits
    incoming = defaultdict(set)
    for base, buf in ((TEXT, before), (A+N, after)):
        for m in re.finditer(b'\xe8', buf):
            i = m.start()
            if i+5 > len(buf):
                continue
            pc = base+i
            dst = pc+5+i32(buf, i+1)
            if dst in wanted:
                s = starts[bisect.bisect_right(starts, pc)-1]
                if pc+5 <= s+length[s] and calls(s).get(pc-s) == dst:
                    incoming[dst].add(s)

    outer = only((s for s in incoming[A] if list(calls(s).values()).count(A) == 4), 'four-step parent')
    setter = only((s for s in incoming[A] & set(calls(outer).values())
                   if list(calls(s).values()).count(A) == 1), 'single-step setter')
    check(calls(setter)[0xcf] == A and '0x4058' in ins(setter)[0xe6][1], 'state L1 map')
    # Only one lower-layout handler applies through this same four-step parent.
    def via(s):
        return list(calls(calls(s)[0x5ac]).values()).count(outer) == 2

    own = only(filter(via, handlers), 'apply cycle')
    wrapper = only(incoming[own], 'owned wrapper')
    dispatch, deposit = only(((s, t) for t in deposits for s in incoming[t]
                              if wrapper in calls(s).values()), 'shared dispatch')
    check(calls(wrapper)[0x389] == own, 'dispatch to owned vote')
    credit = calls(deposit)[0x202]
    batch = only((s for s in calls(dispatch).values() if length[s] == 903), 'vote batch')
    check(calls(batch)[0x290] == credit, 'credit agreement')
    clone, apply, drop = (calls(own)[p] for p in (0x135, 0x5ac, 0x628))
    check(calls(own)[0x50b] == clone and calls(own)[0x658] == drop, 'paired owned paths')
    check('5apply' in objs['own'][1][0x5ad][2], 'compiled apply')
    log(f'Parent={outer:#x} setter={setter:#x} dispatch={dispatch:#x} wrapper={wrapper:#x} owned={own:#x}')
    log(f'Credit {deposit:#x}+202 and {batch:#x}+290 -> {credit:#x}')
    log(f'Owned +135/+50b -> {clone:#x}, +5ac -> {apply:#x} -> parent twice, +628/+658 -> {drop:#x}')


    # Distinguish the two compiler-identical loops through the tracker object
    # passed on a different arm of the same dispatch, down to the height call.
    chosen = {}
    evidence = {}

    def bind(offsets, dst, why):
        for p in offsets:
            check(p in fields and p not in chosen, 'unaccounted or duplicate field')
            chosen[p], evidence[p] = dst, why

    bind([0x18c], credit, f'{deposit:#x}+202 = {batch:#x}+290 (credit)')
    bind([0x577], clone, f'{own:#x}+135,+50b (clone)')
    bind([0x66b], apply, f'{own:#x}+5ac (apply) calls {outer:#x} twice')
    bind([0x6fb, 0x77f], drop, f'{own:#x}+628,+658 (owned drop)')
    for p in (0x1d9, 0x1f9):
        check(src[p-23:p-20] == bytes.fromhex('488dbd'), 'state tracker LEA')
        offset = i32(src, p-20)
        entry = only((s for s in calls(dispatch).values() if length[s] == 526 and
                      ins(s)[0x111] == ('lea', f'rsi, [rdx + {offset:#x}]')), 'tracker entry')
        process = calls(entry)[0x183]
        path = (ins(process)[k] for k in (0x1c, 0x6d, 0x450))
        check(list(path) == [('mov', 'rbx, rsi'), ('mov', 'qword ptr [rsp + 0x10], rbx'),
                             ('mov', 'rdi, qword ptr [rsp + 0x10]')], 'tracker argument')
        height = calls(process)[0x45b]
        loop = only((s for s in loops if calls(s)[0xd4] == height), 'height join')
        route = f'state+{offset:#x} {entry:#x}+183 -> {process:#x}+45b -> {height:#x} <- {loop:#x}+d4'
        bind([p], loop, route)
        log(route)

    # The closure is outlined on the peer, inlined twice on the central path.
    pair = calls(setter)[0x1d7]
    nxt, reserve = (calls(pair)[k] for k in (0x4d, 0x316))
    check(calls(pair)[0x1f0] == nxt, 'pair iterator')
    common = incoming[ready] & incoming[collect]

    def votes(s):
        out = list(calls(s).values())
        return [out.count(x) for x in (nxt, ready, collect, reserve)] == [3, 2, 2, 1]

    vec = only(filter(votes, common), 'vote collector')
    ops = list(ins(vec).values())
    for off in (0x70, 0x74, 0x78, 0x7c):
        check(sum(op == 'cmp' and f'+ {off:#x}]' in arg for op, arg in ops) == 2, 'vote predicate')
    check(sum(op == 'mov' and '+ 0x7c], 1' in arg for op, arg in ops) == 2 and
          ops.count(('mov', 'edx, 0xb0')) == 2, 'done and element size')
    log(f'Readiness pair callers={fmt(common)}. Pair collector={pair:#x} next={nxt:#x} reserve={reserve:#x}')
    bind([0x335], vec, f'{pair:#x} next x3/reserve x1 plus {closure:#x} readiness pair x2')

    # The size-176 iterator calls a separate monomorphization of the action
    # destructor. Compare its six branches and intersect the nested direct calls.
    def nested(s):
        if length[s] != length[drop] or ins(s).get(0x4d, ('',))[0] != 'jmp':
            return None
        t = ref(s, 0x2a)
        arms6 = [t + i32(ro, t+4*i) - s for i in range(6)]
        if arms6 != [0x37, 0x4c, 0x37, 0x37, 0x37, 0x4d]:
            return None
        check(body(s)[:0x2a] == body(drop)[:0x2a] and ref(s, 0x48) == ref(drop, 0x48), 'drop shape')
        return Counter(calls(ref(s, 0x4e)).values())

    def repeats(counts):
        return {x for x, n in counts.items() if n == 2}

    direct = nested(drop)
    peer_glue = calls(ref(B, 0x734))[0x40]
    required = len(repeats(nested(ref(B, 0x6fb))) & repeats(nested(peer_glue)))
    check(required == 2, 'peer nested call pairs')
    valid = []
    for s in sorted(drops):
        glue = calls(s)[0x40]
        check(calls(s)[0x8f] == glue, 'iterator unwind drop')
        children = nested(glue)
        overlap = repeats(direct) & repeats(children or {})
        log(f'Iterator {s:#x} element={glue:#x} six-arm={children is not None} shared pairs={fmt(overlap)}')
        if len(overlap) == required:
            valid.append(s)
    iterator = only(valid, 'iterator family')
    bind([0x734, 0x789], iterator, f'IntoIter stride 176, six-way element drop, nested calls shared with {drop:#x}')

    # A further caller of the central parent also uses the clone. Its only
    # same-size error destructor must appear twice in the parent.
    companion = 0x2bf00f0
    check(calls(companion)[0x438] == outer and calls(companion)[0x7b4] == clone, 'companion')
    err = only((s for s in calls(companion).values() if length[s] == length[ref(B, 0x6ee)]
                and list(calls(outer).values()).count(s) == 2), 'error destructor')
    bind([0x6ee], err, f'{companion:#x} and two calls from {outer:#x} (peer error extent)')
    log(f'Error drop={err:#x} external sites={fmt(p for p, t in calls(outer).items() if t == err)}')

    # Locate the unique aligned pair of tables by compiler arm offsets alone.
    # The second table uses its own base, 16 bytes past the section symbol.
    check(len(arms) == 11 and arms == objs['rec'][2], 'object arms')
    table = only((t for t in range(0x430400, 0xb9ea40-43, 4)
                  if t+i32(ro, t) == A+arms[0] and
                  all(t+16*(j >= 4)+i32(ro, t+4*j) == A+k for j, k in enumerate(arms))), 'tables')
    for p, (kind, addend, _) in fields.items():
        if kind == 2:
            bind([p], table+4+addend, 'unique 4+7 arms from .rodata.vote_step')
        elif p not in chosen:
            check(ref(B, p) == ref(C, p) and (kind, addend) == objs['rec'][1][p][:2], 'peer disagreement')
            bind([p], ref(B, p), 'timed and recording peers agree')
    check(set(chosen) == set(fields), 'coverage')
    log(f'Jump tables={table:#x},{table+16:#x} all eleven arms exact')
    return chosen, evidence, {p: ref(B, p) for p in fields}, drops



def assemble(src, fields, chosen):
    out = bytearray(src)
    records = []
    for p, (kind, addend, sym) in fields.items():
        dst = chosen[p]                     # actual CPU destination, or GOT slot
        symbol = dst - (addend + 4)         # second table is section base +16
        val = symbol + addend - (A + p)
        encoded = disp(val)
        out[p:p+4] = encoded
        records.append(dict(offset=hex(p), kind=kind, addend=addend, symbol=sym,
                            original=src[p:p+4].hex(), assigned=val, assigned_le=encoded.hex(),
                            S=hex(symbol), destination=hex(dst)))
    return bytes(out), records


def counterfactuals(parts, fdes, objs, chosen, drops, log):
    # Synthetic changes to *disjoint* calls. Same hole, no writes to the input.
    def reroute(changes):
        edited = bytearray(parts[1])
        for pc, dst in changes.items():
            check(edited[pc-TEXT] == 0xe8 and dst in fdes, 'control edge')
            struct.pack_into('<i', edited, pc-TEXT+1, dst-pc-5)
        return predict((parts[0], bytes(edited), parts[2]), fdes, objs, lambda _: None)[0]

    def call(pc):
        return pc+5+i32(parts[1], pc-TEXT+1)

    x, y = chosen[0x1d9]+0xd4, chosen[0x1f9]+0xd4
    swapped = reroute({x: call(y), y: call(x)})
    check(swapped == {**chosen, 0x1d9: chosen[0x1f9], 0x1f9: chosen[0x1d9]}, 'dependency test')
    log('External +d4 height edges exchanged in memory. Only +1d9 and +1f9 predictions exchanged.')
    t = only((s for s in drops if s != chosen[0x734] and s < A), 'lower decoy')
    element = call(chosen[0x734]+0x40)
    try:
        reroute({t+0x40: element, t+0x8f: element})
    except ValueError as exc:
        check(str(exc).startswith('iterator family: '), 'unexpected rejection')
        log(f'Added a second qualifying iterator at {t:#x} in memory. Ambiguity rejected.')
    else:
        raise ValueError('ambiguous iterator accepted')


def dynamic(image, chosen, fields, fdes):
    slots = {}
    for first, end in ((0x6be8, 0x16a8b0), (0x16a8b0, 0x16c2c0)):
        for addr, info, value in struct.iter_unpack('<QQq', image[first:end]):
            typ, idx = info & 0xffffffff, info >> 32
            if typ == 8:
                slots[addr] = value
            elif typ in (6, 7):
                name = 0x3af0 + i32(image, 0x340+idx*24)
                slots[addr] = image[name:image.index(0, name)].decode()
    check(image[PLT-4096:PLT-4094] == b'\xff\x25', 'PLT stub')
    check(slots[PLT+6+i32(image, PLT-4094)] == '_Unwind_Resume', 'PLT import')
    for p, (kind, _, sym) in fields.items():
        if kind == 9:
            check(slots[chosen[p]] in fdes or slots[chosen[p]] == sym == 'memcpy', 'GOT')
        if kind == 4:
            check(chosen[p] in fdes or (chosen[p] == PLT and sym == '_Unwind_Resume'), 'call')
    return slots


def run(root, log):
    items = root / 'research/work-items'
    image = (root / 'artifacts/node/115/hl-node').read_bytes()
    check(sha(image) == NODE, 'wrong node')
    fdes = index(image)
    log(f'RE-007 #3920 Linux x86-64 node #115 sha256={NODE}')
    log(f'ELF VA [{A:#x},{A+N:#x}) file={A-4096:#x} FDEs={len(fdes)}')
    objs = {key: load(items, key) for key in INPUT}
    src, fields, _, lsda = objs['step']
    log(f'Unlinked vote_step sha256={sha(src)} length={len(src)}')
    parts = (image[:HDR], image[TEXT-4096:A-4096], image[A+N-4096:END-4096])
    chosen, why, peer, drops = predict(parts, fdes, objs, log)
    placed, rows = assemble(src, fields, chosen)
    counterfactuals(parts, fdes, objs, chosen, drops, log)
    slots = dynamic(image, chosen, fields, fdes)
    _, f = fdes[A]
    addr = f+17+i32(image, f+17)
    check(image[f+16] == 4 and 0x16c2c0 <= addr < 0x4303f4 and
          image[addr:addr+len(lsda)//2].hex() == lsda, 'exception table')
    log(f'FDE={f:#x} LSDA={addr:#x} compiler bytes={len(lsda)//2} exact')

    # Only now open the held-out body and the earlier measured baseline.
    target = image[A-4096:A+N-4096]
    check(placed == target, 'raw mismatch ' + str([hex(i) for i in range(N) if placed[i] != target[i]]))
    prior = items / 'RE-001-node115-exact-copy-registration'
    old = only((x for x in json.loads((prior/'differing.json').read_bytes())['records']
                if x['start'] == A), 'prior copy')
    offset = old['source_offset']
    baseline = (prior/'placed-differing.bin').read_bytes()[offset:offset+N]
    check(sha(baseline) == old['source_body_sha256'] and old['twin_start'] == B, 'baseline')
    delta = [p for p in fields if peer[p] != chosen[p]]
    disputed = [p for p in delta if fields[p][0] == 4 and p != 0x6ee]
    check(len(delta) == 13 and len(disputed) == 10 and len({chosen[p] for p in disputed}) == 8 and
          old['differing_fields'] == [[p, peer[p], chosen[p]] for p in disputed], 'prior observations')
    check(old['filled_fields'] == [p for p in fields if p not in delta], 'prior fill')
    for p, row in zip(fields, rows, strict=True):
        base = B if p in delta else A
        check(base+p+4+i32(baseline, p) == peer[p], 'prior field')
        cpu = A+p+4+i32(target, p)
        check(cpu == chosen[p] and row['assigned_le'] == target[p:p+4].hex(), 'field')
        row.update(derivation=why[p], peer=hex(peer[p]), prior_le=baseline[p:p+4].hex(),
                   checks=['signed-rel32', 'exact-4B', 'wrong-choice-rejected'])
        if row['kind'] == 9:
            x = slots[cpu]
            row['got_rela'] = hex(x) if isinstance(x, int) else x
        # For shared operands redirect to another real reference of that kind.
        wrong = peer[p] if p in delta else next(chosen[q] for q in fields if
                                               fields[q][0] == fields[p][0] and chosen[q] != cpu)
        bad, _ = assemble(src, fields, {**chosen, p: wrong})
        check(bad != target and bad[p:p+4] != target[p:p+4], 'undetected wrong field')
        row['rejected'] = hex(wrong)
        row['rejected_le'] = bad[p:p+4].hex()
        if p in disputed:
            log(f'+{p:03x} {cpu:#x} {row["assigned_le"]} rejected peer {wrong:#x} {row["rejected_le"]}')

    def equal(code):
        return sum(x == y for x, y in zip(code, target, strict=True))

    check(equal(baseline) == old['raw_equal_bytes'] == 1944, 'prior negative')
    log(f'Raw equal /{N} compiler={equal(src)} prior={equal(baseline)} placed={equal(placed)}')
    log(f'Prior sha256={sha(baseline)} placed sha256={sha(placed)}')
    log('Wrong choice rejected at 26/26 fields including all 10 disputed calls')
    alternatives = {'all peer': peer,
                    'swapped trackers': {0x1d9: chosen[0x1f9], 0x1f9: chosen[0x1d9]},
                    'second table at first': {0x42b: chosen[0x37]}}
    for t in sorted(drops - {chosen[0x734]}):
        alternatives[f'both iterator edges to {t:#x}'] = {0x734: t, 0x789: t}
    for label, alt in alternatives.items():
        wrong, _ = assemble(src, fields, {**chosen, **alt})
        count = N-equal(wrong)
        check(count > 0, label)
        log(f'Rejected {label}: {count} unequal bytes')
    corrupt = bytes([src[0] ^ 1]) + src[1:]
    check(equal(assemble(corrupt, fields, chosen)[0]) == N-1, 'opcode control')
    log('Rejected flipped first opcode. No masks. 1/1 exact FDE, 26/26 assigned, 0 missing.')
    result = dict(target_sha256=NODE, start=hex(A), end=hex(A+N), source=INPUT['step'][0]+'/bodies.bin',
                  source_sha256=sha(src), prior_sha256=sha(baseline), placed_sha256=sha(placed),
                  prior_raw=equal(baseline), original_raw=equal(src), placed_raw=equal(placed),
                  differing=[hex(p) for p in disputed], missing=[], fields=rows)
    return placed, (json.dumps(result, sort_keys=True, separators=(',', ':'))+'\n').encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[3])
    parser.add_argument('--emit', action='store_true', help='regenerate packet outputs beside this file')
    args = parser.parse_args()
    lines = ['python3 -B research/work-items/RE-007-node115-dex-twin-dec27/verify.py']
    placed, records = run(args.root.resolve(), lines.append)
    log = ('\n'.join(lines)+'\n').encode()
    files = {'offline.log': log, 'placed.bin': placed, 'records.json': records}
    for name in ['README.md', 'verify.py']:
        files[name] = (HERE/name).read_bytes()
    files['MANIFEST.sha256'] = ''.join(f'{sha(files[n])}  {n}\n' for n in sorted(files)).encode()
    for name, data in files.items():
        if args.emit and name not in ('README.md', 'verify.py'):
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, 'packet mismatch '+name)
    print(log.decode(), end='')


if __name__ == '__main__':
    main()
