#!/usr/bin/env python3
"""Check the tables of this packet against node #115. The target is read as data and never run.

python3 check.py            tables only
python3 check.py --target   also the bodies, Locations and drop glue in artifacts/node/115/hl-node (capstone for the last)
"""
import collections, csv, hashlib, mmap, re, struct, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
FIVE = {'foundation', 'assets', 'vaults', 'l1-shared', 'staking'}
PEER = {'transport', 'bridge', 'fees', 'action-wire'}
CORE = 'foundation/rust-core'
LINE = re.compile(r'\b((?:base|db|evm_rpc|global_constants|info_server|l1|net_utils|node)/src/[\w/]+\.rs):(\d+)')
NAMED = re.compile(r'(?:derive text names|reader or writer of|field names of|passes the type name) (\w+)')
GRADED = re.compile(r'(?:derive text names|uses the names of|holds the field names of|passes the type name) (\w+)(?![\w,])')
UTILITY = re.compile(r'base/|global_constants/|l1/src/qtys/|l1/src/asset/')
GLUE_ARGS = {'rdx', 'rcx', 'r8', 'r9'}  # a pointer may come with its length or vtable in rsi


def table(name, folder=HERE):
    with open(folder / name, newline='') as fh:
        return list(csv.DictReader(fh, delimiter='\t', quoting=csv.QUOTE_NONE))


def check_tables(rows, travel, types, ruled, answers=()):
    """Errors in the tables themselves: the rules say what each kind of row may do."""
    bad = []
    seen = set()
    decided = {t['type']: t['owner'] for t in types}
    grade = {t['type']: t['strength'] for t in types}
    for r in rows:
        a, old, new = r['address'], r['owner_on_main'], r['owner_under_rules']
        if a in seen:
            bad.append(f'{a}: listed twice')
        seen.add(a)
        want = ('undecided' if new == 'undecided' else 'claim' if old == 'none' else 'keep' if old == new
                else 'retag' if old.split('/')[0] == new.split('/')[0] else 'move')
        if r['change'] != want:
            bad.append(f'{a}: change is {want}, not {r["change"]}')
        if want in ('claim', 'retag', 'move') and r['strength'] == 'weak':
            bad.append(f'{a}: a weak row changes an owner')
        if r['rule'] in ('R5', 'R6', 'R7') and want not in ('keep', 'undecided'):
            bad.append(f'{a}: {r["rule"]} changes an owner')
        if r['lead'] != '-' and r['strength'] != 'weak':
            bad.append(f'{a}: a decided row has a lead')
        touches = {old.split('/')[0], new.split('/')[0]} & PEER
        if want in ('claim', 'retag', 'move') and bool(touches) != (r['scope'] == 'peer'):
            bad.append(f'{a}: scope is wrong')
        named = NAMED.search(r['evidence'])
        if r['rule'] == 'R1' and named and decided.get(named[1], new) != new:
            bad.append(f'{a}: {named[1]} belongs to {decided[named[1]]}')
        graded = GRADED.search(r['evidence'])
        if r['rule'] == 'R1' and r['strength'] == 'strong' and graded and grade.get(graded[1]) == 'probable':
            bad.append(f'{a}: {graded[1]} is only probable')
        if r['rule'] == 'R5a':
            lines = [(p, int(n)) for p, n in LINE.findall(r['evidence'])]
            if not lines or any(x in travel for x in lines):
                bad.append(f'{a}: R5a without a line that stays at home')
    for path, line in travel:
        if travel[path, line]['reason'] == 'utility' and not UTILITY.match(path):
            bad.append(f'{path}:{line}: not a utility file')
        if travel[path, line]['reason'] == 'measured' and (int(travel[path, line]['other_components']) < 2 or int(travel[path, line]['component_sets']) < 3):
            bad.append(f'{path}:{line}: below the limits of the measured rule')
    by = {r['address']: r for r in rows}
    seen = set()
    for r in answers:
        a, new = r['address'], r['owner_under_rules']
        if a in seen:
            bad.append(f'{a}: answered twice')
        seen.add(a)
        if r['answer'] == 'open':
            if (r['rule'], r['strength'], new) != ('R7', 'weak', r['owner_on_main']):
                bad.append(f'{a}: open, but main does not stay')
        elif r['answer'] != ('agree' if new == r['proposed'] else 'no'):
            bad.append(f'{a}: the answer is not {r["answer"]}')
        elif r['strength'] == 'weak' or r['rule'] not in ('R1', 'R2', 'R3'):
            bad.append(f'{a}: {r["rule"]}, {r["strength"]} is no answer')
        if a in by and any(by[a][k] != r[k] for k in ('owner_on_main', 'owner_under_rules', 'rule', 'strength', 'body')):
            bad.append(f'{a}: effects.tsv says something else')
    owners = {r['type']: r for r in ruled}
    for t in types:
        if (t['published'] == 'none') != (t['type'] not in owners):
            bad.append(f'{t["type"]}: published is not {t["published"]}')
        if (t['owner'] == 'undecided') != (t['strength'] == 'weak'):
            bad.append(f'{t["type"]}: weak and undecided go together')
        if t['type'] not in owners:
            continue
        listed = owners[t['type']]['owner'] == 'component:' + t['owner']
        if listed != (t['published'] != 'no'):
            bad.append(f'{t["type"]}: published is not {t["published"]}')
        if t['published'] in ('yes', 'owner'):
            o = owners[t['type']]
            if o['owner'] != 'component:' + t['owner'] or (o['basis'] in ('reviewed', 'binary')) != (t['strength'] == 'strong' or t['published'] == 'owner'):
                bad.append(f'{t["type"]}: type-owners.tsv says {o["owner"]} ({o["basis"]})')
            if {t['owner'], t['old_owner']} & PEER:
                bad.append(f'{t["type"]}: involves a peer component')
    return bad


def check_round_three(third, rows, answers, types, groups):
    """Errors in answers-round-3.tsv and in the groups of equal bodies."""
    bad, seen = [], set()
    decided = {t['type']: t['owner'] for t in types}
    grade = {t['type']: t['strength'] for t in types}
    by, before = {r['address']: r for r in rows}, {r['address']: r for r in answers}
    for r in third:
        a, old, new, weak = r['address'], r['owner_on_main'], r['owner_under_rules'], r['strength'] == 'weak'
        if a in seen:
            bad.append(f'{a}: answered twice')
        seen.add(a)
        want = ('undecided' if new == 'undecided' else 'claim' if old == 'none' else 'keep' if old == new
                else 'retag' if old.split('/')[0] == new.split('/')[0] else 'move')
        if r['change'] != want:
            bad.append(f'{a}: change is {want}, not {r["change"]}')
        if (r['answer'] == 'yes') != (want in ('claim', 'retag', 'move')):
            bad.append(f'{a}: the answer is not {r["answer"]}')
        if r['answer'] == 'yes' and weak:
            bad.append(f'{a}: a weak row changes an owner')
        if r['answer'] == 'open' and (r['rule'], weak) != ('R7', True):
            bad.append(f'{a}: open, but main does not stay')
        if r['lead'] != '-' and r['answer'] != 'open':
            bad.append(f'{a}: a decided row has a lead')
        if r['rule'] == 'R1' and not weak and decided.get(r['type'], new) != new:
            bad.append(f'{a}: {r["type"]} belongs to {decided[r["type"]]}')
        if r['rule'] == 'R1' and r['strength'] == 'strong' and grade.get(r['type']) == 'probable':
            bad.append(f'{a}: {r["type"]} is only probable')
        for name, other in (('effects.tsv', by), ('answers.tsv', before)):
            if a in other and any(other[a][k] != r[k] for k in ('bytes', 'owner_on_main', 'owner_under_rules', 'rule', 'strength', 'body')):
                bad.append(f'{a}: {name} says something else')
    owners = collections.defaultdict(set)
    for r in groups:
        owners[r['group'], r['bytes']].add(r['owner_under_rules'])
    if len(owners) != len({g for g, _ in owners}) or any(len(o) < 2 for o in owners.values()):
        bad.append('equal-body-conflicts.tsv: a group with two lengths or one owner')
    return bad


class Image:
    def __init__(self, path):
        with open(path, 'rb') as fh:
            self.data = mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ)
        phoff, = struct.unpack_from('<Q', self.data, 32)
        n, = struct.unpack_from('<H', self.data, 56)
        ph = [struct.unpack_from('<IIQQQQQQ', self.data, phoff + 56 * i) for i in range(n)]
        self.seg = [(p[3], p[2], p[5]) for p in ph if p[0] == 1]
        self.dyn = next(p for p in ph if p[0] == 2)

    def read(self, va, n):
        for v, o, z in self.seg:
            if v <= va < v + z:
                return self.data[o + va - v:o + va - v + min(n, v + z - va)]
        return b''

    def pointers(self, wanted):
        """address -> relocated pointer, for the wanted addresses"""
        tag = dict(struct.iter_unpack('<QQ', self.read(self.dyn[3], self.dyn[5])))
        return {w: a for w, i, a in struct.iter_unpack('<QQq', self.read(tag[7], tag[8])) if w in wanted and i & 0xffffffff == 8}

    def locations(self):
        """address of every first-party core::panic::Location -> (path, line)"""
        tag = dict(struct.iter_unpack('<QQ', self.read(self.dyn[3], self.dyn[5])))
        rela = self.read(tag[7], tag[8])
        out = {}
        for where, info, addend in struct.iter_unpack('<QQq', rela):
            if info & 0xffffffff != 8:
                continue
            s = self.read(where + 8, 16)
            if len(s) < 16:
                continue
            n, line, col = struct.unpack('<QII', s)
            if 8 < n < 200 and 0 < line < 100000 and 0 < col < 1000:
                p = self.read(addend, n)
                if p.endswith(b'.rs'):
                    m = LINE.search(p.decode('latin1') + ':1')
                    if m:
                        out[where] = (m[1], line)
        return out


def loads(body, va, table):
    """entries of `table` that a rip-relative operand at any offset of the body reaches"""
    out = set()
    for i in range(len(body) - 3):
        d, = struct.unpack_from('<i', body, i)
        if va + i + 4 + d in table:
            out.add(table[va + i + 4 + d])
    return out


def near(body, va):
    """every address that a rip-relative operand at any offset of the body could reach"""
    return {va + i + 4 + struct.unpack_from('<i', body, i)[0] for i in range(len(body) - 3)}


def shown(image, third):
    """Rows whose `shows` the body does not show. text:NAME is a type name in a text that the body reaches, directly or through a &str;
    array:ADDRESS=a,b is a table of names that the body loads and that holds exactly these names."""
    reach = {r['address']: near(image.read(int(r['address'], 16), int(r['bytes'])), int(r['address'], 16)) for r in third if r['shows'] != '-'}
    tables = {r['shows']: (int(r['shows'][6:].split('=')[0], 16), r['shows'].split('=')[1].split(',')) for r in third if r['shows'].startswith('array:')}
    ptr = image.pointers(set().union(*reach.values()) | {at + 16 * i for at, names in tables.values() for i in range(len(names))})
    bad = []
    for r in third:
        kind, _, what = r['shows'].partition(':')
        if kind == 'text':
            ok = any(what.encode() in image.read(x, 90) or x in ptr and what.encode() in image.read(ptr[x], 90) for x in reach[r['address']])
        elif kind == 'array':
            at, names = tables[r['shows']]
            ok = at in reach[r['address']] and all(
                at + 16 * i in ptr and image.read(at + 16 * i + 8, 8) == len(n).to_bytes(8, 'little') and image.read(ptr[at + 16 * i], len(n)) == n.encode()
                for i, n in enumerate(names))
        else:
            ok = r['shows'] == '-'
        if not ok:
            bad.append(f'{r["address"]}: does not show {r["shows"][:60]}')
    return bad


def holds_line(md, body, va, loc):
    from capstone import x86
    for i in md.disasm(body, va):
        for o in i.operands:
            if o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP and i.address + i.size + o.mem.disp in loc:
                return True
    return False


def glue_error(md, body, va):
    """What a body does that drop glue does not: another argument, or many stores."""
    from capstone import x86
    wide = {'edx': 'rdx', 'dl': 'rdx', 'ecx': 'rcx', 'cl': 'rcx', 'r8d': 'r8', 'r8b': 'r8', 'r9d': 'r9', 'r9b': 'r9'}
    written, stores, first = set(), 0, True
    for i in md.disasm(body, va):
        if first:
            got, put = i.regs_access()
            for r in got:
                q = wide.get(i.reg_name(r), i.reg_name(r))
                zeroing = (i.mnemonic in ('xor', 'sub', 'sbb', 'pxor') and len(i.operands) == 2
                           and all(o.type == x86.X86_OP_REG for o in i.operands)
                           and i.operands[0].reg == i.operands[1].reg)
                if q in GLUE_ARGS and q not in written and not zeroing:
                    return 'reads the argument ' + q
            written |= {wide.get(i.reg_name(r), i.reg_name(r)) for r in put}
        if i.mnemonic == 'call':
            first = False
        elif i.mnemonic.startswith('mov') and i.operands and i.operands[0].type == x86.X86_OP_MEM and i.operands[0].mem.base not in (
                x86.X86_REG_RSP, x86.X86_REG_RBP, x86.X86_REG_RIP):
            stores += 1
    return f'{stores} stores through a pointer' if stores > 12 else ''


def check_target(rows, travel, answers=(), third=()):
    with open(TARGET, 'rb') as fh:
        digest = hashlib.file_digest(fh, 'sha256').hexdigest()
    if digest != SHA:
        raise SystemExit('the target is not node #115')
    image = Image(TARGET)
    loc = image.locations()
    print(f'first-party Location records: {len(loc)}, lines: {len(set(loc.values()))}')
    bad = [f'{p}:{n}: no Location record' for p, n in travel if (p, n) not in set(loc.values())]
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    done = collections.Counter()
    # A library answer has to pass the same body test as the row of effects.tsv would.
    library = {CORE: 'drop glue by the body', 'foundation/vendored-crates': 'one-key field writer'}
    rows = list(rows) + [dict(r, evidence=library[r['owner_under_rules']] if r['rule'] == 'R2' else '') for r in [*answers, *third]]
    for r in rows:
        va, n = int(r['address'], 16), int(r['bytes'])
        body = image.read(va, n)
        done['bodies'] += 1
        if hashlib.sha256(body).hexdigest()[:12] != r['body']:
            bad.append(f'{r["address"]}: other bytes')
        if r['rule'] == 'R5a':
            have = loads(body, va, loc)
            want = {(p, int(k)) for p, k in LINE.findall(r['evidence'])}
            done['own lines'] += len(want)
            if not want <= have:
                bad.append(f'{r["address"]}: does not load {sorted(want - have)}')
        if r['rule'] == 'R2' and r['owner_under_rules'] == CORE and r['evidence'].startswith('drop glue by the body'):
            done['drop glue'] += 1
            e = glue_error(md, body, va) or ('loads a first-party line' if holds_line(md, body, va, loc) else '')
            if e:
                bad.append(f'{r["address"]}: {e}')
        if r['rule'] == 'R2' and r['evidence'].startswith('one-key field writer'):
            done['one-key writers and other library bodies'] += 1
            if holds_line(md, body, va, loc):
                bad.append(f'{r["address"]}: loads a first-party line')
    bad += shown(image, third)
    for kind in ('text', 'array'):
        done['rows that show the stated ' + kind] = sum(r['shows'].startswith(kind + ':') for r in third)
    print('checked: ' + ', '.join(f'{v} {k}' for k, v in done.items()))
    return bad


def totals(rows):
    c = collections.defaultdict(lambda: [0, 0])
    for r in rows:
        c[r['scope'], r['change']][0] += 1
        c[r['scope'], r['change']][1] += int(r['bytes'])
    return c


def main():
    rows = table('effects.tsv')
    travel = {(r['file'], int(r['line'])): r for r in table('travelling-lines.tsv')}
    answers = table('answers.tsv')
    bad = check_tables(rows, travel, table('types.tsv'), table('type-owners.tsv', HERE.parent / 'RE-001-node115-function-owners'), answers)
    third = table('answers-round-3.tsv')
    bad += check_round_three(third, rows, answers, table('types.tsv'), table('equal-body-conflicts.tsv'))
    print(f'rows {len(rows)}, travelling lines {len(travel)}, answers {len(answers)}')
    for k, n in sorted(collections.Counter((r['round'], r['answer'], r['strength']) for r in answers).items()):
        print(f'  round {k[0]} {k[1]:5} {k[2]:8} {n:4}')
    for k, n in sorted(collections.Counter((r['answer'], r['strength']) for r in third).items()):
        print(f'  round 3 {k[0]:5} {k[1]:8} {n:4}')
    for k, (n, z) in sorted(totals(rows).items()):
        print(f'  scope {k[0]:5} {k[1]:9} {n:5} functions {z:9} B')
    if '--target' in sys.argv:
        bad += check_target(rows, travel, answers, third)
    for b in bad[:40]:
        print('ERROR', b)
    print('errors', len(bad))
    sys.exit(bool(bad))


if __name__ == '__main__':
    main()
