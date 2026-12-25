"""Look up independently rebuilt helpers and collect disjoint call evidence."""
from bisect import bisect_right
from collections import defaultdict
from functools import lru_cache
from pathlib import Path
import json
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_OP_IMM

from blind import PACKET, WINDOWS, digest, require, uc
from byte_progress import compare


def single(values, label):
    values = sorted(set(values))
    require(len(values) == 1, f'{label} candidates: {values!r}')
    return values[0]


def relocs(ref):
    rows = json.loads(Path(ref['path']).read_text())
    for key in ref['pointer']:
        rows = rows[key]
    return rows


def masks_from(ref):
    return [(r['offset'], r.get('width', 4)) for r in relocs(ref)]


def source(s, n):
    pos = s['offset']
    require(s['encoding'] == 'binary' and s.get('length', n) == n, 'source encoding')
    data = Path(s['path']).read_bytes()[pos:pos+n]
    require(len(data) == n and digest(data) == s['body_sha256'], 'source body hash')
    return data


class Lookup:
    def __init__(self, node):
        self.node, self.elf = node, node.target
        self.starts = sorted(self.elf.fdes)
        self.md = Cs(CS_ARCH_X86, CS_MODE_64)
        self.md.detail = True
        self.anchors = {}
        self.evidence = {}
        for role, entry in json.loads((PACKET/'anchors.json').read_text()).items():
            raw = source(entry['source'], entry['length'])
            masks = masks_from(entry['relocations'])
            require(all(w == 4 and raw[o:o+4] == bytes(4) for o, w in masks), 'nonzero anchor fields')
            if role.startswith('_rjem_'):
                accepted = []
                # The C allocator uses TLS and GOT relaxations. Enforce the recorded psABI rewrites.
                fields = relocs(entry['relocations'])
                for a in self.node.by_head[0][len(raw), b'']:
                    if a in WINDOWS:
                        continue
                    try:
                        if compare(raw, self.body(a), fields)['relocation_qualified']:
                            accepted.append(a)
                    except ValueError:
                        continue
                self.anchors[role] = sorted(accepted)
            else:
                self.anchors[role] = self.candidates(raw, masks)
        self.evidence['external_unlinked_matches'] = self.anchors

    def candidates(self, code, masks):
        size = len(code)
        return sorted(a for a in self.node.by_head[0].get((size, b''), [])
                      if a not in WINDOWS and uc.same_code(code, masks, self.elf.body(a, size)))

    def matches(self, fn):
        raw = bytes.fromhex(fn['code'])
        require(digest(raw) == fn['sha256'], 'compiled bytes')
        return self.candidates(raw, fn['masks'])

    def owner(self, va):
        pos = bisect_right(self.starts, va)
        if pos:
            start = self.starts[pos-1]
            if self.elf.fdes[start]['end'] > va and start not in WINDOWS:
                return start

    def body(self, a):
        require(a not in WINDOWS and a in self.elf.fdes, 'expected disjoint FDE')
        return self.elf.body(a, self.elf.fdes[a]['end'] - a)

    def insns(self, a):
        yield from self.md.disasm(self.body(a), a)

    def read(self, section, a, n):
        s = self.elf.secs[section]
        require(0 <= a - s['address'] <= s['size'] - n, 'out of section')
        pos = a - s['address'] + s['offset']
        return self.elf.data[pos:pos+n]

    def find(self, section, data, align=1):
        s = self.elf.secs[section]
        pos, end = s['offset'], s['offset'] + s['size']
        while (pos := self.elf.data.find(data, pos, end)) != -1:
            va = pos - s['offset'] + s['address']
            if va % align == 0:
                yield va
            pos += 1

    @lru_cache(None)
    def edges(self, a):
        # Require a decoded instruction ending in a rel32 or RIP-relative disp32.
        out = []
        for va, size, op, operands in self.md.disasm_lite(self.body(a), a):
            if size < 5:
                continue
            if 'rip' in operands or (op in ('call', 'jmp') and operands.startswith('0x')):
                code = self.elf.body(va, size)
                insn = next(self.md.disasm(code, va))
                if 'rip' in operands:
                    if insn.disp_size != 4 or insn.disp_offset + 4 != size:
                        continue
                    dest = va + size + insn.disp
                elif insn.imm_size == 4 and insn.imm_offset + 4 == size:
                    dest = insn.operands[0].imm
                else:
                    continue
                out.append((va+size-4, op, dest))
        return out

    def callers(self, addresses):
        result = defaultdict(list)
        for dest, refs in self.node.references(set(addresses)).items():
            for p in refs:
                a = self.owner(p)
                if a is None:
                    continue
                b = self.elf.body(p-2,2)
                if b[-1] not in (232,233) and b not in (b'\xff\x15', b'\xff\x25'):
                    continue
                for q, op, to in self.edges(a):
                    if q == p and op in ('call','jmp') and dest == to:
                        result[a].append([p-a, dest])
        return {a:sorted(rows) for a,rows in sorted(result.items())}

    def fingerprint(self, need, checks):
        hits, seen = [], set()
        for p in self.find('.text', need):
            a = self.owner(p)
            if a is None or a in seen:
                continue
            seen.add(a)
            facts = defaultdict(list)
            for i in self.insns(a):
                for op in i.operands:
                    if op.type == CS_OP_IMM and (i.mnemonic, op.imm) in checks:
                        facts[i.mnemonic, op.imm].append(i.address-a)
            if set(facts) == set(checks):
                hits.append(dict(start=a, size=len(self.body(a)), facts=[
                    [m, v, facts[m,v]] for m,v in checks]))
        return sorted(seen), hits

    def asset(self):
        # Derive the numeric parser by the quote pair, prefix branches, numeric limit and result tags.
        seen, matches = self.fingerprint(b'PURR/USD', [
            ('movabs', int.from_bytes(b'PURR/USD', 'little')), ('xor', ord('C')),
            ('cmp', ord('@')), ('cmp', ord('#')), ('cmp', 100_000_000), ('mov', 0x68), ('mov', 0x1a2)])
        self.evidence['pair_index'] = dict(literal_fdes=seen, matching=matches)
        index = single((r['start'] for r in matches), 'spot index')
        # Perp lookup scans 32-byte rows with a 10,000 stride per dex. Two panic arms share one source location.
        seen, matches = self.fingerprint(struct.pack('<I', 10_000),
            [('mov', 10_000), ('add', 32), ('mov', 0x68), ('mov', 0x1a2)])
        records = []
        for r in matches:
            a = r['start']
            calls = {d for _, op, d in self.edges(a) if op == 'call'}
            paths = []
            for pos, op, d in self.edges(a):
                if op != 'lea' or d not in self.node.pointer:
                    continue
                path = self.node.pointer[d]
                n, line, col = struct.unpack('<QII', self.read('.data.rel.ro', d+8, 16))
                if n == 19 and self.read('.rodata', path, n).endswith(b'l1/src/asset/pdi.rs'):
                    paths.append([pos-a, d, path, n, line, col])
            if len(paths) == 2 and all(calls.intersection(self.node.imports[k]) for k in ('bcmp','memcpy')):
                records.append(dict(**r, paths=paths))
        self.evidence['perp_lookup'] = dict(scale_fdes=len(seen), signature_matches=matches, matching=records)
        perp = single((r['start'] for r in records), 'perp lookup')
        return index, perp

    def chain(self, perp):
        perp_slot = single(self.node.slots[perp], 'perp slot')
        dex_slots = {slot for function in self.anchors['dex'] for slot in self.node.slots[function]}
        chains = []
        for a in self.callers([perp_slot]):
            calls = [(p-a, d) for p, op, d in self.edges(a) if op == 'call']
            drops = [c for c in calls if c[1] in self.anchors['drop']]
            for i in range(2, len(calls)):
                s, dex, end = calls[i-2:i+1]
                if end[1] == perp_slot and dex[1] in dex_slots and s[1] in self.anchors['searcher']:
                    chains.append(dict(caller=a, calls=[s, dex, end], cleanup=drops))
        searcher, dex_slot = single(((r['calls'][0][1],r['calls'][1][1]) for r in chains), 'split / dex / perp chain')
        cleanup = [(r['caller'], call[1]) for r in chains for call in r['cleanup']]
        picks = []
        for a in list(WINDOWS)[:2]:
            witness, drop = min(cleanup, key=lambda pair:abs(a-pair[0]))
            nearest = min(self.anchors['drop'], key=lambda dest:abs(a-dest))
            require(drop == nearest, 'local chain vs nearest cleanup disagree')
            picks.append(dict(root=a, caller=witness, drop=drop))
        self.evidence['name_callers'] = dict(chains=chains, nearest_cleanup=picks)
        return searcher, dex_slot, perp_slot, single((x['drop'] for x in picks), 'local cleanup')

    def slots(self, addresses):
        return sorted({slot for a in addresses for slot in self.node.slots.get(a, ())})

    def format_chain(self):
        # Two char arguments, a shared unsigned display and the Rust "{}{}" byte descriptor.
        constants = [list(self.find('.rodata', raw, align))
                     for raw, align in ((b'@\0\0\0',4), (b'#\0\0\0',4), (b'\xc0\xc0\0',1))]
        refs = self.node.references(set().union(*constants))
        owners = [{self.owner(p) for a in group for p in refs[a]} - {None} for group in constants]
        nearby = sorted(set.intersection(*owners))
        char, unsigned, inner = [self.slots(self.anchors[k]) for k in ('Display_char','Display_u64','format_inner')]
        pools = [constants[0], char, constants[1], char, unsigned, constants[2], inner]
        chains = []
        for a in nearby:
            edges = [(p-a, m, d) for p, m, d in self.edges(a) if m != 'jmp' and
                     (m != 'call' or d in self.node.pointer)]
            for i in range(len(edges)-6):
                seq = edges[i:i+7]
                if [x[1] for x in seq] != ['lea','mov','lea','mov','mov','lea','call']:
                    continue
                if all(x[2] in group for x, group in zip(seq, pools)):
                    chains.append(dict(caller=a, fields=seq))
        chosen = single((tuple(x[2] for x in r['fields']) for r in chains), 'pair formatter')
        self.evidence['pair_format'] = dict(candidates=pools, shared_callers=nearby, chains=chains)
        return chosen, pools

    def unreferenced(self, values, kind):
        # Disjoint references to every byte-aligned rel32 field, including non-opcodes.
        # A zero result is stricter than having no decoded calls. Preserve non-call hits.
        fresh = []
        for a in values:
            slots = self.node.slots.get(a, [])
            places = [a, *slots]
            refs = self.node.references(places)
            ptrs = sorted(p for p,d in self.node.pointer.items() if d in places and p not in slots)
            callers = dict(self.callers(places))
            row = dict(start=a, slots=slots, other_relative=ptrs,
                       rip_candidates={q:sorted(refs[q]) for q in places}, callers=callers)
            self.evidence.setdefault('copy_evidence',{}).setdefault(kind,[]).append(row)
            if not any(refs.values()) and not ptrs:
                fresh.append(a)
        return single(fresh, kind)

    def map_chain(self, hits):
        # Reuse a single all-offset index pass, then inspect each choice separately.
        visits = set(x for key in ('deque','vector','sort') for x in hits[key])
        self.node.references(visits | set(self.slots(visits)) | set(WINDOWS))
        incoming = self.callers(WINDOWS)
        self.evidence['incoming'] = incoming
        home = list(WINDOWS)[-1]
        readers = [a for a,r in incoming.items() if any(to==home for _,to in r)]
        require(len(readers) >= 2, 'missing disjoint map readers')
        tree = single(hits['tree'], 'precompile FromIterator')
        choices = dict(tree=tree, shrink=single(hits['shrink'], 'shrink_to'))
        witness = self.evidence['map_callers'] = {}
        for k in ('insertion', 'drop_rows'):
            shared = []
            for caller in [tree, *readers]:
                edges = [(p-caller, d) for p,m,d in self.edges(caller) if d in hits[k] and m == 'call']
                if edges:
                    shared.append(dict(caller=caller, edges=edges))
            witness[k] = shared
            choices[k] = single((d for w in shared for _,d in w['edges']), k)
            require(len(shared) == (len(readers)+1 if k=='drop_rows' else 1), 'inconsistent disjoint map evidence')
        for k in ('deque', 'vector', 'sort'):
            choices[k] = self.unreferenced(hits[k], k)
        # Cross-check the selected vector's direct row cleanup and the sort's sibling.
        require(any(d == choices['drop_rows'] and m == 'call'
                    for _,m,d in self.edges(choices['vector'])), 'different row cleanup')
        other = single((d for _,m,d in self.edges(tree) if m == 'call' and d in self.slots(hits['sort'])),
                       'tree sort slot')
        require(self.node.pointer[other] != choices['sort'], 'SmallMap sort aliases FromIterator sort')
        self.evidence['other_sort'] = [tree, other, self.node.pointer[other]]
        return choices
