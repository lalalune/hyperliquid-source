"""RE-009 #3910. Replay Storage instructions, file-backed referents and pointer slots.

No execution or symbol guessing. Indirect branches are listed as separate sites.
Read each compiler excerpt and the #115 ELF again, without using generated statistics.
"""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import struct
import sys

import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress as bp  # noqa: E402
import unwind_compare_115 as uc  # noqa: E402

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SECTIONS = ('.text', '.rodata', '.data.rel.ro', '.data', '.bss', '.got', '.got.plt', '.plt',
            '.eh_frame', '.eh_frame_hdr', '.gcc_except_table', '.rela.dyn')
LANES = ('storage', 'dependency')
# Storage when this graph was made, since registered under foundation and abci (RE-009-i3910-disputed-owners).
# The graph keeps the scope and the owner names it was made with.
FORMER = {0x14ceaa0, 0x14ceac0, 0x15024a0, 0x15028f0, 0x1505a50, 0x1535fd0,
          0x3ef3790, 0x3ef37b0, 0x430a290, 0x430a2b0, 0x4671620, 0x4671640}


def require(condition, what):
    if not condition:
        raise ValueError(what)


def digest(b):
    return hashlib.sha256(b).hexdigest()


def owner(w):
    return w['component'] + ('/' + w['dependency'] if w.get('dependency') else '')


class Elf:
    def __init__(self):
        self.file = uc.load_target()
        require(digest(self.file.data) == SHA, 'wrong artifact')
        self.ranges = [(s['address'], s['address'] + s['size'], n) for n, s in self.file.secs.items()
                       if n in SECTIONS]
        self.dyn = {}
        self.jumps = {}
        sym = [name for name, _, _ in self.file._symtab('.dynsym', '.dynstr')]
        for section, slots in [('.rela.dyn', self.dyn), ('.rela.plt', self.jumps)]:
            r = self.file.secs[section]
            records = self.file.data[r['offset']:r['offset'] + r['size']]
            for i, (slot, info, addend) in enumerate(struct.iter_unpack('<QQq', records)):
                kind, index = info & 0xffffffff, info >> 32
                require(slot not in slots and index < len(sym), 'duplicate slot or missing symbol')
                if kind == 8:
                    require(index == 0, 'RELATIVE symbol')
                slots[slot] = (kind, addend, sym[index]) if index else (kind, addend)
                if section == '.rela.plt':
                    slots[slot] += (i,)
        self.slot_addresses = sorted(self.dyn)

    def section(self, a):
        return next((n for lo, hi, n in self.ranges if lo <= a < hi), None)

    def read(self, a, n):
        s = self.file.secs[self.section(a)]
        rel = a - s['address']
        require(s['type'] != 8 and n > 0 and 0 <= rel <= s['size'] - n, f'unbacked span {a:#x}+{n}')
        off = s['offset'] + rel
        return self.file.data[off:off+n]

    def extent(self, start, end):
        require(self.file.fdes.get(start, {}).get('end') == end, f'FDE {start:#x}..{end:#x}')

    def got(self, slot):
        require(self.section(slot) == '.got' and self.read(slot, 8) == bytes(8), f'GOT {slot:#x}')
        item = self.dyn[slot]
        if item[0] == 8:
            require(len(item) == 2 and self.section(item[1]) in ('.text', '.data', '.bss', '.rodata', '.data.rel.ro'),
                    f'GOT relative {slot:#x}')
            return item[1], 8
        require(len(item) == 3 and item[:2] == (6, 0) and item[2], f'GLOB_DAT {slot:#x}')
        return item[2], 6

    def plt(self, address):
        # Confirm the actual first jmp, pushed ordinal, jump back to PLT0
        # and the initial resolver pointer, independent of the stub's name.
        code = self.read(address, 16)
        base = self.file.secs['.plt']['address']
        require(code[:2] == b'\xff\x25' and code[6] == 0x68 and code[11] == 0xe9, 'PLT shape')
        slot = address + 6 + struct.unpack_from('<i', code, 2)[0]
        index = struct.unpack_from('<I', code, 7)[0]
        require(address + 16 + struct.unpack_from('<i', code, 12)[0] == base and
                address == base + 16 * (index + 1), 'PLT resolver')
        kind, add, name, number = self.jumps[slot]
        require((kind, add, number) == (7, 0, index) and name and self.section(slot) == '.got.plt' and
                int.from_bytes(self.read(slot, 8), 'little') == address + 6, 'JUMP_SLOT')
        return name, slot


def pointer_tables():
    """The registry excludes arrays whose entire extent is RELATIVE slots."""
    a = bp.loads_evidence((HERE.parent / 'RE-009-i3910-static-data/records.json').read_bytes())
    b = bp.loads_evidence((HERE.parent / 'RE-009-i3910-dep-relro/comparison.json').read_bytes())
    require(b['target_sha256'] == SHA, 'other target in pointer arrays')
    arrays = [x for x in a if x['offset'] is None] + b['comparison_only']
    require(len(arrays) == 9, 'pointer table count')
    return {x['address']: x for x in arrays}


class Registry:
    def __init__(self, elf):
        self.elf = elf
        self.pins, self.code, self.objects = {}, {}, {}
        for group in ('byte', 'data'):
            registry = bp.load_registry(ROOT, f'research/{group}-windows.json')
            for p, h in registry['evidence_sha256'].items():
                require(self.pins.setdefault(p, h) == h, 'conflicting evidence pins')
            for w in registry.get('windows', ()):
                if w['target'] == 'node115':
                    require(w['start'] not in self.code, 'duplicate code address')
                    if w['start'] in FORMER:
                        require(w['component'] in ('foundation', 'abci') and not w.get('dependency'), 'moved owner')
                        w = dict(w, component='storage')
                    self.code[w['start']] = w
            for w in registry.get('data_windows', ()):
                if w['target'] == 'node115':
                    require(w['address'] not in self.objects, 'duplicate data address')
                    self.objects[w['address']] = w
        for a, row in pointer_tables().items():
            require(a not in self.objects, f'pointer array counted {a:#x}')
            self.objects[a] = row
        self.starts = sorted(self.objects)
        require(all(a + self.objects[a]['size'] <= b for a, b in zip(self.starts, self.starts[1:])),
                'data overlap')

    @lru_cache(maxsize=24)
    def evidence(self, path):
        file = (ROOT / path).resolve()
        require(file.is_relative_to(ROOT) and path in self.pins, f'unpinned {path}')
        raw = file.read_bytes()
        require(digest(raw) == self.pins[path], f'changed {path}')
        return raw

    @lru_cache(maxsize=12)
    def record(self, path):
        return bp.loads_evidence(self.evidence(path))

    def source(self, w, n):
        part = w['source']
        body = self.evidence(part['path'])
        if part['encoding'] == 'hex':
            body = bytes.fromhex(body.decode('ascii'))
        else:
            require(part['encoding'] == 'binary', 'encoding')
        offset = part.get('offset', 0)
        require(offset >= 0 and part.get('length', n) == n and offset + n <= len(body), w['id'])
        body = body[offset:offset+n]
        require(digest(body) == part['body_sha256'], w['id'] + ' source')
        fields = []
        if ref := w.get('relocations'):
            fields = self.record(ref['path'])
            for k in ref['pointer']:
                fields = fields[k]
            if isinstance(fields, dict):
                fields = [fields]
        return body, fields

    @lru_cache(maxsize=None)
    def function(self, address):
        w = self.code.get(address)
        if w is None:
            return 'unregistered', 0, '-', 0, 0
        n = w['end'] - address
        self.elf.extent(address, w['end'])
        target = self.elf.read(address, n)
        require(digest(target) == w['target_body_sha256'], w['id'] + ' target')
        body, fields = self.source(w, n)
        score = bp.compare(body, target, fields)
        require(score['relocation_qualified'], w['id'] + ' unqualified')
        state = 'equal' if score['raw_equal'] else 'normalized'
        return state, n, owner(w), score['relocation_bytes'], score['raw_equal_bytes']

    def covering(self, address):
        i = bisect_right(self.starts, address)
        require(i > 0, f'no data before {address:#x}')
        a = self.starts[i - 1]
        require(address < a + self.objects[a]['size'], f'uncovered data {address:#x}')
        return a

    @lru_cache(maxsize=None)
    def object(self, a):
        w = self.objects[a]
        n = w['size']
        require(self.elf.section(a) == w['section'], f'data section {a:#x}')
        target = self.elf.read(a, n)
        if 'source' in w:
            require(digest(target) == w['target_body_sha256'], w['id'] + ' data target')
            body, fields = self.source(w, n)
            score = bp.compare_data(body, target, fields, self.elf.dyn, a)
            require(score['relocation_qualified'], w['id'] + ' data mismatch')
            state, component = ('equal' if score['raw_equal'] else 'normalized'), owner(w)
        else:
            fields = w['relocations']
            require(w['section'] == '.data.rel.ro' and target == bytes(n) and
                    digest(target) == w.get('sha256', w.get('source_body_sha256')) and
                    [f['offset'] for f in fields] == list(range(0, n, 8)) and n == 8 * len(fields),
                    f'pointer array image {a:#x}')
            require(all(f['kind'] == f['width'] == 8 and
                        self.elf.dyn.get(a + f['offset']) == (8, f['addend']) for f in fields),
                    f'pointer array addends {a:#x}')
            state, component = 'pointers-only', '-'
        slots = self.elf.slot_addresses
        ll, rr = bisect_right(slots, a-1), bisect_right(slots, a+n-1)
        require(slots[ll:rr] == sorted(a + f['offset'] for f in fields), f'dynamic slots {a:#x}')
        return state, n, component, slots[ll:rr]


def field_target(pc, data, offset, expected):
    """Capstone sometimes reports the size of the loaded value as disp_size."""
    require(0 < offset <= len(data) - 4, f'PC-relative span {pc:#x}')
    found = pc + len(data) + struct.unpack_from('<i', data, offset)[0]
    require(found == expected, f'PC-relative destination {pc:#x}')
    return pc + offset


def decode(md, elf, start, size):
    """Enumerate every outgoing PC-relative operand. Retain intra-body calls."""
    body = elf.read(start, size)
    pc, end = start, start + size
    boundaries, local = set(), set()
    links, indirect, recursive = [], [], []
    for ins in md.disasm(body, start):
        require(pc == ins.address, f'instruction gap {pc:#x}')
        boundaries.add(pc)
        pc += ins.size
        branch = ins.group(cs.CS_GRP_JUMP) or ins.group(cs.CS_GRP_CALL)
        for operand in ins.operands:
            if branch and operand.type == X86_OP_IMM:
                address = operand.imm
                if start <= address < end:
                    local.add(address)
                    if ins.group(cs.CS_GRP_CALL):
                        field = field_target(ins.address, ins.bytes, ins.imm_offset, address)
                        recursive.append((start, ins.address, field, address))
                    continue
                field = field_target(ins.address, ins.bytes, ins.imm_offset, address)
                kind = 'branch'
            elif operand.type == X86_OP_MEM and operand.mem.base == X86_REG_RIP:
                address = pc + operand.mem.disp
                field = field_target(ins.address, ins.bytes, ins.disp_offset, address)
                kind = 'rip'
            elif branch:
                indirect.append((start, ins.address, ins.mnemonic, ins.op_str))
                continue
            else:
                continue
            links.append((start, ins.address, field, kind, ins.mnemonic, operand.size, address))
    require(pc == end and local <= boundaries, f'partial decoding or invalid label {start:#x}')
    return len(boundaries), links, indirect, recursive


def address_name(address):
    return hex(address) if isinstance(address, int) else address


def outcomes(registry, starts):
    return dict(sorted(Counter(registry.function(a)[0] for a in starts).items()))


def symbol(elf, address):
    name = elf.section(address)
    if name == '.got':
        dest, kind = elf.got(address)
        if kind == 6:
            return 'import', dest, address, 'GLOB_DAT'
        return elf.section(dest), dest, address, 'RELATIVE'
    if name == '.plt':
        dest, slot = elf.plt(address)
        return 'import', dest, slot, 'JUMP_SLOT'
    return name, address, None, '-'


def rows(header, values):
    return ''.join('\t'.join(str(v) for v in row) + '\n' for row in [header, *values])


class Audit:
    def __init__(self, registry):
        self.r, self.elf = registry, registry.elf
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True
        self.report = {'target_sha256': SHA}
        self.edges, self.dynamic, self.pointers, self.calls = [], [], [], []
        self.functions, self.data = [], []

    def lane(self, lane):
        is_dep = lane == 'dependency'
        r, elf = self.r, self.elf
        starts = {s for s, w in r.code.items()
                  if w['component'] == 'storage' and bool(w.get('dependency')) == is_dep}
        expected, length = (457, 150685) if is_dep else (142, 114795)
        require(len(starts) == expected, f'{lane} changed denominator')
        instructions = size = masks = 0
        imports, events = Counter(), Counter()
        got, code, refs, static = {}, set(), set(), set()
        indirect, self_calls = [], []
        for start in sorted(starts):
            state, n, _, masked, equal = r.function(start)
            require(state == 'equal' and equal == n, f'source mismatch {start:#x}')
            nins, links, unresolved, local = decode(self.md, elf, start, n)
            size += n
            masks += masked
            instructions += nins
            indirect.extend(unresolved)
            self_calls.extend(local)
            for caller, ip, field, mode, mn, width, operand in links:
                section, dst, slot, kind = symbol(elf, operand)
                require(section, f'undecoded address {operand:#x}')
                if slot:
                    require(got.setdefault(slot, kind) == kind, f'inconsistent slot {slot:#x}')
                if section == '.text':
                    code.add(dst)
                elif section == 'import':
                    imports[dst] += 1
                elif section == '.bss':
                    require(elf.file.secs[section]['type'] == 8 and dst == 0x6500090 and slot == 0x64dfe90,
                            'unclassified writable object')
                    static.add(dst)
                else:
                    require(section in ('.data', '.data.rel.ro', '.rodata'), section)
                    base = r.covering(dst)
                    if mn != 'lea':
                        require(dst + width <= base + r.objects[base]['size'], f'data straddle {ip:#x}')
                    refs.add(dst)
                events[section] += 1
                self.edges.append((lane, hex(caller), hex(ip), hex(field), mode, mn, hex(operand),
                                   hex(slot) if slot else '-', kind, section, address_name(dst)))
        require(size == length, f'{lane} size')
        for item in indirect:
            self.dynamic.append((lane, hex(item[0]), hex(item[1]), *item[2:]))
        for item in self_calls:
            self.calls.append((lane, *map(hex, item)))
        require(all(start == dest for start, _, _, dest in self_calls), 'interior call')
        report = {
            'roots': len(starts), 'bytes': size, 'equal_bytes': size, 'masked_bytes_in_registry': masks,
            'instructions': instructions, 'indirect': len(indirect), 'self_calls': len(self_calls),
            'outward_operands': sum(events.values()), 'destinations': dict(sorted(events.items())),
            'slots': dict(sorted(Counter(got.values()).items())), 'imports': dict(sorted(imports.items())),
            'text_targets': len(code), 'text_status': outcomes(r, code), 'data_addresses': len(refs),
            'data_sections': dict(sorted(Counter(map(elf.section, refs)).items())),
            'bss': list(map(hex, sorted(static))),
        }
        through = self.tables(lane, refs, report)
        for a in sorted(starts | code | through):
            state, n, component, masked, raw = r.function(a)
            roles = [k for k, v in (('root', starts), ('text', code), ('pointer', through)) if a in v]
            self.functions.append((lane, hex(a), ','.join(roles), component, state, n, raw, masked))
        self.report[lane] = report

    def tables(self, lane, refs, report):
        """Walk only the data referenced by these callers. Stop at code pointers."""
        r, elf = self.r, self.elf
        depth = 0
        seen, through = set(), set()
        slots, missing = Counter(), set()
        direct, level = set(), set(refs)
        while level:
            pending, objects = set(), defaultdict(set)
            for address in sorted(level):
                try:
                    base = r.covering(address)
                except ValueError:
                    if not depth:
                        raise
                    missing.add(address)
                    continue
                if base not in seen:
                    objects[base].add(address)
            for a, addresses in sorted(objects.items()):
                seen.add(a)
                state, n, component, pointers = r.object(a)
                self.data.append((lane, depth, hex(a), elf.section(a), n, state, component, len(pointers),
                                  ','.join(map(hex, sorted(addresses)))))
                for slot in pointers:
                    kind, dest, *sym = elf.dyn[slot]
                    require(kind == 8 and not sym, f'named field {slot:#x}')
                    section = elf.section(dest)
                    slots[section] += 1
                    if section == '.text':
                        through.add(dest)
                        if depth == 0:
                            direct.add(dest)
                    else:
                        require(section in ('.rodata', '.data.rel.ro', '.data'), f'unmapped slot {slot:#x}')
                        pending.add(dest)
                    self.pointers.append((lane, depth, hex(a), hex(slot), kind, hex(dest), section))
            if not depth:
                report['direct_objects'] = len(seen)
                report['direct_pointer_targets'] = len(direct)
                report['direct_pointer_status'] = outcomes(r, direct)
            depth += 1
            level = pending
        report['all_objects'] = len(seen)
        report['data_status'] = dict(sorted(Counter(r.object(a)[0] for a in seen).items()))
        report['dynamic_fields'] = dict(sorted(slots.items()))
        report['pointer_targets'] = len(through)
        report['pointer_status'] = outcomes(r, through)
        report['missing_data'] = list(map(hex, sorted(missing)))
        return through

    def render(self):
        for lane in LANES:
            self.lane(lane)
        self.report['registered_data'] = inventory(self.r)
        self.report['controls'] = controls(self)
        return {
            'graph.json': json.dumps(self.report, indent=2) + '\n',
            'edges.tsv': rows(('lane', 'start', 'pc', 'field', 'mode', 'instruction', 'address',
                               'slot', 'binding', 'destination', 'target'), self.edges),
            'indirect.tsv': rows(('lane', 'start', 'pc', 'instruction', 'operand'), self.dynamic),
            'recursive.tsv': rows(('lane', 'start', 'pc', 'field', 'target'), self.calls),
            'slots.tsv': rows(('lane', 'depth', 'object', 'slot', 'relocation', 'target', 'section'), self.pointers),
            'functions.tsv': rows(('lane', 'start', 'role', 'owner', 'status', 'bytes', 'raw', 'mask'), self.functions),
            'data.tsv': rows(('lane', 'depth', 'address', 'section', 'bytes', 'status', 'owner',
                              'slots', 'references'), self.data),
        }


def inventory(registry):
    result = {}
    for lane in LANES:
        sizes, records, counts = Counter(), Counter(), Counter()
        for a, w in sorted(registry.objects.items()):
            if w.get('component') != 'storage' or bool(w.get('dependency')) != (lane == 'dependency'):
                continue
            state, length, _, fields = registry.object(a)
            require(state == 'equal', f'non-equal Storage data {a:#x}')
            section = w['section']
            sizes[section] += length
            records[section] += 1
            counts[section] += len(fields)
        result[lane] = dict(objects=sum(records.values()), bytes=sum(sizes.values()),
                            relative_or_named=sum(counts.values()),
                            by_section={s: dict(objects=records[s], bytes=sizes[s], slots=counts[s])
                                        for s in sorted(sizes)})
    return result


def controls(audit):
    """Perturb metadata, fields and slot bindings in memory, never the original files."""
    r, image = audit.r, audit.elf
    controls = []

    def rejects(label, check):
        try:
            check()
        except (ValueError, KeyError):
            controls.append(label)
        else:
            raise ValueError(f'accepted corrupted {label}')

    def slot(label, table, at, value, check):
        original = table[at]
        try:
            table[at] = value
            rejects(label, check)
        finally:
            table[at] = original

    def fresh_object(a):
        # Invalidate memoized object comparisons during fault injection.
        return Registry.object.__wrapped__(r, a)

    start = min(s for s, w in r.code.items() if w['component'] == 'storage' and not w.get('dependency'))
    code = r.code[start]
    body = r.source(code, code['end'] - start)[0]
    require(body == image.read(start, len(body)), 'control body')
    rejects('short FDE', lambda: image.extent(start, code['end'] - 1))
    rejects('shifted FDE', lambda: image.extent(start + 1, code['end']))
    for key, value in [('offset', -1), ('body_sha256', '0' * 64)]:
        slot('source ' + key, code['source'], key, value, lambda: r.source(code, len(body)))
    slot('wrong target', code, 'target_body_sha256', '0' * 64,
         lambda: Registry.function.__wrapped__(r, start))
    rejects('file read of .bss', lambda: image.read(0x6500090, 8))
    for address in (0x64f0190, 0x64f01c0, 0x648c7d0):
        require(r.object(address)[1] in (32, 40), 'control object')
        kind, dest = image.dyn[address]
        slot(f'moved {address:#x}', image.dyn, address, (kind, dest+1), lambda: fresh_object(address))
        slot(f'retyped {address:#x}', image.dyn, address, (6, 0, 'memcpy'), lambda: fresh_object(address))
    for at in (0x64df508, 0x64dfe90):
        image.got(at)
        slot(f'GOT {at:#x}', image.dyn, at, (6, 9, 'memcmp'), lambda: image.got(at))
    stub = 0x63f0a50
    name, at = image.plt(stub)
    require(name == '_Unwind_Resume', 'unwind import')
    slot('wrong PLT ordinal', image.jumps, at, (7, 0, name, 0), lambda: image.plt(stub))
    rejects('interior PLT entry', lambda: image.plt(stub+1))
    pc, field, dest = next((int(x[2], 16), int(x[3], 16), int(x[6], 16)) for x in audit.edges
                           if x[7] == '-' and x[4] == 'branch')
    enc = image.read(pc, field + 4 - pc)
    require(field_target(pc, enc, field - pc, dest) == field, 'control operand')
    for j in range(4):
        changed = bytearray(enc)
        changed[field - pc + j] ^= 1
        rejects('displacement byte ' + str(j), lambda: field_target(pc, changed, field-pc, dest))
    return controls


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    parser.add_argument('--write', action='store_true', help='update this packet after review')
    args = parser.parse_args()
    audit = Audit(Registry(Elf()))
    output = audit.render()
    for lane in LANES:
        r = audit.report[lane]
        require(not r['missing_data'], f"{lane} missing objects {r['missing_data']}")
        for category in ('text_status', 'pointer_status', 'direct_pointer_status'):
            require(set(r[category]) <= {'equal', 'normalized'}, f'{lane} missing function in {category}')
        require(set(r['data_status']) <= {'equal', 'pointers-only'}, f'{lane} non-equal data')
    print('node', SHA, 'capstone', cs.__version__)
    for path, text in output.items():
        if args.write:
            (HERE / path).write_text(text)
        else:
            require(text == (HERE / path).read_text(), f'changed {path}')
        print(digest(text.encode()), path)
    for lane in LANES:
        r = audit.report[lane]
        print(lane, r['roots'], 'roots', r['bytes'], 'equal bytes', r['instructions'], 'instructions')
        print(r['outward_operands'], 'outgoing operands', r['text_status'], r['pointer_status'],
              r['all_objects'], 'objects', r['indirect'], 'indirect transfers')
        print('registered data', audit.report['registered_data'][lane])
    print('rejected', len(audit.report['controls']), 'controls')


if __name__ == '__main__':
    main()
