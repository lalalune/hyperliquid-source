"""Link rmp-serde numeric dispatch using external users of the same visitor."""
import argparse
import bisect
from collections import Counter, defaultdict
import csv
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import struct

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
INPUT = HERE.with_name('RE-002-node115-rmp-serde-any-num-census')
TABLES = HERE.with_name('RE-002-node115-rmp-tables-link')
VISIT = runpy.run_path(str(HERE.with_name('RE-002-node115-serde-visitor-link')/'rebuild.py'))
PRIOR = VISIT['PRIOR']
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
EOF = b'failed to fill whole buffer'
DESC = struct.pack('<QQQ', 0, len(EOF), 37)


def digest(data):
    return sha256(data).hexdigest()


def require(result, tag):
    if not result:
        raise ValueError(tag)


def extract(deps, names):
    found = {}
    for path in sorted(deps.glob('*anynum*.rcgu.o')):
        raw = path.read_bytes()
        if not raw.startswith(b'\x7fELF') or b'.rela.rodata._ZN9rmp_serde6decode' not in raw:
            continue
        obj = ELFFile(BytesIO(raw))
        symbols = obj.get_section_by_name('.symtab')
        for name in sorted(names):
            text = obj.get_section_by_name('.text.'+name)
            if not text:
                continue
            body = text.data()
            fields = []
            for r in obj.get_section_by_name('.rela.text.'+name).iter_relocations():
                off, kind, add = r['r_offset'], r['r_info_type'], r['r_addend']
                require(body[off:off+4] == bytes(4) and add == -4, 'unplaced field')
                sym = symbols.get_symbol(r['r_info_sym'])
                if kind == 4:
                    role = re.search(r'Visitor\d+visit_(\w+)17h[0-9a-f]+E$', sym.name)
                    require(role and 'serde_core2de' in sym.name, ('unexpected call', sym.name))
                    role = role.group(1)
                else:
                    require(kind == 2 and not sym['st_value'], 'local data')
                    section = obj.get_section(sym['st_shndx'])
                    if section.name == '.rodata.'+name:
                        role = 'table'
                    else:
                        require(section.data() == DESC, 'error descriptor')
                        ptr, = obj.get_section_by_name('.rela'+section.name).iter_relocations()
                        lit = symbols.get_symbol(ptr['r_info_sym'])
                        require((ptr['r_offset'], ptr['r_info_type'], ptr['r_addend'], lit['st_value'])
                                == (0, 1, 0, 0), 'absolute pointer')
                        require(obj.get_section(lit['st_shndx']).data() == EOF, 'literal')
                        role = 'eof'
                fields.append((off, kind, add, role))
            roles = [f[-1] for f in fields]
            require(roles[0] == 'table' and roles.count('table') == roles.count('eof') == 1, 'data roles')
            result = body, fields
            require(found.setdefault(name, result) == result, 'conflicting objects')
    require(set(found) == names, 'incomplete object set')
    return found


def parent_sites(code, base, ends, wanted, got, visitors, errors):
    # Byte patterns only narrow the search. Decode the full containing FDE from
    # the beginning to exclude false edges in immediates or other instructions.
    starts = sorted(ends)
    candidates = set()

    def dest(pos):
        return pos + 4 + struct.unpack_from('<i', code, pos-base)[0]

    for m in re.compile(b'\xff[\x15\x25]').finditer(code, 0, len(code)-3):
        site = base + m.start()
        if dest(site+2) in got:
            idx = bisect.bisect_right(starts, site) - 1
            if idx >= 0 and site + 6 <= ends[starts[idx]]:
                candidates.add(starts[idx])
    for m in re.compile(b'[\x48-\x4f]\x8b[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]').finditer(code, 0, len(code)-3):
        site = base + m.start()
        if dest(site+3) in got:
            idx = bisect.bisect_right(starts, site) - 1
            if idx >= 0 and site + 7 <= ends[starts[idx]]:
                candidates.add(starts[idx])
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start in sorted(candidates - wanted):
        parents, witnesses, literals = {}, {}, {}
        raw = code[start-base:ends[start]-base]
        stop = start
        loads = {}
        for site, size, op, _ in decoder.disasm_lite(raw, start):
            stop = site + size
            off = site - start
            if size == 6 and op in ('call', 'jmp') and raw[off:off+2] in (b'\xff\x15', b'\xff\x25'):
                slot = dest(site+2)
                if slot in got:
                    parents[got[slot]] = site, slot
            if size == 7 and op == 'mov' and 0x48 <= raw[off] <= 0x4f and raw[off+1] == 0x8b and raw[off+2] & 0xc7 == 5:
                slot = dest(site+3)
                if slot in got:
                    loads[got[slot]] = site, slot
            if size == 5 and op in ('call', 'jmp') and raw[off] in (0xe8, 0xe9):
                callee = dest(site+1)
                if callee in visitors:
                    witnesses[callee] = site
            if size == 7 and op == 'lea' and 0x48 <= raw[off] <= 0x4f and raw[off+2] & 0xc7 == 5:
                addr = dest(site+3)
                if addr in errors:
                    literals[addr] = site
        if stop != ends[start] or len(literals) != 1 or not witnesses:
            continue
        tables = {visitors[v] for v in witnesses}
        if len(tables) > 2:
            continue
        descriptor, = literals
        for child, (site, slot) in {**loads, **parents}.items():
            for vtable in sorted(tables):
                peers = sorted((va, pc) for va, pc in witnesses.items() if visitors[va] == vtable)
                yield child, (abs(child-start), start, site, slot, vtable, descriptor,
                              literals[descriptor], peers, len(tables), child not in parents,
                              sorted(pc for pc, _ in parents.values()).index(site) if child in parents else None)


def replay(deps, visitor_deps):
    data = (ROOT/PRIOR['TARGET']).read_bytes()
    require(digest(data) == TARGET, 'node #115')
    text, ro, relro, rel_map, _, ends = PRIOR['load_node115_elf'](data)
    base = text['address']
    code = data[text['offset']:text['offset']+text['size']]

    def native(start):
        return code[start-base:ends[start]-base]

    sources, methods, ctors = VISIT['load_methods'](visitor_deps)
    slot, template = VISIT['fixed_targets'](data, ro, rel_map, native)
    tables = {}
    descriptions = {}
    methods_at = defaultdict(list)
    for ctor, (body, fields) in ctors.items():
        require(VISIT['compare'](body, native(ctor), fields)['relocation_qualified'], 'constructor')
    for address, method in sorted(methods.items()):
        body, fields = sources[address]
        raw = native(address)
        bindings = tuple(address + off - add + struct.unpack_from('<i', raw, off)[0]
                         for off, _, add in fields)
        vtable, got, shim, message, error = bindings
        info = PRIOR['resolve_expected_vtable'](data, text, ro, relro, rel_map, ends, vtable)
        require(info, 'Expected vtable')
        descriptions[vtable] = info['expected']
        require(native(shim) == bytes.fromhex('488b07488b4f08488b49184889c7ffe1'), 'Display')
        require(got == slot and message == template and error in ctors, 'visitor references')
        require(VISIT['place']((body, fields), address, bindings) == raw, 'visitor body')
        tables[address] = vtable
        methods_at[vtable, method].append(address)
    raw_offset = ro['offset'] - ro['address']
    desc_offset = relro['offset'] - relro['address']
    descriptors = {addr for addr, ptr in rel_map.items()
                   if ro['address'] <= ptr <= ro['address']+ro['size']-len(EOF)
                   and relro['address'] <= addr <= relro['address']+relro['size']-len(DESC)
                   and data[raw_offset+ptr:raw_offset+ptr+len(EOF)] == EOF
                   and data[desc_offset+addr+8:desc_offset+addr+24] == DESC[8:]}
    require(len(descriptors) == 11, 'error descriptor count')
    path = TABLES/'placements.tsv'
    require(digest(path.read_bytes()) == 'f6f8019b8481004633e8e0c3649f71e4a59ef34fad56f6c215261e60a998fac0',
            'dispatch table locations')
    rows = {int(r['start'], 16):r for r in csv.DictReader(path.read_text(encoding="utf-8").splitlines(), delimiter='\t')}
    jump_data = (TABLES/'linked-tables.bin').read_bytes()
    census = json.loads((INPUT/'census.json').read_bytes())
    require(census['target_sha256'] == TARGET and census['window_count'] == 1117, 'input cohort')
    windows = {w['start']:w for w in census['windows']}
    objects = extract(deps, {w['source_symbol'] for w in windows.values()})
    require(len(objects) == 56 and not set(windows).intersection(methods), 'disjoint callees')
    slots = {slot:v for slot, v in rel_map.items() if v in windows}
    parents = defaultdict(list)
    for start, evidence in parent_sites(code, base, ends, set(windows), slots, tables, descriptors):
        parents[start].append(evidence)

    # Select one complete placement without consulting the tested instruction
    # bytes. A failed nearest caller or missing method never gets a second try.
    plan = {}
    excluded = {}
    stats = Counter()
    for start, w in sorted(windows.items()):
        raw, fields = objects[w['source_symbol']]
        require(ends[start] == w['end'] == start+len(raw) and digest(raw) == w['source_body_sha256'],
                w['id'])
        require([f[:3] for f in fields] == [(r['offset'], r['type'], r['addend']) for r in w['relocations']],
                'source relocation shape')
        row = rows[start]
        jmp = int(row['table'], 16)
        begin = int(row['table_offset'])
        switch = jump_data[begin:begin+132]
        require(row['cells'] == '33' and row['id'] == w['id'] and digest(switch) == row['table_sha256']
                and switch == data[raw_offset+jmp:raw_offset+jmp+132], 'dispatch data')
        if not parents[start]:
            excluded[w['id']] = 'no caller binding'
            continue
        sites = [p for p in parents[start] if not p[9]] or parents[start]
        singles = [p for p in sites if p[8] == 1]
        if singles:
            pick = min(singles)
        else:
            # Two visitors in one FDE. A key/index decoder handles unsigned
            # values in line. A value decoder calls their default methods.
            nearest = min(p[:2] for p in sites)
            pairs = [p for p in sites if p[:2] == nearest]
            active = {role for _, kind, _, role in fields if kind == 4}
            possible = [p for p in pairs if all(methods_at[p[4], role] for role in active)]
            if len(possible) > 1:
                def consistent(p):
                    names = {methods[x] for x, _ in p[7]}
                    if 'u64' in active:
                        return 'bytes' in names and bool(names & {'str', 'borrowed_str'})
                    return {'seq', 'map'} <= names and 'bytes' not in names
                possible = [p for p in possible if consistent(p)]
            # A container invokes a second nested container. LLVM lays out
            # the two newtype arms in reverse order of their numeric dispatches.
            if len(possible) == 2 and pairs[0][10] in (0, 1):
                newtypes = [(site, p) for p in possible for va, site in p[7] if methods[va] == 'newtype_struct']
                if len(newtypes) == 2 and newtypes[0][1] != newtypes[1][1]:
                    possible = [sorted(newtypes, reverse=True)[pairs[0][10]][1]]
            if len(possible) != 1:
                excluded[w['id']] = 'unresolved visitor pair'
                continue
            pick, = possible
        _, caller, site, slot, vt, error, lea, witnesses, groups, load, ordinal = pick
        roles = {'table':jmp, 'eof':error}
        ambiguous = []
        for off, kind, add, method in fields:
            if method in roles:
                continue
            options = methods_at[vt, method]
            if not options:
                break
            if len(options) > 1:
                ambiguous.append(method)
            roles[method] = min(options, key=lambda x: (min(abs(x-t) for t, _ in witnesses), x))
        else:
            buf = bytearray(raw)
            for off, kind, add, method in fields:
                struct.pack_into('<i', buf, off, roles[method]+add-start-off)
            plan[start] = (bytes(buf), roles, pick, ambiguous)
            continue
        excluded[w['id']] = 'missing method'
    # A distant caller can retain an equivalent visitor from another codegen
    # unit. Use its Expected text to enumerate alternate, complete method sets.
    # Bind the EOF record independently on both sides of the measured code.
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    neighboring = []
    missing = [a for a, w in windows.items() if w['id'] in excluded]
    for a, end in sorted(ends.items()):
        if not missing or a in windows or not (min(missing)-65536 <= a < max(missing)+65536):
            continue
        body = native(a)
        for pc, size, op, _ in decoder.disasm_lite(body, a):
            pos = pc - a
            if op == 'lea' and size == 7 and 0x48 <= body[pos] <= 0x4f and body[pos+2] & 0xc7 == 5:
                p = pc + size + struct.unpack_from('<i', body, pos+3)[0]
                if p in descriptors:
                    neighboring.append((pc, p))
    finite = []
    alternatives = {}
    for start in sorted(missing):
        w = windows[start]
        choices = parents[start]
        raw, fields = objects[w['source_symbol']]
        active = {role for off, kind, add, role in fields if kind == 4}
        if not choices:
            continue
        choices = [p for p in choices if p[8] == 1 or
                   (descriptions[p[4]] in ('field identifier', 'variant identifier')) == ('u64' not in active)]
        if len(choices) != 1:
            continue
        pick, = choices
        prior_vt = pick[4]
        description = descriptions[prior_vt]
        left = max((item for item in neighboring if item[0] < start), default=None)
        right = min((item for item in neighboring if item[0] >= ends[start]), default=None)
        if not left or not right or left[1] != right[1] or right[0]-left[0] > 65536:
            continue
        candidates = []
        for vt in sorted(descriptions):
            if vt == prior_vt or descriptions[vt] != description:
                continue
            if not all(len(methods_at[vt, role]) == 1 for role in active):
                continue
            roles = {'table':int(rows[start]['table'],16), 'eof':left[1]}
            roles.update({role:methods_at[vt, role][0] for role in sorted(active)})
            buf = bytearray(raw)
            for off, kind, add, role in fields:
                struct.pack_into('<i', buf, off, roles[role]+add-start-off)
            candidates.append((vt, roles, bytes(buf)))
        info = dict(caller_table=prior_vt, description=description, eof_witnesses=[left, right])
        if len(candidates) == 1:
            vt, roles, out = candidates[0]
            alternatives[start] = info
            plan[start] = (out, roles, pick[:4]+(vt,)+pick[5:], [])
            del excluded[w['id']]
        else:
            finite.append((start, pick, info, candidates))
    finite_data = bytearray()
    trials = []
    for start, pick, info, candidates in finite:
        target = native(start)
        matches = [(vt, roles, out) for vt, roles, out in candidates if out == target]
        item = dict(id=windows[start]['id'], caller=pick[1], reference=pick[2], **info,
                    options=[(v, digest(b)) for v, _, b in candidates], matches=len(matches))
        if len(matches) == 1:
            vt, roles, out = matches[0]
            item.update(offset=len(finite_data), length=len(out), vtable=vt, addresses=roles, sha256=digest(out))
            finite_data.extend(out)
        trials.append(item)
    print('alternate copies', len(alternatives), 'finite', len(trials), sum(len(x['options']) for x in trials),
          Counter(x['matches'] for x in trials), len(finite_data))
    records = []
    misses = []
    archive = bytearray()
    for start, (out, roles, pick, ambiguous) in sorted(plan.items()):
        w = windows[start]
        _, caller, site, slot, vt, error, lea, witnesses, groups, load, ordinal = pick
        before, fields = objects[w['source_symbol']]
        target = native(start)
        wrong = [i for i, (a,b) in enumerate(zip(out, target, strict=True)) if a != b]
        old = sum(a == b for a,b in zip(before, target, strict=True))
        require(old == w['raw_equal_bytes'], 'prior comparison')
        item = dict(id=w['id'], start=start, length=len(out), unlinked_sha256=digest(before),
                    symbol=w['source_symbol'], prior_equal=old, caller=caller, reference=site, kind="load" if load else "branch", branch_index=ordinal,
                    got=slot, parent_tables=groups, expected_vtable=vt, eof_site=lea, other_methods=witnesses,
                    addresses=roles, nearest_copy=ambiguous, sha256=digest(out))
        if start in alternatives:
            item['alternate'] = alternatives[start]
        if wrong:
            misses.append(dict(item, differing_offsets=wrong, candidate=out.hex()))
            continue
        for off, _, add, role in fields:
            require(struct.pack('<i', roles[role]+4+add-start-off) != target[off:off+4], 'shift control')
        stats.update(placements=1, fields=len(fields), prior_equal=old, equal=len(out),
                     selected_copy=int(bool(ambiguous)), loads=int(load), two_visitors=int(groups == 2),
                     multiple_callers=int(len({p[1] for p in parents[start]}) > 1))
        records.append(dict(item, offset=len(archive)))
        archive.extend(out)
    require(len(records)+len(misses)+len(excluded) == 1117, 'partition')
    print(stats, 'wrong',len(misses), 'skip', Counter(excluded.values()))
    report = dict(target_sha256=TARGET, linked_sha256=digest(archive), stats=stats,
                  records=records, failures=misses, unresolved=excluded)
    return {'linked-code.bin':bytes(archive), 'finite-code.bin':bytes(finite_data),
            'finite-comparison.json':(json.dumps(dict(target_sha256=TARGET, trials=trials), indent=2)+'\n').encode(),
            'linked-comparison.json':(json.dumps(report, indent=2)+'\n').encode()}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('number_objects', type=Path)
    parser.add_argument('visitor_objects', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, data in replay(args.number_objects, args.visitor_objects).items():
        path = HERE/name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, name)
        print(digest(data), name)
