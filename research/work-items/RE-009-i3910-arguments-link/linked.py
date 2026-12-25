"""Extract typed source graphs without calling the analysis libraries."""
from collections import defaultdict
import struct

from elf_records import location, only
from machine import (BASE, INIT, LOC, MUT, ONCE, SHIM, SLOT, STATE, VTABLE, Image, after, check, code,
                     digest, extent, i32, landing, lsda, predecessors, relative, rip, target)
from placement import offsets, resolve
from registration import ARC, CTOR, DROP, GLUE1, GLUE2, SLOW, STRICT, linked_registry
import sites
import source
from source import GETTER, POISON
from transition import RUST, record, run


def unwind(img, a):
    """For the two observed encodings collect the complete CIE, FDE and LSDA."""
    fde = img.frames[a]
    fr = img.frame(fde)
    cie = fde + 4 - i32(fr, 4)
    ci = img.frame(cie)
    table = lsda(img, a)[0]
    data = b''
    result = {}
    if table is not None:
        check(fr[16] == 4 and ci[9:14] == b'zPLR\0' and ci[18] == 0x9b, 'CIE augmentation')
        slot = cie + 19 + i32(ci, 19)
        result.update(personality=hex(relative(img, slot)), personality_slot=hex(slot))
        h = img.read(table, 5)
        # Single-byte ULEBs. The negative filter's empty type list occupies four bytes.
        if h[1] == 0x9b:
            check(h[2] < 128 and h[3] == 1 and h[4] < 128, 'LSDA filter')
            size = 3 + h[2] + 4
            check(img.read(table + 5 + h[4], size - 5 - h[4]) == b'\x7f' + bytes(size - 6 - h[4]),
                  'empty exception list')
        else:
            check(h[1:3] == b'\xff\x01' and h[3] < 128, 'LSDA without actions')
            size = 4 + h[3]
        data = img.read(table, size)
    else:
        check(fr[16] == 0 and ci[9:12] == b'zR\0', 'plain CIE')
    result.update(fde=fr.hex(), cie=ci.hex(), lsda=data.hex(), fde_va=hex(fde), cie_va=hex(cie),
                  lsda_va=hex(table) if table else None)
    return result


def normalize_unwind(u):
    fr, ci = [bytes.fromhex(u[k]) for k in ('fde', 'cie')]
    # Keep the record length, extent, all CFI and padding. Omit only placement-dependent words.
    ci = ci if fr[16] == 0 else ci[:19] + ci[23:]
    return ci, fr[:4] + fr[12:17] + fr[17+fr[16]:], u['lsda']


def rows(img, funcs, relas):
    result = {}
    for a, b in funcs.items():
        body = source.body(img, b, b + extent(img, b), relas)
        body['unwind'] = unwind(img, b)
        result[hex(a)] = body
    return result


def inline_force(img, a, args, loc, slot, drop, glue, load, call, handler, normal, cleanup):
    base, table = args
    fn = code(img, a)
    check(rip(fn[a + load]) == base + 24, 'same readiness word')
    g = only(sites.guards(fn, fn[a + load]))
    witness, values, _ = sites.capture(fn, predecessors(fn), int(g['slow'], 16), (base, table, loc, slot), 16)
    check(witness.address == a + call and sites.continuation(fn, after(witness), int(g['ready'], 16), values)
          == 'direct', 'same ready continuation')
    check(landing(img, a, witness) == f'{a + handler:#x}/0', 'force landing')
    check(relative(img, rip(fn[a + normal])) == drop and target(fn[a + cleanup]) == glue and
          relative(img, rip(code(img, glue)[glue + 7])) == drop, 'shared registration release')


def extract(path, variant, anchors, reference):
    data = path.read_bytes()
    img = Image(data)
    names, relas = source.functions(img), source.fields(img)
    symbols = defaultdict(set)
    for s in img.sections['.symtab'].iter_symbols():
        if s['st_size']:
            symbols[s['st_value']].add(s.name)  # Local symbol names need not be unique.

    def named(address, token):
        check(any(token in k for k in symbols[address]), 'missing symbol ' + token)

    def unique(token):
        return only(a for n, (a, _) in names.items() if token in n)

    inline = variant in ('layout', 'standard')
    base = only(a for n, (a, z) in names.items() if z == 32 and ('ARGUMENTS' in n or 'BUILD_MODE' in n))
    named(base, 'node115_base10build_mode9ARGUMENTS')
    init = relative(img, base)
    named(init, 'build_mode8from_env' if inline else 'FnOnce9call_once')
    check(img.read(base + 24, 4) == b'\x03\0\0\0', 'initial state')
    once = only(a for n, (a, _) in names.items() if 'futex' in n and 'Once4call' in n)
    owner = only(v for k, v in names.items() if 'OwnedDbDir21initialize_build_mode' in k and v[1] == 79)
    entries = dict(expose=names['read_base'], force_only=owner)
    read, force = [source.accessor(img, entries, role, base, once) for role in entries]
    table = int(read['table'], 16)
    check(force['table'] == read['table'] and struct.unpack('<QQQ', img.read(table, 24)) == (0, 8, 8),
          'single method table')
    shim, method = [relative(img, table + off) for off in (24, 32)]
    poison = relative(img, rip(code(img, method)[method + 72]))
    named(poison, 'lazy_lock14panic_poisoned')
    once_slot = rip(code(img, *owner)[int(force['call'], 16)])
    loc = only(rip(i) for i in code(img, *owner).values() if i.op_str.startswith('r8,'))
    check(location(img, loc) == record(RUST + 'once.rs', 219, 20), 'force location')
    scan, scan_size = names['scan']
    edges = [pc - scan for pc, i in code(img, scan, scan_size).items() if i.mnemonic == 'call'
             and img.dynamic.get(rip(i)) == (8, owner[0], '')]
    check(edges == [0x158b, 0x1596, 0x15e3], 'three live scan calls')
    ctor = unique('directory10OwnedDbDir3new17h')
    for role, dest in (('force_owned', owner[0]), ('acquire_owned', ctor)):
        a, z = names[role]
        jmp = only(code(img, a, z).values())
        check(jmp.mnemonic == 'jmp' and relative(img, rip(jmp)) == dest, 'typed export ' + role)
    arc = only(a for n, (a, _) in names.items() if 'ArcInner' in n and 'OwnedDbDir' in n and 'drop_in_place' in n)
    root = names['release_arc'][0]
    caller = code(img, *names['release_arc'])
    run(caller, root, 'push rax', 'mov qword ptr [rsp], rdi', 'lock dec qword ptr [rdi]',
        f'jne {root+20:#x}', 'mov rdi, rsp')
    slow = relative(img, rip(caller[root + 14]))
    named(slow, 'drop_slow')
    if variant == 'historical':
        strict = unique('singleton9Singleton3new')
        drop = unique('singleton..Singleton$u20$as')
        registry = unique('owned_db_home8registry5NAMES')
        check(target(code(img, ctor)[ctor + 0x1c0]) == strict, 'private singleton constructor')
    else:
        strict, drop, registry = linked_registry(img, names, ctor, arc)
    funcs = {GETTER: entries['expose'][0], ONCE: once, MUT: method, SHIM: shim, POISON: poison,
             INIT: init, CTOR: ctor, ARC: arc, SLOW: slow}
    by_value = names['release_directory'][0]
    locations = {'owner': owner[0], 'directory': by_value, 'base': base, 'table': table,
                 'registry': registry, 'strict': strict, 'drop': drop}
    if inline:
        glue1 = target(code(img, arc)[arc + 0xbb])
        glue2 = target(code(img, slow)[slow + 0xd5])
        glue3 = target(code(img, by_value)[by_value + 0xd3])
        for glue in (glue1, glue2, glue3):
            named(glue, 'Registration')
            named(glue, 'drop_in_place')
        funcs.update({GLUE1: glue1, GLUE2: glue2})
        for f, glue, guard, call, handler, normal, cleanup in [
            (arc, glue1, 12, 0x91, 0x9c, 0x32, 0xbb),
            (slow, glue2, 12, 0xae, 0xb9, 0x32, 0xd5),
            (by_value, glue3, 0x31, 0xac, 0xb4, 0x57, 0xd3)]:
            inline_force(img, f, (base, table), loc, once_slot, drop, glue, guard, call, handler, normal, cleanup)
        entry = names['shell_redirect'][0]
        wrap = relative(img, rip(code(img, *names['shell_redirect'])[entry]))
        named(wrap, 'publish15discard_wrapped')
        shell = code(img, wrap)
        check(img.read(rip(shell[wrap+0x1e]), 4) == b'2>&1', 'second needle')
        run(shell, wrap+0x25, 'mov esi, 4', 'mov rdx, r15', 'mov rcx, r14')
        named(target(shell[wrap+0x30]), 'Pattern15is_contained_in')
    else:
        for addr in (arc, slow):
            fn = code(img, addr)
            check(relative(img, rip(fn[addr + 8])) == owner[0] and relative(img, rip(fn[addr + 0x2a])) == drop,
                  'out-of-line force and release')
        check(relative(img, rip(code(img, by_value)[by_value + 0x30])) == owner[0], 'by-value release')
    refs = sorted((pc, pc+4+i32(img.read(pc, 4), 0)-base) for pc, k in relas.items()
                  if k == 2 and base <= pc+4+i32(img.read(pc, 4), 0) < base+32)
    expected = {entries['expose'][0]: [(2, 24), (13, 8), (20, 16), (32, 0), (54, 24), (95, 8), (102, 16)],
                owner[0]: [(2, 24), (18, 0), (40, 24)]}
    if inline:
        expected.update({arc: [(14, 24), (98, 0), (117, 24)], slow: [(14, 24), (127, 0), (146, 24)],
                         by_value: [(0x33, 24), (0x7d, 0), (0x90, 24)]})
    check(refs == sorted((a + off, n) for a, items in expected.items() for off, n in items),
          'full direct PC32 cell inventory')
    bodies = rows(img, funcs, relas)
    for row in bodies.values():
        if 'personality' in row['unwind']:
            named(int(row['unwind']['personality'], 16), 'rust_eh_personality')
    source_lines = {}
    for name, fn, path_suffix in (('argument', init, 'base/src/build_mode.rs'),
                                  ('directory', ctor, 'db/src/owned_db_home.rs')):
        lines = []
        for pc, ins in code(img, fn).items():
            if ins.mnemonic != 'lea' or rip(ins) not in img.dynamic:
                continue
            if img.dynamic[rip(ins)][0] != 8:
                continue
            loc = location(img, rip(ins))
            if loc['file'] == path_suffix:
                lines.append([pc-fn, loc['line'], loc['column']])
        source_lines[name] = lines
    check([line for _, line, _ in source_lines['argument']] == ([28, 30] if inline else [54, 56])
          and source_lines['directory'] == [[167, {'historical': 31, 'behavior': 34}.get(variant, 21), 9]],
          'supplied file / line control')
    bindings = {}
    if variant == 'layout':
        addrs = dict(funcs)
        addrs.update({BASE: base, BASE+8: base+8, BASE+16: base+16, STATE: base+24,
                      VTABLE: table, STRICT: strict, DROP: drop})
        for a, b in funcs.items():
            row = bodies[hex(a)]
            observed = offsets(b, bytes.fromhex(row['raw']), row['fields'])
            check(len(observed) == len(anchors[a]), 'relocation count')
            for (off, kind, addr), (need, typ, dest) in zip(observed, anchors[a]):
                check((off, kind) == (need, typ), 'field role')
                role = resolve(img, symbols, addrs, dest, addr, reference, once)
                binding = [hex(addr), role]
                check(bindings.setdefault(hex(dest), binding) == binding, 'inconsistent field target')
    return dict(sha256=digest(data), bodies=bodies, scan=edges, refs=len(refs),
                locations={k: hex(v) for k, v in locations.items()}, bindings=bindings, lines=source_lines)
