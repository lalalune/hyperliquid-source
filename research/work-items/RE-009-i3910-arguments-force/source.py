"""Extract independent witnesses from the eight linked, unexecuted Rust cdylibs."""
import bisect
import struct
import release

from elf_records import location, only
from machine import (BASE, VTABLE, INIT, MUT, ONCE, SHIM, Image, after, check, code, digest, extent, i32,
                     lsda, predecessors, relative, rip, text)
from sites import capture, guards
from transition import POISON, RUST, record

GETTER = 0x1560a40


def functions(img):
    return {s.name: (s['st_value'], s['st_size']) for s in img.sections['.symtab'].iter_symbols()
            if s['st_size'] > 0}


def fields(img):
    return {pc: info & 0xffffffff for pc, info, _ in
            struct.iter_unpack('<QQq', img.sections['.rela.text'].data())}


def masked(raw, offsets):
    out = bytearray(raw)
    for pos, kind in offsets:
        check(0 <= pos <= len(raw) - 4 and kind in (2, 4, 9), 'compiler relocation')
        out[pos:pos + 4] = bytes(4)
    return bytes(out)


def pcs(img, addr):
    return [[a - addr, b - addr, c - addr if c else None, d] for a, b, c, d in lsda(img, addr)[1]]


def body(img, start, end, relas):
    check(extent(img, start) == end - start, 'compiler FDE size')
    offsets = [[pc - start, relas[pc]] for pc in sorted(relas) if start <= pc < end]
    raw = img.read(start, end - start)
    return dict(start=hex(start), size=len(raw), raw=raw.hex(), fields=offsets,
                masked=digest(masked(raw, offsets)), sites=pcs(img, start))


def accessor(img, names, who, base, once):
    start, size = names[who]
    fn = code(img, start, size)
    ops = list(fn.values())
    cells = [rip(i) - base for i in ops if rip(i) is not None and base <= rip(i) < base + 32]
    check(cells == ([24, 0, 24] if who == 'force_only' else [24, 8, 16, 0, 24, 8, 16]), who + ' references')
    check(ops[0].mnemonic == 'mov' and rip(ops[0]) == base + 24, 'guard')
    guard = only(guards(fn, ops[0]))
    cold = fn[int(guard['slow'], 16)]
    check(text(cold) == 'sub rsp, 0x18', 'stack reservation')
    tbl = only(rip(i) for i in ops if i.mnemonic == 'lea' and i.op_str.startswith('rcx,'))
    loc = only(rip(i) for i in ops if i.mnemonic == 'lea' and i.op_str.startswith('r8,'))
    call = only(i for i in ops if i.mnemonic == 'call')
    check(relative(img, rip(call)) == once and location(img, loc) == record(RUST + 'once.rs', 219, 20),
          'caller forward linkage')
    witness, _, args = capture(fn, predecessors(fn), after(cold), (base, tbl, loc, rip(call)), 24)
    check(witness.address == call.address and text(fn[after(call)]) == 'add rsp, 0x18', 'force return')
    for pc in (int(guard['ready'], 16), after(fn[after(call)])):
        if who == 'expose':
            for reg, off in (('rax', 8), ('rdx', 16)):
                i = fn[pc]
                check(i.mnemonic == 'mov' and i.op_str.startswith(reg + ',') and rip(i) == base + off,
                      'String view')
                pc = after(i)
        check(text(fn[pc]) == 'ret', 'caller exit')
    return dict(start=hex(start), size=size, uses=cells, table=hex(tbl), **args)


def primary(img):
    names = functions(img)
    base = only(a for n, (a, size) in names.items() if 'build_mode9ARGUMENTS' in n and size == 32)
    init = relative(img, base)
    once = only(a for n, (a, size) in names.items() if 'futex' in n and 'Once4call' in n)
    check(img.read(base + 24, 4) == b'\x03\0\0\0' and
          init == only(a for n, (a, size) in names.items() if 'build_mode16argument_summary' in n),
          'linked initializer')
    read, drop = [accessor(img, names, who, base, once) for who in ('expose', 'force_only')]
    check(read['table'] == drop['table'], 'shared FnMut table')
    table = int(read['table'], 16)
    check(struct.unpack('<QQQ', img.read(table, 24)) == (0, 8, 8), 'compiler table layout')
    shim, method = [relative(img, table + off) for off in (24, 32)]
    for ptr in (shim, method):
        symbol = only(n for n, (a, size) in names.items() if a == ptr)
        check(all(k in symbol for k in ('call_once_force', 'LazyLock', 'String')), 'callback type')
    method_ins = code(img, method)
    check(location(img, rip(method_ins[method + 59])) == record(RUST + 'once.rs', 219, 49), 'unwrap')
    poison = relative(img, rip(method_ins[method + 72]))
    check(poison == only(a for n, (a, _) in names.items() if 'lazy_lock14panic_poisoned' in n),
          'poison target')
    relas = fields(img)
    focus = ((GETTER, names['expose'][0]), (ONCE, once), (MUT, method), (SHIM, shim), (INIT, init), (POISON, poison))
    records = {hex(va): body(img, a, a + extent(img, a), relas) for va, a in focus}
    return dict(base=hex(base), read=read, discard=drop, bodies=records)


def variants(folder):
    out = {}
    for mode in ('read', 'plain', 'explicit'):
        img = Image((folder / mode / 'probe/libprobe.so').read_bytes())
        names = functions(img)
        start, size = names['expose' if mode == 'read' else 'force_only']
        base = only(a for n, (a, z) in names.items() if 'build_mode9ARGUMENTS' in n and z == 32)
        ops = list(code(img, start, size).values())
        call = only(i for i in ops if i.mnemonic == 'call')
        check(relative(img, rip(call)) == only(a for n, (a, _) in names.items()
                                              if 'futex' in n and 'Once4call' in n), 'variant Once slot')
        flag = text(ops[ops.index(call) - 1])
        if mode == 'read':
            check('force_only' not in names and size == 107, 'reading control')
            accessor(img, names, 'expose', base, relative(img, rip(call)))
        elif mode == 'plain':
            check(flag == 'xor esi, esi' and rip(ops[0]) != base + 24, 'plain Once control')
        else:
            check(flag == 'mov esi, 1' and relative(img, rip(ops[0])) == base and
                  text(ops[1]) == 'mov eax, dword ptr [rdi + 0x18]', 'explicit force GOT control')
            tables = {rip(i) for name in ('expose', 'force_only') for i in code(img, *names[name]).values()
                      if i.mnemonic == 'lea' and i.op_str.startswith('rcx,')}
            check(len(tables) == 2 and len({relative(img, t + 32) for t in tables}) == 2,
                  'two closure instances')
        out[mode] = dict(size=size, force=flag, direct_guard=rip(ops[0]) == base + 24)
    return out


def active(path):
    img = Image(path.read_bytes())
    cells, funcs = {}, {}
    for sym in img.sections['.symtab'].iter_symbols():
        name, size, address = sym.name, sym['st_size'], sym['st_value']
        if sym['st_info']['type'] == 'STT_FUNC' and size:
            funcs[address] = (name, size)
        if 'BUILD_MODE' in name or 'ARGUMENTS' in name:
            role = only(key for key in ('node115_db', 'node115_base', 'node115_checkpoint_discovery') if key in name)
            check(size == 32 and img.read(address + 24, 4) == b'\x03\0\0\0', 'live source cell')
            cells[address] = dict(crate=role, init_bytes=extent(img, relative(img, address)), refs=[])
    order = sorted(funcs)
    for at, k in sorted(fields(img).items()):
        if k != 2:
            continue
        to = at + 4 + i32(img.read(at, 4), 0)
        for addr, cell in cells.items():
            if addr <= to < addr + 32:
                p = order[bisect.bisect_right(order, at) - 1]
                name, size = funcs[p]
                check(p <= at < p + size, 'reference owner')
                # v0 generics may also include the callback's name. Select the outer function.
                roles = ('read_base', 'scan_markers', 'matches_kind', 'initialize_build_mode',
                         'force_owned', 'cached_arguments')
                role = min((k for k in roles if k in name), key=name.index)
                cell['refs'].append([role, at - p, to - addr])
    check(all(c['refs'] for c in cells.values()), 'unreferenced cells')
    return sorted(cells.values(), key=lambda c: c['crate'])


def shared_gate(img):
    """Follow both real exports through the same receiver, table, method and poison edge."""
    names = functions(img)
    addr = only(a for n, (a, z) in names.items() if 'node115_base' in n and 'ARGUMENTS' in n and z == 32)
    once = only(a for n, (a, z) in names.items() if 'futex' in n and 'Once4call' in n)
    owner = only(v for k, v in names.items() if 'OwnedDbDir21initialize_build_mode17h' in k)
    entries = dict(expose=names['read_base'], force_only=owner)
    read, discard = [accessor(img, entries, who, addr, once) for who in entries]
    check(read['table'] == discard['table'], 'integrated method table')
    table = int(read['table'], 16)
    check(struct.unpack('<QQQ', img.read(table, 24)) == (0, 8, 8), 'integrated vtable layout')
    shim, method = [relative(img, table + off) for off in (24, 32)]
    ins = code(img, method)
    poison = relative(img, rip(ins[method + 72]))
    check(location(img, rip(ins[method + 59])) == record(RUST + 'once.rs', 219, 49), 'integrated unwrap')
    check(poison == only(a for n, (a, z) in names.items() if 'lazy_lock14panic_poisoned' in n),
          'integrated poison')
    init = relative(img, addr)
    check(extent(img, init) == 2598 and any('FnOnce9call_once' in n and a == init for n, (a, _) in names.items()),
          'active argument closure')
    relas = fields(img)
    focus = ((GETTER, entries['expose'][0]), (ONCE, once), (MUT, method), (SHIM, shim), (POISON, poison))
    records = {hex(va): body(img, a, a + extent(img, a), relas) for va, a in focus}
    return dict(base=hex(addr), read=read, discard=discard, callback=hex(init), bodies=records)


def extract(folder):
    img = Image((folder / 'both/probe/libprobe.so').read_bytes())
    result = primary(img)
    result['controls'] = variants(folder)
    result['active'] = {cfg: active(folder / 'active' / (cfg + '.so')) for cfg in ('standalone', 'owner', 'shared', 'integrated')}
    result['release'] = {}
    for cfg in ('standalone', 'owner', 'integrated'):
        image = Image((folder / 'active' / (cfg + '.so')).read_bytes())
        result['release'][cfg] = release.linked(image, functions(image), cfg)
        if cfg == 'integrated':
            result['gate'] = shared_gate(image)
    return result


def compare(img, evidence):
    check(evidence['discard']['uses'] == [24, 0, 24] and evidence['read']['uses'] == [24, 8, 16, 0, 24, 8, 16],
          'typed payload read control')
    getter = accessor(img, {'expose': (GETTER, extent(img, GETTER))}, 'expose', BASE, ONCE)
    check(getter['table'] == hex(VTABLE), 'getter targets same method table')
    for a, n in ((GETTER, 10), (ONCE, 10), (MUT, 3), (SHIM, 3), (INIT, 54), (POISON, 3)):
        row = evidence['bodies'][hex(a)]
        raw, offsets = bytes.fromhex(row['raw']), row['fields']
        check(len(offsets) == n and len(raw) == row['size'] == extent(img, a), 'compiler dimensions')
        target = img.read(a, len(raw))
        check(masked(raw, offsets) == masked(target, offsets) and digest(masked(raw, offsets)) == row['masked'],
              'compiler masked equality')
        check(pcs(img, a) == row['sites'], 'call-site ranges')
        print('BODY', hex(a), 'bytes', len(raw), 'raw equal', sum(x == y for x, y in zip(raw, target)),
              'fields', len(offsets), 'fixed equal', len(raw) - 4 * n, 'LSDA rows', len(row['sites']))
    gate = evidence['gate']
    check(gate['read']['table'] == gate['discard']['table'] and
          all(gate[who]['uses'] == evidence[who]['uses'] for who in ('read', 'discard')),
          'integrated read vs discard')
    for a in (GETTER, ONCE, MUT, SHIM, POISON):
        row = gate['bodies'][hex(a)]
        reference = evidence['bodies'][hex(a)]
        check(all(row[k] == reference[k] for k in ('fields', 'masked', 'sites', 'size')),
              'integrated comparison dimensions')
        raw = bytes.fromhex(row['raw'])
        check(len(raw) == row['size'] and masked(raw, row['fields']) == masked(
            img.read(a, len(raw)), row['fields']), 'integrated comparison bytes')
        print('INTEGRATED', hex(a), 'raw equal', sum(x == y for x, y in zip(raw, img.read(a, len(raw)))),
              'fixed equal', len(raw) - len(row['fields']) * 4)
    for name, expected in [('standalone', [2598, 2598, 46]), ('owner', [2598, 46]), ('shared', [2598]), ('integrated', [2598])]:
        cells = evidence['active'][name]
        check([r['init_bytes'] for r in cells] == expected, 'active link result')
        print('SOURCE', name, [(r['crate'], r['init_bytes'], len(r['refs'])) for r in cells])
    check(evidence['release']['integrated'] == dict(force_owned=[0], release_directory=[48],
          scan=[5446, 5457, 5538], arc_size=179, arc_force=8, arc_landing=114), 'directory probe')
    print('PASS feature-enabled directory and last Arc release, three scan calls, one base cell')
