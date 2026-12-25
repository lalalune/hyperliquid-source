"""Validate the dependencies reached from the #115 Action personality and exception filters."""
from pathlib import Path
import struct
import subprocess

from compare import CLEANUP, PERSONALITY, digest, object_frame, placed, read, rel, require, uw


def dynamic(t):
    names = [name for name, _, _ in t._symtab('.dynsym', '.dynstr')]
    targets = {}
    for section in ('.rela.dyn', '.rela.plt'):
        s = t.secs[section]
        for loc, info, add in struct.iter_unpack('<QQq', read(t, section, s['address'], s['size'])):
            if info == 8:
                targets[loc] = add
            elif info & 0xffffffff in (6, 7) and not add:
                targets[loc] = names[info >> 32]
    require(targets[PERSONALITY] == 0x5cad7b0 and targets[CLEANUP] == 0x1680cab, 'runtime slots')
    return targets


def bind(o, i, off, n, va, name, t):
    require(t.fdes[va]['end'] == va + n, 'runtime FDE range')
    b, fields = o.body(i, off, n)
    require(all(w == 4 for _, w in fields) and uw.same_code(b, fields, t.body(va, n)), name + ' body')
    f, g = o.frame(i, off), t.frame(va)
    require(f is not None and not uw.differences(f, g), name + ' unwind')
    src = object_frame(o, i, off)
    status, _, _, _ = placed(t, g, src)
    require(status == 'equal', name + ' physical records')
    return dict(name=name, va=hex(va), n=n, unlinked=src, fields=len(fields),
                raw_equal=sum(x == y for x, y in zip(b, t.body(va, n))),
                compiled_body=digest(b), target_body=digest(t.body(va, n)),
                cie=hex(g['cie_va']), fde=hex(g['fde']), lsda=hex(g['lsda_va'] or 0),
                resolved={})


def pointer(t, va, off):
    return va + off + 4 + rel(t.body(va+off, 4), 0)


def vtable(t, slots, o, sec, va):
    """Two 48-byte Rust trait objects with three relative function entries each."""
    data = o.section(sec)
    require(len(data) == 48 and read(t, '.data.rel.ro', va, 48) == data, 'vtable extents and scalar fields')
    entries = o.relocations(sec)
    require(sorted(entries) == [24, 32, 40], 'vtable methods')
    result = {}
    for off, (kind, idx, add) in entries.items():
        require(kind == 1 and add == 0, 'absolute vtable R_X86_64_64')
        name, typ, code, start, n = o.syms[idx]
        if typ == 3:  # The object may refer to a section symbol instead of STT_FUNC.
            name, typ, code, start, n = next(e for e in o.syms if e[1:4] == (2, code, start))
        require(typ == 2 and n == 12, 'personality thunk extent')
        loc = slots[va+off]
        method = bind(o, code, start, n, loc, o.text(name), t)
        (field, (k, sym, bias)), = o.relocations(code).items()
        target = pointer(t, loc, field-start)
        require(k == 9 and bias == -4 and slots[target] == o.symbol(sym), 'unwind base import')
        method['resolved'][field-start] = [hex(target), slots[target]]
        require(len(method['resolved']) == method['fields'] == 1, 'thunk fields')
        result[off] = method
    return result


def check(t):
    slots = dynamic(t)
    expected = {0x5cad7b0: 'rust_eh_personality', 0x1680cab: 'panic_in_cleanup',
                0x1680e23: 'panic_cannot_unwind', 0x1680e40: 'panic_nounwind_nobacktrace'}
    lib = Path(subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip())
    lib /= 'lib/rustlib/x86_64-unknown-linux-gnu/lib'
    found = {}
    for crate in ('core', 'std'):
        archive, = lib.glob(f'lib{crate}-*.rlib')
        members = subprocess.check_output(['ar', 't', archive], text=True).splitlines()
        for member in members:
            if not member.endswith('.o'):
                continue
            obj = uw.Object(subprocess.check_output(['ar', 'p', archive, member]))
            for names, sec, off, n in obj.functions():
                matches = [a for a, end in expected.items() if any(name.endswith(end) for name in names)]
                if not matches:
                    continue
                va, = matches
                require(va not in found, 'ambiguous support routine')
                label = expected[va]
                row = found[va] = bind(obj, sec, off, n, va, names[0], t)
                row.update(member=member, object_sha256=digest(obj.data))
                for at, (kind, sym, add) in obj.relocations(sec).items():
                    pos = at - off
                    q = pointer(t, va, pos)
                    name = obj.symbol(sym)
                    _, _, idx, local, _ = obj.syms[sym]
                    if kind == 9:
                        dest = slots[q]
                        if type(dest) is str:
                            require(name == dest and add == -4, 'runtime import')
                            value = dest
                        else:
                            path = {**expected, 0x1680c90: 'panic_nounwind', 0x1680d00: 'panic_nounwind_fmt'}
                            require(name.endswith(path[dest]) and add == -4, 'runtime helper')
                            value = [hex(dest), name]
                    else:
                        require(kind == 2, 'runtime PC32')
                        data = obj.section(idx)
                        base = q - add - 4 - local
                        links = obj.relocations(idx)
                        if not links:
                            require(read(t, '.rodata', base, len(data)) == data, 'runtime literal')
                            value = data.hex()
                        elif name == '.rodata.rust_eh_personality':
                            require(len(data) == 148 and sorted(links) == list(range(0, 148, 4)), 'personality tables')
                            words = bytearray()
                            for where, reloc in sorted(links.items()):
                                text, point = obj.place(reloc)
                                require(text == sec, 'personality table points outside procedure')
                                words.extend(struct.pack('<i', va + point - off - base - where))
                            require(read(t, '.rodata', base, 148) == words, 'personality switch offsets')
                            value = dict(base=hex(base), offsets_sha256=digest(words), entries=37)
                        elif label == 'rust_eh_personality':
                            value = vtable(t, slots, obj, idx, base)
                        else:
                            require(len(data) == 24 and data == read(t, '.data.rel.ro', base, 24), 'Location')
                            require(list(links) == [0] and links[0][0] == 1, 'Location file-name pointer')
                            _, key, delta = links[0]
                            _, _, section, origin, _ = obj.syms[key]
                            length = int.from_bytes(data[8:16], 'little')
                            source = obj.section(section)[origin+delta:origin+delta+length]
                            require(source == read(t, '.rodata', slots[base], length), 'runtime source path')
                            value = [data.hex(), source.decode()]
                    row['resolved'][pos] = [hex(q), value]
    require(set(found) == set(expected), 'incomplete personality and cleanup support')
    require(all(len(row['resolved']) == row['fields'] for row in found.values()), 'support code fields')
    return {hex(k): v for k, v in found.items()}


if __name__ == '__main__':
    import json
    print(json.dumps(check(uw.load_target()), sort_keys=True, indent=2))
