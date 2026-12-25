#!/usr/bin/env python3
"""RE-002 #11364: link the unwind input of node #115 with the node's own linker and compare the output sections.

The node was linked by LLD 22.1.2 (.comment), which is the rust-lld of rustc 1.95.0. This script writes relocatable
objects that hold every unwind record of the node as it was before linking: link-time fields are zero and have
relocations. It links them with that rust-lld at the node's section addresses and compares .eh_frame, .eh_frame_hdr
and .gcc_except_table of the output with the node, byte for byte.

Content of a record: the compiler output registered in a data window (source bytes of the window, link fields
blanked) if there is one. Otherwise the node's own bytes with link fields blanked. Those are placeholders: they show
nothing about content and are counted apart.

  layout.py              link and compare, run the controls, check summary.json and fixed.bin
  layout.py --write      write summary.json, fixed.bin and the data-window shard with its pins
  layout.py --toolchain  check the object-file rules used here against rustc, g++, the std rlibs and rust-lld
  layout.py --toolchain --write   also write cies.bin

Offline. Nothing that is compiled or linked here is run, and the node is only read.
"""
import argparse
import bisect
from collections import Counter
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402

PACKET = 'research/work-items/' + HERE.name
SHARD = 'research/data-windows/unwind-section-link.json'
SECTIONS = ('.gcc_except_table', '.eh_frame_hdr', '.eh_frame')
OBJECTS = 16
PC32 = 2
require = unwind.require


def rust_lld():
    root = subprocess.run(['rustc', '+1.95.0', '--print', 'sysroot'], capture_output=True, text=True, check=True).stdout
    return Path(root.strip()) / 'lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld'


def blank(blob, fields):
    out = bytearray(blob)
    for at in fields:
        out[at:at + 4] = bytes(4)
    return bytes(out)


class Rebuilt:
    """Compiler output of the registered data windows of one section."""

    def __init__(self, section):
        rows, self.files = {}, {}
        for name in ('research/byte-windows.json', 'research/data-windows.json'):
            top = json.loads((ROOT / name).read_text())
            for doc in [top] + [json.loads((ROOT / shard).read_text()) for shard in top.get('shards', [])]:
                for w in doc.get('data_windows') or []:
                    if w.get('target') == 'node115' and w['section'] == section and not w.get('relocations'):
                        rows[w['address']] = w
        self.starts = sorted(rows)
        self.rows = [rows[a] for a in self.starts]

    def get(self, va, size):
        i = bisect.bisect_right(self.starts, va) - 1
        if i < 0 or va + size > self.starts[i] + self.rows[i]['size']:
            return None
        s = self.rows[i]['source']
        if s['path'] not in self.files:
            raw = (ROOT / s['path']).read_bytes()
            self.files[s['path']] = bytes.fromhex(raw.decode()) if s['encoding'] == 'hex' else raw
        at = s.get('offset', 0) + va - self.starts[i]
        return self.files[s['path']][at:at + size]


class Node:
    """Records of the three sections in the node: CIEs, FDEs and every exception table, also unreferenced ones."""

    def __init__(self):
        self.image = unwind.load_target()
        self.text = self.image.secs['.text']
        self.fdes, self.cies = self.image.fdes, self.image.cies
        self.order = sorted(self.fdes, key=lambda s: self.fdes[s]['fde'])
        self.owner = {f['lsda']: s for s, f in self.fdes.items() if f['lsda'] is not None}
        self.tables = self.walk_tables()

    def section(self, name):
        s = self.image.secs[name]
        return self.image.data[s['offset']:s['offset'] + s['size']]

    def walk_tables(self):
        """[(va, size, [(offset, slot)])] in address order. Bytes between two tables must be zero and fewer than 4."""
        s, data = self.image.secs['.gcc_except_table'], self.image.data
        shift, va, end, out, pad = s['address'] - s['offset'], s['address'], s['address'] + s['size'], [], 0
        while va < end:
            if va not in self.owner and data[va - shift] == 0:
                va, pad = va + 1, pad + 1
                require(pad < 4, f'{va:#x}: gap between tables')
                continue
            require(not pad or va % 4 == 0, f'{va:#x}: table after a gap is not aligned')
            entries = []

            def note(field, raw, at=va - shift):
                if raw:
                    entries.append((field - at, field + shift + raw))
            size = len(unwind.parse_lsda(data, va - shift, s['offset'] + s['size'], note)['raw'])
            out.append((va, size, entries))
            va, pad = va + size, 0
        rust = [va for va, start in self.owner.items() if 'rust' in self.image.slots[self.cies[self.fdes[start]['cie']]['personality_slot']]]
        first = min(self.owner.keys() - set(rust))
        self.cpp = first, min(va for va in rust if va > first)   # C++ tables lie between two runs of Rust tables
        require(all(self.cpp[0] <= va < self.cpp[1] for va in self.owner.keys() - set(rust)), 'C++ tables')
        require(self.owner.keys() <= {t[0] for t in out}, 'an exception table starts inside another one')
        return out


def input_order(node):
    """FDEs in .text order, except that a GCC .cold part follows the function that has it. (order, cold parts)"""
    cold = {}
    for group in node.cies:
        rows = [s for s in node.order if node.fdes[s]['cie'] == group]
        cold.update({b: a for a, b in zip(rows, rows[1:]) if b < a})
        tables = [node.fdes[s]['lsda'] for s in rows if node.fdes[s]['lsda'] is not None]
        require(tables == sorted(tables), 'the tables of a group are not in the order of its FDEs')
    after = {}
    for part, hot in cold.items():
        require(hot not in after, f'{hot:#x}: two parts')
        after[hot] = part
    order = []
    for start in sorted(node.fdes):
        if start in cold:
            continue
        while start is not None:
            order.append(start)
            start = after.get(start)
    require(len(order) == len(node.fdes), 'cold parts')
    return order, cold


class Object:
    """A relocatable x86-64 ELF object."""

    def __init__(self):
        self.sections, self.symbols, self.externs = [('', 0, 0, b'', 0, 0, 0, 0)], [], {}

    def add(self, name, data, align, flags=2, kind=1):
        self.sections.append((name, kind, flags, data, 0, 0, align, 0))
        self.symbols.append(len(self.sections) - 1)
        return len(self.symbols)          # section symbol

    def extern(self, name):
        return self.externs.setdefault(name, len(self.externs))

    def write(self, path, relocations):
        """relocations: {section symbol: [(offset, symbol or extern name, addend)]}"""
        local = 1 + len(self.symbols)
        strings, symtab = bytearray(b'\0'), bytearray(24)
        for index in self.symbols:
            symtab += struct.pack('<IBBHQQ', 0, 3, 0, index, 0, 0)
        body = []
        for symbol, rows in relocations.items():
            body.append((self.symbols[symbol - 1], b''.join(struct.pack(
                '<QQq', at, ((local + self.extern(to) if isinstance(to, str) else to) << 32) | PC32, add) for at, to, add in rows)))
        for name in self.externs:
            symtab += struct.pack('<IBBHQQ', len(strings), 0x10, 0, 0, 0, 0)
            strings += name.encode() + b'\0'
        sections = list(self.sections)
        table = len(sections) + len(body)
        sections += [('.rela' + sections[i][0], 4, 0x40, blob, table, i, 8, 24) for i, blob in body]
        sections += [('.symtab', 2, 0, bytes(symtab), table + 1, local, 8, 24), ('.strtab', 3, 0, bytes(strings), 0, 0, 1, 0)]
        names, index = bytearray(b'\0'), {'': 0}
        for name in [s[0] for s in sections] + ['.shstrtab']:
            if name not in index:
                index[name] = len(names)
                names += name.encode() + b'\0'
        sections.append(('.shstrtab', 3, 0, bytes(names), 0, 0, 1, 0))
        require(len(sections) < 0xff00, 'too many sections for one object')
        with open(path, 'wb') as out:
            out.write(bytes(64))
            headers = b''
            for name, kind, flags, data, link, info, align, entry in sections:
                at = out.tell()
                at += -at % max(align, 1)
                out.seek(at)
                if isinstance(data, int):    # zero bytes; the file stays sparse
                    size = data
                    out.seek(at + size)
                else:
                    size = len(data)
                    out.write(data)
                headers += struct.pack('<IIQQQQIIQQ', index[name], kind, flags, 0, at if kind else 0, size, link, info, align, entry)
            at = out.tell()
            at += -at % 8
            out.seek(at)
            out.write(headers)
            out.seek(0)
            out.write(b'\x7fELF\x02\x01\x01' + bytes(9) + struct.pack(
                '<HHIQQQIHHHHHH', 1, 62, 1, 0, 0, at, 0, 64, 0, 0, 64, len(sections), len(sections) - 1))


def build(node, rebuilt, folder, *, order=None, orphans=True, rust_end=4):
    """Write the objects. Returns their paths and the bytes per class."""
    image, text = node.image, node.text
    order = order or input_order(node)[0]
    count = Counter()
    cies = (HERE / 'cies.bin').read_bytes()
    parts = {'zR': cies[:24], 'rust': cies[24:56], 'c++': cies[56:88]}
    common = {}
    for va, cie in node.cies.items():
        slot = cie['personality_slot']
        name = image.slots[slot] if slot else None
        blob = parts['zR' if not slot else 'rust' if 'rust' in name else 'c++']
        _, field = unwind.blank_personality(image._record_bytes(va), cie['augmentation'])
        common[va] = (blob, field, slot)
    # Objects are runs of the order; a run ends where all functions so far lie below all later ones.
    low, cuts, reach = sorted(order), [0], 0
    for i, start in enumerate(order[:-1]):
        reach = max(reach, start)
        if i + 1 >= len(order) * len(cuts) // OBJECTS and reach == low[i] and len(cuts) < OBJECTS:
            cuts.append(i + 1)
    cuts.append(len(order))
    starts = [t[0] for t in node.tables]
    paths, base, first = [], text['address'], 0
    for n, (a, b) in enumerate(zip(cuts, cuts[1:])):
        rows, obj, relocations = order[a:b], Object(), {}
        end = low[b] if b < len(order) else text['address'] + text['size']
        code = obj.add('.text', end - base, 1 if n else 256, flags=6)
        # The object's tables: up to the last one that its functions use; the last object takes the rest.
        used = [node.fdes[s]['lsda'] for s in rows if node.fdes[s]['lsda'] is not None]
        last = len(starts) if b == len(order) else bisect.bisect_right(starts, max(used)) if used else first
        where = {}
        for va, size, entries in node.tables[first:last]:
            owner = node.owner.get(va)
            if owner is None and not orphans:
                continue
            at = image._offset('.gcc_except_table', va)
            captured = image.data[at:at + size]
            made = rebuilt['.gcc_except_table'].get(va, size) if owner else None
            kind = 'compiled' if made else 'placeholder' if owner else 'unreferenced, placeholder'
            count[f'table bytes: {kind}'] += size - 4 * len(entries)
            count['table bytes: type entries, linked'] += 4 * len(entries)
            blob = blank(made or captured, [at for at, _ in entries])
            if node.cpp[0] <= va < node.cpp[1]:
                # GCC aligns a type table, which makes the section's alignment 4; other tables have alignment 1.
                boundary = 4 if blob[1] != unwind.OMIT else 1
            else:
                # rustc aligns the end of every table, so its sections have multiples of 4 bytes.
                boundary = 4
                blob += bytes(-len(blob) % rust_end)
                count['table bytes: zero after a Rust table'] += len(blob) - size
            where[va] = symbol = obj.add(f'.gcc_except_table.{va:x}', blob, boundary)
            if entries:
                relocations[symbol] = [(at, 'DW.ref.%x' % slot, 0) for at, slot in entries]
        first = last
        # .eh_frame of the object: each CIE before its first use.
        frame, relocs, seen = bytearray(), [], {}
        for start in rows:
            f = node.fdes[start]
            if f['cie'] not in seen:
                content, field, slot = common[f['cie']]
                seen[f['cie']] = len(frame)
                if slot:
                    relocs.append((len(frame) + field, 'DW.ref.%x' % slot, 0))
                frame += content
            captured = image._record_bytes(f['fde'])
            made = rebuilt['.eh_frame'].get(f['fde'], len(captured))
            links = [4, 8] + ([17] if f['lsda'] is not None else [])
            count['FDE bytes compiled' if made else 'FDE bytes placeholder'] += len(captured) - 4 * len(links)
            count['FDE link fields'] += 4 * len(links)
            at = len(frame)
            record = bytearray(blank(made or captured, links))
            struct.pack_into('<I', record, 4, at + 4 - seen[f['cie']])
            relocs.append((at + 8, code, start - base))
            if f['lsda'] is not None and f['lsda'] in where:
                relocs.append((at + 17, where[f['lsda']], 0))
            frame += record
        if b == len(order):
            frame += bytes(4)                # crtendS.o ends .eh_frame with a zero word
        relocations[obj.add('.eh_frame', bytes(frame), 8)] = relocs
        path = Path(folder) / f'{n:02}.o'
        obj.write(path, relocations)
        paths.append(path)
        base = end
    return paths, count


def link(node, paths, folder):
    out = Path(folder) / 'linked'
    slots = {s for t in node.tables for _, s in t[2]} | {c['personality_slot'] for c in node.cies.values()} - {None}
    command = [str(rust_lld()), '-flavor', 'gnu', '-o', str(out), '--eh-frame-hdr', '-e', '0', '--image-base=0', '--threads=4',
               *(f'--defsym=DW.ref.{s:x}={s:#x}' for s in sorted(slots)),
               *(f'--section-start={s}={node.image.secs[s]["address"]:#x}' for s in (*SECTIONS, '.text')), *map(str, paths)]
    subprocess.run(command, check=True)
    out.chmod(0o644)
    data = out.read_bytes()
    out.unlink()
    shoff, (count, names) = struct.unpack_from('<Q', data, 40)[0], struct.unpack_from('<HH', data, 60)
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + 64 * i) for i in range(count)]
    table = rows[names][4]
    return {data[table + r[0]:data.index(b'\0', table + r[0])].decode(): (r[3], data[r[4]:r[4] + r[5]]) for r in rows if r[1] == 1}


def compare(node, linked):
    out = {}
    for name in SECTIONS:
        want, (va, got) = node.section(name), linked[name]
        same = sum(a == b for a, b in zip(want, got)) if want != got else len(want)
        out[name] = dict(address_equal=va == node.image.secs[name]['address'], bytes=len(want), linked_bytes=len(got), equal_bytes=same)
    return out


def equal(result):
    return all(r['address_equal'] and r['bytes'] == r['linked_bytes'] == r['equal_bytes'] for r in result.values())


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def sections_of(blob):
    """[(name, type, flags, size, alignment)] of an ELF file."""
    shoff, (count, names) = struct.unpack_from('<Q', blob, 40)[0], struct.unpack_from('<HH', blob, 60)
    rows = [struct.unpack_from('<IIQQQQIIQQ', blob, shoff + 64 * i) for i in range(count)]
    table = rows[names][4]
    return [(blob[table + r[0]:blob.index(b'\0', table + r[0])].decode(), r[1], r[2], r[5], r[8]) for r in rows]


def archive_objects(path):
    """ELF members of an ar archive."""
    data, at = path.read_bytes(), 8
    require(data[:8] == b'!<arch>\n', f'{path}: not an archive')
    while at < len(data):
        size = int(data[at + 48:at + 58])
        if data[at + 60:at + 64] == b'\x7fELF':
            yield data[at + 60:at + 60 + size]
        at += 60 + size + size % 2


def toolchain(folder):
    """The rules about object files. Returns the three compiled CIEs, personality pointer zero."""
    folder = Path(folder)
    rust, gcc = folder / 'rust.o', folder / 'gcc.o'
    subprocess.run(['rustc', '+1.95.0', '--edition=2021', '--crate-type=lib', '-Copt-level=3', '-Ccodegen-units=1',
                    '--emit=obj', str(HERE / 'probe.rs'), '-o', str(rust)], check=True)
    subprocess.run(['g++', '-O2', '-ffunction-sections', '-c', str(HERE / 'probe.cc'), '-o', str(gcc)], check=True)
    cies = {}
    for path in (rust, gcc):
        obj = unwind.Object(path.read_bytes())
        for key in obj.frame_places():
            frame = obj.frame(*key)
            who = frame['personality'] or ''
            cies['zR' if not who else 'rust' if 'rust' in who else 'c++'] = frame['cie']
    # 1. A rustc table section ends on a multiple of four bytes and has alignment 4.
    lib = rust_lld().parents[1] / 'lib'
    count = Counter()
    for blob in [rust.read_bytes()] + [o for p in sorted(lib.glob('*.rlib')) for o in archive_objects(p)]:
        for name, _, _, size, align in sections_of(blob):
            if name.startswith('.gcc_except_table'):
                count['sections'] += 1
                count['size and alignment 4'] += size % 4 == 0 and align == 4
    print(f"rustc: {count['size and alignment 4']} of {count['sections']} table sections (probe and std rlibs) have alignment 4 and a size divisible by 4")
    require(count['sections'] == count['size and alignment 4'] > 100, 'rustc table sections')
    # 2. A g++ table section has alignment 4 if it has a type table, otherwise 1.
    found = {name.split('.')[-1]: align for name, _, _, _, align in sections_of(gcc.read_bytes()) if name.startswith('.gcc_except_table')}
    print('g++ table section alignment:', found)
    require(found == {'_Z7cleanupv': 1, '_Z7catchesv': 4}, 'g++ table sections')
    # 3. --gc-sections drops a function and its FDE and keeps its table.
    for option in ('--gc-sections', '--no-gc-sections'):
        out = folder / 'gc'
        subprocess.run([str(rust_lld()), '-flavor', 'gnu', '-shared', '--eh-frame-hdr', '-u', 'live', '--version-script', str(HERE / 'probe.map'),
                        '--unresolved-symbols=ignore-all', '-z', 'notext', option, str(rust), '-o', str(out)], check=True)
        out.chmod(0o644)
        size = {name: size for name, _, _, size, _ in sections_of(out.read_bytes())}
        count[option] = (size['.gcc_except_table'], (size['.eh_frame_hdr'] - 12) // 8)
        print(f'{option}: {count[option][0]} table bytes, {count[option][1]} FDEs')
    kept, whole = count['--gc-sections'], count['--no-gc-sections']
    require(kept[0] == whole[0] and kept[1] < whole[1], 'rust-lld --gc-sections')
    return cies['zR'] + cies['rust'] + cies['c++']


def fixed_parts(node):
    """The bytes that belong to no function: header, common records, end of .eh_frame."""
    frame = node.image.secs['.eh_frame']
    return [('.eh_frame_hdr', node.image.secs['.eh_frame_hdr']['address'], 12, 'Search-table header: encodings, .eh_frame address, 135,313 entries'),
            *(('.eh_frame', va, len(node.image._record_bytes(va)), f"Common record {node.cies[va]['augmentation']}" + (
                f", personality slot {node.cies[va]['personality_slot']:#x}" if node.cies[va]['personality_slot'] else ''))
              for va in sorted(node.cies)),
            ('.eh_frame', frame['address'] + frame['size'] - 4, 4, 'Zero word that ends the section')]


def shard(node, linked):
    """Data windows of the fixed parts, with the linked output as their source."""
    source, rows = bytearray(), []
    for section, va, size, label in fixed_parts(node):
        base, blob = linked[section]
        got = blob[va - base:va - base + size]
        rows.append(dict(id=f'node115-unwind-section-{va:x}', target='node115', component='foundation', section=section, address=va,
                         size=size, target_body_sha256=sha(node.section(section)[va - node.image.secs[section]['address']:][:size]),
                         source_kind='Output of rust-lld (LLD 22.1.2) from compiled common records', label=label,
                         boundary_basis='Complete record of the section', evidence=f'{PACKET}/summary.json', relocations=None,
                         source=dict(path=f'{PACKET}/fixed.bin', encoding='binary', offset=len(source), length=size, body_sha256=sha(got))))
        source += got
    text = ',\n'.join(json.dumps(r, separators=(',', ':')) for r in rows)
    return bytes(source), '{"schema_version":1,"windows":[],"data_windows":[\n' + text + '\n]}\n'


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--toolchain', action='store_true')
    args = ap.parse_args()
    (ROOT / 'work').mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / 'work') as folder:
        if args.toolchain:
            blob = toolchain(folder)
            if args.write:
                (HERE / 'cies.bin').write_bytes(blob)
            require((HERE / 'cies.bin').read_bytes() == blob, 'cies.bin differs')
            print(f'cies.bin: {len(blob)} bytes compiled again')
            return
        node = Node()
        rebuilt = {s: Rebuilt(s) for s in ('.eh_frame', '.gcc_except_table')}
        paths, count = build(node, rebuilt, folder)
        linked = link(node, paths, folder)
        result = compare(node, linked)
        for name, row in result.items():
            print(f"{name}: {row['equal_bytes']} of {row['bytes']} bytes equal, {row['linked_bytes']} linked")
        require(equal(result), 'the linked sections differ from the node')
        controls = {}
        for name, options in (('FDEs in plain .text order', dict(order=sorted(node.fdes))),
                              ('unreferenced tables left out', dict(orphans=False)),
                              ('Rust tables without their last zero bytes', dict(rust_end=1))):
            got = compare(node, link(node, build(node, rebuilt, folder, **options)[0], folder))
            require(not equal(got), f'control accepted: {name}')
            controls[name] = {k: dict(linked_bytes=v['linked_bytes'], different_bytes=v['bytes'] - v['equal_bytes']) for k, v in got.items()}
            print(f'control: {name}: rejected', {k: v['different_bytes'] for k, v in controls[name].items()})
        rust = sum(not node.cpp[0] <= t[0] < node.cpp[1] for t in node.tables if t[0] not in node.owner)
        summary = dict(
            target_sha256=unwind.SHA256, linker='LLD 22.1.2, rust-lld of rustc 1.95.0', sections=result,
            input=dict(objects=len(paths), cies=len(node.cies), fdes=len(node.fdes), tables=len(node.owner),
                       unreferenced_tables=dict(rust=rust, cpp=len(node.tables) - len(node.owner) - rust),
                       cold_parts=len(input_order(node)[1])),
            controls=controls)
        snapshot = dict(sorted(count.items()))
        source, windows = shard(node, linked)
        if args.write:
            (HERE / 'summary.json').write_text(json.dumps(dict(summary, bytes_by_origin_when_written=snapshot), indent=1) + '\n')
            (HERE / 'fixed.bin').write_bytes(source)
            (ROOT / SHARD).write_text(windows)
            path = ROOT / 'research/data-windows.json'
            doc = json.loads(path.read_text())
            if SHARD not in doc['shards']:
                doc['shards'].append(SHARD)
            for name in ('summary.json', 'fixed.bin'):
                doc['evidence_sha256'][f'{PACKET}/{name}'] = sha((HERE / name).read_bytes())
            path.write_text(json.dumps(doc, indent=2) + '\n')
        have = json.loads((HERE / 'summary.json').read_text())
        have.pop('bytes_by_origin_when_written')
        require(have == json.loads(json.dumps(summary)), 'summary.json differs')
        require((HERE / 'fixed.bin').read_bytes() == source and (ROOT / SHARD).read_text() == windows, 'fixed.bin or its windows differ')
        print('bytes by origin now:', snapshot)


if __name__ == '__main__':
    main()
