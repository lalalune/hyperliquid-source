#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-011 #3922. Static #115 limits reload comparison and relocation replay."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u  # noqa: E402

A, END = 0x16E5BA0, 0x16E5E20
READER, CALLER = 0x1740070, 0x175D250
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SIZE = END - A
# Offset => (ELF relocation type, symbol pattern, symbol or GOT slot VA,
#            target function reached via the GOT, if any).
BINDINGS = {
    0x028: (9, '3Utc3now$', 0x64E0990, 0x1629690),
    0x034: (9, '7Cadence4tick$', 0x64E0008, 0x154CE40),
    0x055: (9, '13modified_time$', 0x64E0A10, 0x15027D0),
    0x0C8: (4, '6reader11read_config.*12EvmRpcConfig', READER, None),
    0x107: (2, '6String.*7Display3fmt$', 0x16E4B80, None),
    0x11D: (9, '6anyhow.*5Error.*7Display3fmt$', 0x64DFC28, 0x1457050),
    0x129: (2, r'^\.Lanon\.', 0x432625, None),
    0x149: (2, '14LimitedDisplay.*9Arguments.*7Display3fmt', 0x16E4190, None),
    0x155: (2, r'^\.Lanon\.', 0x43B857, None),
    0x168: (9, '8boundary6report$', 0x64E0B18, 0x150B310),
    0x1DB: (2, '10build_mode9ARGUMENTS', 0x64F01C0, None),
    0x1F6: (2, '10build_mode9ARGUMENTS', 0x64F01C0, None),
    0x20C: (2, '10build_mode9ARGUMENTS', 0x64F01C0, None),
    0x213: (2, r'^anon\.\w+\.0\.llvm\.', 0x63FE250, None),
    0x21A: (2, r'^anon\.\w+\.2\.llvm\.', 0x63FE278, None),
    0x22A: (9, '4Once4call$', 0x64DF9F0, 0x5C87D50),
    0x238: (4, '^_Unwind_Resume$', 0x63F0A50, None),
    0x24B: (4, '^_Unwind_Resume$', 0x63F0A50, None),
    0x276: (4, '^_Unwind_Resume$', 0x63F0A50, None),
    0x27C: (9, '16panic_in_cleanup$', 0x64DF4C0, 0x1680CAB),
}
FRAME = (*u.FIELDS, 'sites', 'filters')


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def jsonable(obj):
    return json.loads(json.dumps(obj, default=lambda b: b.hex()))


def frame(record):
    return jsonable({key: record[key] for key in FRAME})


def section(image, name, addr, size):
    i = image._offset(name, addr)
    check(image._offset(name, addr + size - 1) == i + size - 1, 'section bounds')
    return image.data[i:i + size]


def anchors(img):
    check(digest(img.data) == DIGEST, '#115 digest')
    for va, end in [(A, END), (CALLER, 0x175D4F2), (READER, 0x17403C9)]:
        check(img.fdes[va]['end'] == end, f'FDE {va:#x}')
    for va, to in [(0x175D26A, A), (A + 0xC7, READER)]:
        op, delta = struct.unpack('<Bi', img.body(va, 5))
        check(op == 0xE8 and va + 5 + delta == to, f'call {va:#x}')

    # Sret parameter -> RBX, then every terminating tag store in the reader.
    check(img.body(0x174007E, 3) == b'\x48\x89\xfb', 'sret')
    for va, tag in [(0x1740227, 1), (0x17402A1, 1), (0x17402CB, 0), (0x1740378, 0)]:
        check(img.body(va, 7) == b'\x48\xc7\x03' + struct.pack('<I', tag), f'tag {va:#x}')
    check(img.body(A + 0xCC, 10) == bytes.fromhex('80bc2480000000000f84'), 'low byte and JE')

    # std::sync::Once location, vtable and LazyLock backing data. VAs at
    # relocation sites are resolved from .rela.dyn, including both methods.
    filename = b'/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/std/src/sync/once.rs'
    check(section(img, '.rodata', 0x44E31F, len(filename)) == filename, 'Once filename')
    check(section(img, '.data.rel.ro', 0x63FE280, 16) == struct.pack('<QII', len(filename), 219, 20),
          'Once location')
    check(section(img, '.data.rel.ro', 0x63FE250, 24) == struct.pack('<QQQ', 0, 8, 8), 'Once vtable')
    check(section(img, '.data', 0x64F01D8, 4) == struct.pack('<I', 3), 'Once state')
    for va, dst in [(0x63FE268, 0x1568980), (0x63FE270, 0x155FD80), (0x63FE278, 0x44E31F),
                    (0x64F01C0, 0x1568DE0)]:
        check(img.slots[va] == hex(dst), f'dynamic data pointer {va:#x}')
        if va != 0x63FE278:
            check(dst in img.fdes, 'function pointer')
    # Bind the PLT stub to its JUMP_SLOT and dynamic symbol.
    plt = 0x63F0A50
    op, delta = struct.unpack('<2si', section(img, '.plt', plt, 6))
    check(op == b'\xff\x25', 'PLT jump')
    info = img.secs['.rela.plt']
    relas = section(img, '.rela.plt', info['address'], info['size'])
    sym, = [r >> 32 for addr, r, add in struct.iter_unpack('<QQq', relas)
            if addr == plt + 6 + delta and r & 0xffffffff == 7 and add == 0]
    check(list(img._symtab('.dynsym', '.dynstr'))[sym][0] == '_Unwind_Resume', 'PLT name')


def symbol(name):
    # Temporary paths salt the two local crate IDs and their anonymous
    # literal labels. Keep the literal suffix and compare the bytes below.
    name = re.sub(r'Cs[0-9a-zA-Z]+_(?=15tracker_harness|4base)', 'Cs_', name)
    return re.sub(r'^\.Lanon\.[0-9a-f]{32}\.', '.Lanon.', name)


def compiled(data):
    obj = u.Object(data)
    (name, sec, start, size), = [(name, sec, start, size) for names, sec, start, size in obj.functions()
                              for name in names if 'EvmRpcConfigE17reload_if_changed' in name
                              and size > 100 and 'reify' not in name]
    check('18FileModTimeTracker' in name and size == SIZE, 'reload symbol and size')
    body, fields = obj.body(sec, start, size)
    records = []
    for pos, (kind, index, addend) in sorted(obj.relocations(sec).items()):
        if not start <= pos < start + size:
            continue
        n, typ, sh, value, length = obj.syms[index]
        label = obj.text(n) or obj.section_name(sh)
        rel = dict(offset=pos - start, width=4, kind=kind, addend=addend, symbol=symbol(label))
        if pos - start in (0x129, 0x155):
            check(typ == 1 and obj.section_name(sh).startswith('.rodata'), 'format object')
            rel['literal'] = obj.section(sh)[value:value + length].hex()
        records.append(rel)
    check(tuple((r['offset'], r['width']) for r in records) == fields, 'relocation field widths')
    return body, dict(symbol=symbol(name), relocations=records, unwind=frame(obj.frame(sec, start)))


def mismatch(got, want):
    check(len(got) == len(want) == SIZE, 'complete FDE')
    return [i for i, (a, b) in enumerate(zip(got, want)) if a != b]


def place(body, relocations, img):
    """Each write has an actual source RELA. The captured text is never an input operand."""
    check([r['offset'] for r in relocations] == list(BINDINGS), 'field inventory')
    assigned = bytearray(body)
    for r in relocations:
        p = r['offset']
        kind, pattern, addr, callee = BINDINGS[p]
        check(r['kind'] == kind and r['width'] == 4 and re.search(pattern, r['symbol']),
              f'symbol or relocation type {p:#x}')
        check(r['addend'] == (20 if p in (0x1DB, 0x20C) else -4), 'addend')
        check(assigned[p:p + 4] == bytes(4), 'RELA placeholder')
        if callee is not None:
            check(img.slots[addr] == hex(callee) and callee in img.fdes, f'GOT {addr:#x}')
        if p in (0x0C8, 0x107, 0x149):
            check(addr in img.fdes, 'text target')
        if p in (0x129, 0x155):
            n = 45 if p == 0x129 else 2
            check(bytes.fromhex(r['literal']) == section(img, '.rodata', addr, n), 'format string')
        struct.pack_into('<i', assigned, p, addr + r['addend'] - (A + p))
    return bytes(assigned)


def compare(img, body, source, negative):
    target = img.body(A, SIZE)
    placed = place(body, source['relocations'], img)
    bad = mismatch(placed, target)
    check(not bad, f'placed byte mismatch {bad[:5]}')
    raw = mismatch(body, target)
    mask = {p + i for p in BINDINGS for i in range(4)}
    check(len(raw) == 79 and set(raw) <= mask, 'unplaced comparison')
    check(source['symbol'].endswith('EvmRpcConfigE17reload_if_changedB2_'), 'method')
    c, t = source['unwind'], frame(img.frame(A))
    check(c['range'] == SIZE and len(c['sites']) == 9, 'unwind extent and sites')
    check([k for k in FRAME if c[k] != t[k]] == ['cfa'], 'unwind record')
    tail = bytes.fromhex(c['cfa'])
    check(tail == bytes.fromhex(t['cfa']) + bytes(4) and u.trimmed(tail).hex() == t['cfa'],
          'only four trailing DW_CFA_nop bytes may differ')
    fail = sorted(set(mismatch(negative, target)) - mask)
    check(fail == [0x8F, 0x9B, 0xA7], 'timestamp source control')
    record = dict(target_sha256=DIGEST, start=A, end=END, target_body_sha256=digest(target),
                  probe_sha256=digest((HERE / 'probe.rs').read_bytes()),
                  compiled=source, compiled_sha256=digest(body), placed_sha256=digest(placed),
                  unplaced_mismatches=raw, non_relocation_mismatches=sorted(set(raw) - mask),
                  placements=[dict(offset=p, address=addr, got_target=dst)
                              for p, (_, _, addr, dst) in BINDINGS.items()],
                  target_frame=img.fdes[A], target_unwind=t,
                  control=dict(change='stamp >= self.modified', sha256=digest(negative),
                               non_relocation_mismatches=fail))
    return placed, record


def controls(img, body, source, negative):
    def reject(label, change, edits=None):
        broken = copy.deepcopy(source)
        change(broken)
        try:
            compare(img, body if edits is None else edits, broken, negative)
        except ValueError:
            print('rejected', label)
            return
        raise ValueError('accepted control ' + label)

    reject('short body', lambda r: None, body[:-1])
    reject('byte comparison opcode', lambda r: None, body[:0xCC] + b'\x81' + body[0xCD:])
    reject('absent field', lambda r: r['relocations'].pop())
    reject('different reader', lambda r: r['relocations'][3].update(symbol='another_reader'))
    reject('format byte', lambda r: r['relocations'][8].update(literal='c100'))
    reject('wrong Once addend', lambda r: r['relocations'][10].update(addend=-4))
    reject('wrong unwind landing', lambda r: r['unwind']['sites'][3].__setitem__(2, 572))
    reject('wrong CFA program', lambda r: r['unwind'].update(cfa=r['unwind']['cfa'][:-10]))


def rebuilt(primary, second, mutated):
    first = compiled(primary)
    check(first == compiled(second), 'independent builds differ')
    body, source = first
    negative, control = compiled(mutated)
    check(source['relocations'] == control['relocations'], 'control field drift')
    return body, source, negative


def report(img, inputs, write=False):
    body, source, negative = inputs
    placed, record = compare(img, body, source, negative)
    files = {'reload.bin': body, 'placed.bin': placed, 'non-strict.bin': negative,
             'records.json': (json.dumps(record, indent=2) + '\n').encode()}
    for name, data in files.items():
        path = HERE / name
        if write:
            path.write_bytes(data)
        else:
            check(path.read_bytes() == data, name + ' drift')
    print('node #115 Linux x86-64', DIGEST)
    print('caller 0x175d26a -> 0x16e5ba0..0x16e5e20 -> 0x1740070, four reader stores')
    print('unplaced', digest(body), '561/640 raw, 560/560 outside 20 RELAs')
    print('placed', digest(placed), '640/640')
    print('nine LSDA sites, raw LSDA, types, personality and CIE equal')
    print('CFA agrees after excluding four terminal DW_CFA_nop bytes')
    print('rejected non-strict timestamp at +0x8f, +0x9b, +0xa7')
    controls(img, body, source, negative)
    print('PASS')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--rebuild', action='store_true', help='two clean builds and a source control')
    parser.add_argument('--write', action='store_true', help='regenerate the four comparison files')
    args = parser.parse_args()
    img = u.load_target()
    anchors(img)
    if args.rebuild or args.write:
        from build import build
        inputs = rebuilt(build(), build(), build(control=True))
        print('two clean offline builds and one negative build completed', file=sys.stderr)
    else:
        inputs = ((HERE / 'reload.bin').read_bytes(), json.loads((HERE / 'records.json').read_text(), object_pairs_hook=_strict_object_pairs_213_2104)['compiled'],
                  (HERE / 'non-strict.bin').read_bytes())
    report(img, inputs, args.write)


if __name__ == '__main__':
    main()
