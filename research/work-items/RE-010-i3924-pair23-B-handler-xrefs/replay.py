# SPDX-License-Identifier: MIT
"""Static #115 display and BTreeMap cursor comparison, including exception metadata."""
import io
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
from routes import BASE, SHA, Node, check, digest, pinned, trace

HERE = Path(__file__).resolve().parent
SOURCE = Path('research/work-items/RE-010-node115-m-action-dispatch-a/display.rs')
ISSUE_BASE = '41d62ae80725989024468be4a5444021ee454364'
CIE = 0x103d604
COPIES = [
    # core, erase, cursor, upsert, two cursor panic locations
    (0x2c76380, 0x2dcd870, 0x23876e0, 0x2dbff30, 0x642fbc0, 0x642e318),
    (0x560d850, 0x4ddd750, 0x5133d90, 0x4dd1000, 0x64a3718, 0x64a2068),
    (0x560d4f0, 0x4ddd750, 0x5133d90, 0x4dd1000, 0x64a3718, 0x64a2068),
]


def build(folder, recording, historical=False):
    if historical:
        src = subprocess.check_output(['git', 'show', f'{ISSUE_BASE}:{SOURCE}'])
        check(digest(src) == '557263ea5778f353e526a28c76c6e5d194e6d389a485946613daa0140cc87fad',
              'issue source')
    else:
        src = pinned(SOURCE, '41d80081392d94c222760417349558056dc891e00b0a2d0dda19b65f8938f3e7')
    if recording:
        check(src.count(b'prefix: [u64; 2033]') == 1, 'state')
        src = src.replace(b'prefix: [u64; 2033]', b'prefix: [u64; 2399]')
    name = 'display_recording' if recording else 'display'
    path = folder / (name + '.rs')
    path.write_bytes(src)
    outputs = []
    for i in range(2):
        obj = folder / f'{name}-{i}.o'
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--target=x86_64-unknown-linux-gnu',
                        '-Ccodegen-units=1', '-Copt-level=3', '-Coverflow-checks=yes',
                        '-Cllvm-args=-dse-memoryssa-scanlimit=0', '--crate-type=bin', '--emit=obj',
                        path, '-o', obj], check=True)
        outputs.append(obj.read_bytes())
    check(outputs[0] == outputs[1], 'two builds')
    print(f'{name} source={digest(src)} two identical object builds')
    return ELFFile(io.BytesIO(outputs[0]))


def records(obj, section):
    rel = obj.get_section_by_name('.rela' + section)
    symbols = obj.get_section(rel['sh_link'])
    result = {}
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        name = sym.name or obj.get_section(sym['st_shndx']).name
        check(r['r_offset'] not in result and sym['st_value'] == 0, 'object relocation')
        result[r['r_offset']] = (r['r_info_type'], r['r_addend'], name)
    return result


def put(data, offset, value):
    struct.pack_into('<i', data, offset, value)


def compare(observed, expected, label):
    check(observed == expected, label)


def control(observed, expected, offset, label):
    corrupt = bytearray(observed)
    corrupt[offset] ^= 1
    try:
        compare(corrupt, expected, label)
    except ValueError:
        print(f'rejected {label} bit flip +{offset:#x}')
        return
    raise ValueError(f'accepted {label} mutation')


def data_location(node, obj, symbol, va):
    loc = obj.get_section_by_name(symbol).data()
    check(len(loc) == 24 and node.read('.data.rel.ro', va, 24) == loc, 'panic Location')
    reloc = records(obj, symbol)
    check(reloc == {0: (1, 0, '.rodata.str1.1')} and node.dynamic[va] == 0x43a956, 'path pointer')
    size, line, column = struct.unpack_from('<QII', loc, 8)
    path = obj.get_section_by_name('.rodata.str1.1').data()[:size]
    check(len(path) == size == 95 and node.read('.rodata', node.dynamic[va], size) == path,
          'cursor path')
    print(f'location {va:#x} -> {node.dynamic[va]:#x} {path.decode()}:{line}:{column}')


def code(node, obj, sec, va, bindings):
    raw = obj.get_section_by_name(sec).data()
    symbols = [s for s in obj.get_section_by_name('.symtab').iter_symbols()
               if s['st_info']['type'] == 'STT_FUNC' and obj.get_section(s['st_shndx']).name == sec]
    sym, = symbols
    expected = node.body(va)
    check(sym['st_value'] == 0 and sym['st_size'] == len(raw) == len(expected), 'FUNC/FDE length')
    rel = records(obj, sec)
    check(set(rel) == set(bindings), 'all relocation fields')
    placed = bytearray(raw)
    differences = {i for i, (a, b) in enumerate(zip(raw, expected)) if a != b}
    fields = set()
    print(f'body {va:#x} object={digest(raw)} target={digest(expected)}')
    print(f'raw equal={len(raw)-len(differences)}/{len(raw)} differing_offsets='
          + ','.join(hex(d) for d in sorted(differences)))
    for offset, (kind, key, target) in bindings.items():
        typ, addend, symbol = rel[offset]
        check((typ, addend) == (kind, -4) and key in symbol, 'wrong symbol or addend')
        if kind == 2:
            data_location(node, obj, symbol, target)
        elif kind == 4:
            check(raw[offset - 1] == 0xe8, 'direct call')
        else:
            check(symbol in ('release', 'bcmp') or symbol.endswith('unwrap_failed'), 'GOT')
        put(placed, offset, target + addend - va - offset)
        fields.update(range(offset, offset + 4))
        print(f'  +{offset:#x} type={typ} addend={addend} {key} -> {target:#x}')
    check(not differences - fields, 'nonrelocation difference')
    compare(placed, expected, 'placed code')
    print(f'placed={len(raw)}/{len(raw)} outside_fields={len(raw)-len(fields)} identical')
    control(placed, expected, next(iter(bindings)), 'binding')
    if sec == '.text.display':
        control(placed, expected, 0x20e, 'duplicate status')
    return bytes(placed)


def uleb(stream):
    x = 0
    for shift in range(0, 35, 7):
        byte, = stream.read(1)
        x |= (byte & 127) << shift
        if byte < 128:
            return x
    raise ValueError('ULEB128')


def unwind(node, obj, sec, va):
    # An FDE here has a CIE back-distance and two PC32 relocations. Rebase the
    # back-distance separately because the linked section pools duplicate CIEs.
    frame = obj.get_section_by_name('.eh_frame').data()
    rel = records(obj, '.eh_frame')
    field, = [offset for offset, r in rel.items() if r == (2, 0, sec)]
    pos = field - 8
    size, back, _, extent = struct.unpack_from('<IIiI', frame, pos)
    cie_pos = pos + 4 - back
    cie = bytearray(frame[cie_pos:cie_pos + 32])
    check(rel[cie_pos + 19] == (2, 0, 'DW.ref.rust_eh_personality') and
          records(obj, '.data.DW.ref.rust_eh_personality') == {0: (1, 0, 'rust_eh_personality')},
          'personality binding')
    put(cie, 19, 0x64efa28 - CIE - 19)
    compare(cie, node.read('.eh_frame', CIE, 32), 'CIE')
    target = node.fdes[va][1]
    raw = frame[pos:pos + size + 4]
    fde = bytearray(raw)
    check(extent == len(node.body(va)) and fde[16] == 4, 'FDE augmentation')
    lsda_name = sec.replace('.text.', '.gcc_except_table.')
    check(rel[pos + 17] == (2, 0, lsda_name), 'LSDA PC32 field')
    lsda = obj.get_section_by_name(lsda_name).data()
    # Fixed target addresses, checked both through the FDE and against the
    # independent object payload. No text, CFI, padding or LSDA bytes masked.
    address = {0x2c76380: 0x270684, 0x560d850: 0x3b6e68, 0x560d4f0: 0x3b6e50,
               0x23876e0: 0x214bdc, 0x5133d90: 0x38f2a4}[va]
    put(fde, 4, target + 4 - CIE)
    put(fde, 8, va - target - 8)
    put(fde, 17, address - target - 17)
    expected = node.read('.eh_frame', target, len(fde))
    compare(fde, expected, 'FDE')
    table = node.read('.gcc_except_table', address, len(lsda))
    compare(lsda, table, 'LSDA')
    print(f'CIE {CIE:#x}={cie.hex()} FDE {target:#x} raw={raw.hex()} placed={fde.hex()}')
    print(f'LSDA {address:#x}={lsda.hex()}')
    check(lsda[:3] == b'\xff\xff\x01', 'omitted LPStart and type table, ULEB128 sites')
    check(lsda[3] < 128 and 4 + lsda[3] <= len(lsda), 'short call-site table')
    stream = io.BytesIO(lsda[4:4 + lsda[3]])
    ins = node.decode(va)
    sites = []
    while stream.tell() < lsda[3]:
        start, n, pad, action = [uleb(stream) for _ in range(4)]
        check(va + start in ins and (start + n == extent or va + start + n in ins)
              and (pad == 0 or va + pad in ins) and action == 0, 'call-site bounds')
        calls = [hex(pc - va) for pc, (_, m, _) in ins.items()
                 if start <= pc - va < start + n and m == 'call']
        print(f'  [{start:#x},{start+n:#x}) pad={pad:#x} action={action} calls={calls}')
        sites.append((start, n, pad))
    expected_sites = ([(141, 11, 827), (656, 8, 829), (664, 196, 0)]
                      if sec == '.text.display' else [(508, 13, 536), (521, 17, 0)])
    check(sites == expected_sites, 'call-site interpretation')
    if sec == '.text.display':
        cleanup = [(0x33b, 'jmp', hex(va + 0x33d)), (0x33d, 'mov', 'rbx, rax'),
                   (0x340, 'mov', 'rsi, qword ptr [r14]'), (0x343, 'test', 'rsi, rsi'),
                   (0x346, 'je', hex(va + 0x354)), (0x348, 'mov', 'rdi, qword ptr [r14 + 8]'),
                   (0x34c, 'xor', 'edx, edx'), (0x354, 'mov', 'rdi, rbx'),
                   (0x357, 'call', '0x63f0a50')]
        check(all(ins[va + p][1:] == (m, op) for p, m, op in cleanup), 'input cleanup')
        check(ins[va + 0x34e][:2] == (6, 'call'), 'release site')
        print(f'cleanup {va+0x33b:#x}->{va+0x33d:#x}, release {va+0x34e:#x}, resume {va+0x357:#x}')
    else:
        check(ins[va + 0x218][1] == 'ud2', 'cursor landing')
    control(fde, expected, 17, 'LSDA pointer')
    control(fde, expected, 23, 'CFA instruction')
    control(lsda, table, 7, 'landing pad')


def prove(node, folder):
    imports = {0x64df4a0: 0x635de30, 0x64df830: 0x1680c10, 0x64efa28: 0x5cad7b0,
               0x64df9f8: 'bcmp', 0x64ee178: '_Unwind_Resume'}
    for slot, expected in imports.items():
        check(node.dynamic[slot] == expected, 'dynamic relocation')
        if isinstance(expected, int):
            node.body(expected)
        print(f'dynamic {slot:#x} -> {hex(expected) if isinstance(expected, int) else expected}')
    stub = node.read('.plt', 0x63f0a50, 6)
    check(stub[:2] == b'\xff\x25' and 0x63f0a56 + struct.unpack_from('<i', stub, 2)[0] == 0x64ee178,
          'resume import')
    compiler = subprocess.check_output(['rustc', '+1.95.0', '-Vv'], text=True)
    check('commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860' in compiler, 'rustc')
    # Keep the current compiler and options fixed across both revisions.
    prior = build(folder, False, historical=True)
    old = prior.get_section_by_name('.text.display').data()
    check(digest(old) == '156739697544d3738d851f639fe6d261ce47fd018f2718f0831c39ced4ce3ed7',
          'historical probe body')
    target = node.body(0x2c76380)
    check(len(old) == len(target), 'historical extent')
    rel = records(prior, '.text.display')
    check(len(rel) == 10 and all(r[0] in (4, 9) and r[1] == -4 for r in rel.values()),
          'historical relocations')
    fields = {p + i for p in rel for i in range(4)}
    diff = {p for p, (a, b) in enumerate(zip(old, target)) if a != b}
    residual = sorted(diff - fields)
    print(f'issue {ISSUE_BASE} object={digest(old)} raw={len(old)-len(diff)}/{len(old)}')
    print('historical fields ' + ','.join(map(hex, sorted(rel))))
    print('historical differing offsets ' + ','.join(map(hex, sorted(diff))))
    print(f'historical {len(residual)} outside fields ' + ','.join(map(hex, residual)))
    check(len(residual) == 38 and rel[557][2] == 'bcmp', 'historical counterexample')
    builds = [build(folder, r) for r in (False, True)]
    cursors = {}
    for core, erase, advance, upsert, loc1, loc2 in COPIES:
        obj = builds[core == 0x560d4f0]
        node.body(erase)
        node.body(upsert)
        bindings = {148: (4, '5erase', erase), 660: (4, '7advance', advance),
                    774: (4, '6upsert', upsert), 856: (4, '_Unwind_Resume', 0x63f0a50)}
        bindings.update({p: (9, 'release', 0x64df4a0) for p in (175, 202, 808, 848)})
        bindings.update({p: (9, 'bcmp', 0x64df9f8) for p in (516, 556)})
        text = code(node, obj, '.text.display', core, bindings)
        wrong = bytearray(text)
        other = 0x5133d90 if advance == 0x23876e0 else 0x23876e0
        put(wrong, 660, other - (core + 664))
        try:
            compare(wrong, node.body(core), 'cross-copy cursor')
        except ValueError:
            print(f'rejected same-size cursor redirection to {other:#x}')
        else:
            raise ValueError('accepted cursor swap')
        unwind(node, obj, '.text.display', core)
        cursor, = [s.name for s in obj.iter_sections() if s.name.startswith('.text.') and '7advance' in s.name]
        check(records(obj, '.text.display')[660][2] == cursor, 'cursor section identity')
        body = code(node, obj, cursor, advance, {
            511: (2, '.data.rel.ro.', loc1), 517: (9, 'unwrap_failed', 0x64df830),
            526: (2, '.data.rel.ro.', loc2), 532: (9, 'unwrap_failed', 0x64df830)})
        unwind(node, obj, cursor, advance)
        check(cursors.setdefault(advance, body) == body, 'shared cursor')
    check(len(cursors) == 2, 'distinct cursors')


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']), 'usage: replay.py [--write]')
    print(f'RE-010 #3924 node115={SHA} revision={BASE}')
    with open('artifacts/node/115/hl-node', 'rb') as stream, tempfile.TemporaryDirectory(dir='work') as tmp:
        target = Node(stream)
        xrefs = trace(target)
        prove(target, Path(tmp))
    if '--write' in sys.argv:
        (HERE / 'xrefs.tsv').write_text(xrefs)
    compare(xrefs, (HERE / 'xrefs.tsv').read_text(), 'xrefs.tsv')
    print('PASS 549 bindings, 3 display cores, 2 distinct cursors, 5 FDEs, 5 LSDAs, 1 CIE')
