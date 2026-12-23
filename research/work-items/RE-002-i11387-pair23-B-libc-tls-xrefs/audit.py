"""RE-002 / #11387. Offline reference check of #115 import deltas."""
import bisect
import csv
import hashlib
import json
import mmap
import re
import struct
from collections import Counter, defaultdict
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
LOCK = 'ec03b69f3a9fa861f2c3bc5167998262f25faf9cd33d68df111de1baa4484b48'
HISTORY = 'cec1fd3a7785b740f50a9dcb5a08332a4b723be51c0b7c3ef984f0a33cbd6410'
BINARY = Path('artifacts/node/115/hl-node')
INDEX = Path('work/index/node-115-fde.tsv')
LIBC = 'libc.so.6'
TLS = ('libcrypto.so.3', 'libssl.so.3')


def check(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def previous(packet, file='linked-comparison.json'):
    path = Path(f'research/work-items/RE-002-node115-{packet}/{file}')
    raw = path.read_bytes()
    print('input', path, digest(raw))
    return raw


def inventory(elf):
    section = elf.get_section_by_name
    needed = tuple(t.needed for t in section('.dynamic').iter_tags('DT_NEEDED'))
    versions = {v['vna_other']: (p.name, v.name)
                for p, entries in section('.gnu.version_r').iter_versions() for v in entries}
    symbols = section('.dynsym')
    indices = section('.gnu.version')
    imports = {}
    for name in ('.rela.dyn', '.rela.plt'):
        for offset, info, addend in struct.iter_unpack('<QQq', section(name).data()):
            index, kind = divmod(info, 2**32)
            if not index:
                continue
            sym = symbols.get_symbol(index)
            if sym['st_shndx'] != 'SHN_UNDEF':
                continue
            key = indices.get_symbol(index)['ndx']
            provider, version = versions.get(key, ('-', str(key)))
            check(offset not in imports, 'duplicate import slot')
            imports[offset] = (provider, version, sym.name, sym['st_info']['bind'],
                               sym['st_info']['type'], str(kind), str(addend))
    return needed, set(versions.values()), imports


def compare(needed, versions, imports):
    raw = previous('i11387-b', 'offline.txt')
    check(digest(raw) == HISTORY, 'historical report')
    log = raw.decode().splitlines()
    rows = [s.split() for s in log if ' NEEDED ' in s]
    check(len(rows) == 3 and rows[0][1] == TARGET and tuple(rows[0][3:]) == needed,
          'historical target')
    minus, plus, probe = Counter(), Counter(), Counter()
    for line in log:
        words = line.split()
        if len(words) == 9 and words[0] in ('missing', 'extra') and words[1].isdigit():
            key = tuple(words[2:])
            (minus if words[0] == 'missing' else plus)[key] += int(words[1])
        if words[0] == 'added':
            probe[tuple(words[1:])] += 1
    target = Counter(imports.values())
    check(minus <= target and all(k[0] in TLS for k in probe), 'invalid residual')
    experimental = (target - minus) + plus
    check(probe <= experimental, 'probe delta')
    stock = experimental - probe
    check(target - experimental == minus and experimental - target == plus, 'delta roundtrip')
    named = lambda c: {k[:2] for k in c if k[0] != '-'}
    check(versions - named(target) == {('ld-linux-x86-64.so.2', 'GLIBC_2.3')},
          'unexpected target version-only edge')
    verneed = [int(s.split()[1]) for s in log if s.startswith('verneed ')]
    check(verneed == [len(versions), len(named(stock)) + 1, len(named(experimental)) + 1],
          'version-only loader requirement')
    for row, group, label in zip(rows, (target, stock, experimental),
                                 ('fresh-target', 'historical-stock', 'historical-probe')):
        print(label, row[1], 'needed', *row[3:], 'occurrences', sum(group.values()),
              'distinct', len(group), 'named-pairs', len(named(group)), 'verneed', len(named(group))+1,
              'missing', sum((target - group).values()), 'extra', sum((group - target).values()))
    absent = named(target) - named(experimental)
    check(len(absent) == 8 and all(p == LIBC for p, v in absent), 'libc pairs')
    check(not named(experimental) - named(target), 'extra named pairs')
    selected = {a: k for a, k in imports.items() if k[:2] in absent or k[0] in TLS}
    check(Counter(selected.values()) <= target - stock, 'unexpected stock import')
    check(len(selected) == 69 and len(set(selected.values())) == 69, 'selected slots')
    return selected, probe


def source_fields(names, code):
    # Replay already published independent section placements. No target
    # operand supplies the destination used to check the source displacement.
    fields = {}
    for packet in ('thinlto-constant-references', 'sysroot-call-link', 'std-table-link',
                   'std-files-link', 'tokio-timer-link', 'jemalloc-source-link'):
        report = json.loads(previous(packet))
        check(report['target_sha256'] == TARGET, packet)
        image = previous(packet, 'linked-code.bin')
        for r in report['records']:
            if packet == 'thinlto-constant-references':
                if r['start'] != 0x5c84a40:
                    continue
                rows = json.loads(previous('thinlto-external-slots-link', 'external-symbols.json'))
                member, = [m for group in rows for m in group['members'] if m['record'] == r['index']]
                placements = [(p, k, n, None, a) for p, k, n, a in member['external']]
                start, off, size = r['start'], r['source_offset'], r['end'] - r['start']
                symbol, sha = 'Command::spawn', r['source_body_sha256']
            elif 'source_symbol' in r:
                if not any(ref['symbol'] in names for ref in r['references']):
                    continue
                placements = [(p, k, r['references'][i]['symbol'], r['bindings'][i], a)
                              for p, k, a, i in r['fields']]
                start, off, size = int(r['id'].split('-')[-1], 16), r['offset'], r['length']
                symbol, sha = r['source_symbol'], r['sha256']
            else:
                build = r['builds'][0]
                placements = build['fields']
                if not any(f[2] in names for f in placements):
                    continue
                start, off = r['start'], r['offset']
                size = r['length'] if 'length' in r else r['end'] - start
                symbol, sha = build['symbol'], r['sha256']
            source = image[off:off+size]
            target = code(start, size)
            check(digest(source) == sha, 'source hash')
            if packet == 'thinlto-constant-references':
                mask = {i for field in r['relocations']
                        for i in range(field['offset'], field['offset'] + field['width'])}
                different = {i for i, (s, t) in enumerate(zip(source, target)) if s != t}
                check(different <= mask and size-len(different) == r['after'], 'partial spawn')
            else:
                mask = set()
                check(source == target, 'source body')
            print('source', hex(start), size, 'raw-equal', sum(a == b for a, b in zip(source, target)),
                  'source-sha256', sha, symbol)
            for p, k, n, dest, addend in placements:
                if n not in names:
                    continue
                check(not mask.intersection(range(p, p+4)), 'masked import')
                field = start + p
                actual = struct.unpack_from('<i', source, p)[0] + field - addend
                check(dest is None or dest == actual, 'recorded placement')
                check(field not in fields, 'duplicate source field')
                fields[field] = (n, k, actual, addend, start, start+size)
    return fields


def routes(elf, selected):
    plt = elf.get_section_by_name('.plt')
    raw = plt.data()
    result = {}
    for offset in range(16, len(raw), 16):
        address = plt['sh_addr'] + offset
        check(raw[offset:offset+2] == b'\xff\x25', 'PLT opcode')
        slot = address + 6 + struct.unpack_from('<i', raw, offset+2)[0]
        if slot in selected:
            check(selected[slot][5] == '7', 'PLT relocation')
            result[address] = slot
            print('plt', hex(address), raw[offset:offset+6].hex(), hex(slot), selected[slot][2])
    result.update((slot, slot) for slot, key in selected.items() if key[5] == '6')
    check(set(result.values()) == set(selected), 'slot paths')
    return result


def candidates(blob, text, route):
    # Enumerate byte leads only. Full-FDE decoding below identifies the
    # instruction starts (including REX) and independently checks operands.
    origin, size = text['sh_offset'], text['sh_size']
    shift = text['sh_addr'] - origin
    pattern = re.compile(rb'(?=[\xe8\xe9]|[\xff\x8b\x8d][\x05\x0d\x15\x1d\x25\x2d\x35\x3d]|\x83\x3d)')
    found = {}
    for match in pattern.finditer(blob, origin, origin+size-4):
        at = match.start()
        opcode = blob[at]
        pos = at + (1 if opcode in (0xe8, 0xe9) else 2)
        dest = pos + shift + 4 + int(opcode == 0x83) + struct.unpack_from('<i', blob, pos)[0]
        if dest in route:
            found[pos+shift] = dest
    return found


def references(blob, elf, code, route, selected, source):
    leads = candidates(blob, elf.get_section_by_name('.text'), route)
    frame = elf.get_section_by_name('.eh_frame')
    fde = frame.data()
    with INDEX.open() as rows:
        frames = {int(r['start_va'], 16): (int(r['end_va'], 16), int(r['fde_va'], 16))
                  for r in csv.DictReader(rows, delimiter='\t') if r['section'] == '.text'}
    starts = sorted(frames)
    wanted = defaultdict(dict)
    for field, dest in leads.items():
        start = starts[bisect.bisect_right(starts, field) - 1]
        wanted[start][field] = dest
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    result = []
    matched = set()
    for start, sites in sorted(wanted.items()):
        end, entry = frames[start]
        pc, length = struct.unpack_from('<iI', fde, entry+8-frame['sh_addr'])
        check(entry+8+pc == start and length == end-start, 'FDE extent')
        body = code(start, end-start)
        cursor = start
        for ins in md.disasm(body, start):
            check(ins.address == cursor, 'gap in decoding')
            cursor += ins.size
            if ins.mnemonic in ('call', 'jmp') and ins.imm_size == 4:
                field = ins.address + ins.imm_offset
                dest = ins.operands[0].imm
                kind = 4
            elif ins.disp_size == 4 and any(op.type == cs.CS_OP_MEM and
                                            op.mem.base == cs.x86.X86_REG_RIP for op in ins.operands):
                field = ins.address + ins.disp_offset
                dest = cursor + ins.disp
                kind = 9
            else:
                continue
            if dest not in route:
                continue
            check(sites.pop(field, None) == dest, 'lead/decoder disagreement')
            slot = route[dest]
            provider, _, name, _, _, rel, _ = selected[slot]
            check((kind, rel) in ((4, '7'), (9, '6')), 'PLT/GOT route')
            addend = field - cursor
            if provider == LIBC:
                check(source[field] == (name, kind, dest, addend, start, end), 'libc source field')
                matched.add(field)
            displacement = struct.pack('<i', dest + addend - field)
            check(code(field, 4) == displacement, 'encoded displacement')
            # Re-decode an in-memory one-bit displacement mutation. Neither
            # redirecting to a different slot nor leaving the GOT is a match.
            copy = bytearray(ins.bytes)
            copy[field-ins.address] ^= 1
            altered, = md.disasm(bytes(copy), ins.address)
            moved = altered.operands[0].imm if kind == 4 else cursor + altered.disp
            check(moved != dest and route.get(moved) != slot, 'misdirected reference accepted')
            result.append((slot, start, end, ins.address, ins.bytes.hex(), ins.mnemonic))
        check(cursor == end and not sites, 'partial FDE or undecoded lead')
    check(set(source) == matched, 'incomplete libc field comparison')
    return result


def main():
    lock = Path('src/hl-node/Cargo.lock').read_bytes()
    check(digest(lock) == LOCK, 'lock changed')
    print('hl-node-lock', LOCK)
    print('fde-index', digest(INDEX.read_bytes()))
    with BINARY.open('rb') as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as blob:
        check(digest(blob) == TARGET, 'target changed')
        elf = ELFFile(f)
        text = elf.get_section_by_name('.text')
        def code(va, length):
            offset = va - text['sh_addr']
            check(0 <= offset <= text['sh_size'] - length, 'outside text')
            at = text['sh_offset'] + offset
            return blob[at:at+length]
        selected, probe = compare(*inventory(elf))
        route = routes(elf, selected)
        source = source_fields({r[2] for r in selected.values() if r[0] == LIBC}, code)
        sites = references(blob, elf, code, route, selected, source)
        for slot, key in sorted(selected.items(), key=lambda item: item[1]):
            refs = [r for r in sites if r[0] == slot]
            check(refs, 'no selected reference')
            print('slot', hex(slot), *key, 'in-probe' if key in probe else 'absent-in-probe', len(refs))
            for _, start, end, pc, raw, mnemonic in refs:
                print(' ref', hex(start), hex(end), hex(pc), raw, mnemonic)
        for lib in (LIBC, *TLS):
            rows = [r for r in sites if selected[r[0]][0] == lib]
            print(lib, 'slots', len({r[0] for r in rows}), 'FDEs', len({r[1] for r in rows}),
                  'references', len(rows), sorted(Counter(r[-1] for r in rows).items()))
        print('rejected one-bit displacement changes', len(sites))
        print('matched libc source fields', len(source))
        print('FDEs with selected references', len({r[1] for r in sites}))


if __name__ == '__main__':
    main()
