"""Offline IDNA location comparison. Run from repository root with python3."""
import csv
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from collections import defaultdict

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile

sys.path.insert(0, 'tools')
from byte_progress import compare_data

P = Path(__file__).resolve().parent.relative_to(Path.cwd())
W = Path('work/i11389-b')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = b'/home/ubuntu/hl/code_Mainnet/z_vendor/idna/src/'
FILES = [PREFIX + name for name in (b'uts46.rs', b'punycode.rs')]


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compiled_locations(obj):
    # Resolve absolute section-symbol plus addend into the merged string pool.
    result = defaultdict(dict)
    paths = {}
    for sec in obj.iter_sections():
        if not sec.name.startswith('.rela.data.rel.ro'):
            continue
        body = obj.get_section(sec['sh_info']).data()
        if len(body) != 24 or sec.num_relocations() != 1:
            continue
        r = sec.get_relocation(0)
        if r['r_offset'] or r['r_info_type'] != 1:
            continue
        sym = obj.get_section(sec['sh_link']).get_symbol(r['r_info_sym'])
        if not isinstance(sym['st_shndx'], int):
            continue
        pool = obj.get_section(sym['st_shndx']).data()
        off = sym['st_value'] + r['r_addend']
        ptr, n, line, col = struct.unpack('<QQII', body)
        name = pool[off:off+n]
        if name in FILES:
            assert not ptr and pool[off+n] == 0
            paths[name] = pool[off:off+n+1]
            result[name][line, col] = body
    return result, paths


def references(elf):
    text = elf.get_section_by_name('.text')
    code = text.data()
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    refs = defaultdict(list)
    with open('work/index/node-115-fde.tsv') as f:
        for row in csv.DictReader(f, delimiter='\t'):
            a, b = (int(row[k], 16) for k in ('start_va', 'end_va'))
            if not 0x2e9d000 <= a < 0x2eac000:
                continue
            i = a - text['sh_addr']
            end = a
            for ins in cs.disasm(code[i:i+b-a], a):
                end = ins.address + ins.size
                if ins.mnemonic == 'lea' and ins.operands[1].mem.base == X86_REG_RIP:
                    dest = end + ins.operands[1].mem.disp
                    refs[dest].append([hex(a), hex(b), hex(ins.address), ins.bytes.hex()])
            assert end == b
    return refs


def main():
    target = Path('artifacts/node/115/hl-node')
    assert digest(target.read_bytes()) == SHA
    subprocess.run(['bash', str(P/'build.sh')], check=True)
    obj, = sorted((W/'release/deps').glob('idna-*.o'))
    with obj.open('rb') as f:
        source, paths = compiled_locations(ELFFile(f))
    with target.open('rb') as f:
        elf = ELFFile(f)
        refs = references(elf)
        ro = elf.get_section_by_name('.rodata')
        data = elf.get_section_by_name('.data.rel.ro')
        pool, slots = ro.data(), data.data()
        dyn = {a: (k, d) for a, k, d in struct.iter_unpack(
            '<QQq', elf.get_section_by_name('.rela.dyn').data())}

    records, rows, blob = [], [], bytearray()
    log = [SHA]
    evidence = str(P/'records.json')

    def add(a, section, label, body, actual, relocs, **details):
        comparison = compare_data(body, actual, relocs, dyn, a)
        assert comparison['raw_equal'] and comparison['relocation_qualified']
        row = dict(id=f'node115-idna-origin-{a:x}', target='node115',
                   component='foundation', dependency='vendored-crates',
                   section=section, address=a, size=len(body), label=label,
                   target_body_sha256=digest(actual), evidence=evidence,
                   source_kind='rustc 1.95.0 idna 1.0.3 release object',
                   boundary_basis=('Complete 24-byte input section with absolute path relocation'
                                   if relocs else 'Compiler file string including trailing NUL'),
                   source=dict(path=str(P/'source.bin'), encoding='binary', offset=len(blob),
                               length=len(body), body_sha256=digest(body)))
        if relocs:
            row['relocations'] = dict(path=evidence, pointer=['records', len(records), 'relocations'])
        rows.append(row)
        records.append(dict(address=hex(a), relocations=relocs, **details))
        blob.extend(body)

    for name in FILES:
        filename = name.split(b'/')[-1].decode()
        assert pool.count(name+b'\0') == 1 and source[name]
        pos = pool.index(name+b'\0')
        dest = pos + ro['sh_addr']
        add(dest, '.rodata', 'idna/src/'+filename, paths[name],
            pool[pos:pos+len(name)+1], [])
        log.append(f'{filename} name={dest:#x} compiled={len(source[name])}')
        used = set()
        for a, (kind, d) in sorted(dyn.items()):
            if d != dest:
                continue
            i = a - data['sh_addr']
            assert kind == 8 and 0 <= i <= len(slots)-24
            actual = slots[i:i+24]
            _, n, line, col = struct.unpack('<QQII', actual)
            assert n == len(name)
            match = (line, col) in source[name]
            log.append(f'{a:#x} {line}:{col} LEAs={len(refs[a])} ' +
                       ('equal' if match else 'unmatched'))
            if not match:
                continue
            body = source[name][line, col]
            assert refs[a]
            used.add((line, col))
            rel = [dict(offset=0, width=8, kind=8, addend=dest)]
            add(a, '.data.rel.ro', f'idna/src/{filename}:{line}:{col}', body,
                actual, rel, xrefs=refs[a])
            # An otherwise identical record pointing at the other file must fail.
            assert body not in source[next(x for x in FILES if x != name)].values()
            try:
                compare_data(body, actual, rel, {a: (8, dest+1)}, a)
            except ValueError as err:
                assert 'authenticated' in str(err)
            else:
                raise AssertionError('accepted moved destination')
            for index in (8, 16, 20):
                bad = bytearray(actual)
                bad[index] ^= 1
                assert not compare_data(body, bad, rel, dyn, a)['relocation_qualified']
        log.append('source-only positions '+str(sorted(source[name].keys()-used)))
    count = len(rows)-2
    log.append(f'{count} location matches, {len(blob)} raw equal bytes including paths, '
               f'{sum(len(r.get("xrefs", [])) for r in records)} LEAs')
    log.append(f'{count*4} rejected mutations (length, line, column, RELATIVE addend)')
    files = {'source.bin': bytes(blob), 'offline.log': ('\n'.join(log)+'\n').encode()}
    for path, content in [('records.json', dict(target_sha256=SHA, records=records)),
                          ('candidates.json', dict(schema_version=1, windows=[], data_windows=rows))]:
        files[path] = (json.dumps(content, separators=(',', ':'))+'\n').encode()
    for path, raw in files.items():
        (W/path).write_bytes(raw)
        assert raw == (P/path).read_bytes(), path
    print('\n'.join(log[-3:]))


if __name__ == '__main__':
    main()
