"""Static RE-002 replay. Run from the repository root."""
import csv
import hashlib
import json
import re
import struct
import tomllib
from collections import Counter, defaultdict
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent.parent
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
NODE = Path('artifacts/node/115/hl-node')
MEMBERS = set('bzip2-sys librocksdb-sys libz-sys lz4-sys zstd-sys secp256k1-sys blst tikv-jemalloc-sys sha3-asm blake3'.split())
LINKS = {
    'source-link': '86a31e3bec91a69b8e58786cd9fc05d42eea1e2009b1f65f617417a417b8b45e',
    'text-tail': 'e5512774f5390273db6446ec9878f51a1933de71363f69be712caece5bbfbd83',
}
# table load, number of cells, encoder
ROOTS = {
    0x5db0df0: (False, [(0x5db1115, 8)]),
    0x5e21b00: (True, [(0x5e21d60, 8)]),
    0x60e40e0: (True, [(0x60e4120, 8)]),
    0x616c010: (False, [(0x616c0b3, 65), (0x616c0d8, 65)]),
}
CODEC = re.compile(r'^(BZ2_|LZ4|ZSTD|inflate|deflate|_ZN6snappy)')
OPERATIONS = {
    True: ['-', '_ZN6snappy11RawCompressEPKcmPcPm', 'deflate', 'BZ2_bzCompress',
           'LZ4_compress_fast_continue', 'LZ4_compress_HC_continue', '-',
           'ZSTD_compress_usingCDict ZSTD_compress_usingDict'],
    False: ['-', '_ZN6snappy13RawUncompressEPKcmPc', 'inflate', 'BZ2_bzDecompress',
            'LZ4_decompress_safe_continue', 'LZ4_decompress_safe_continue', '-',
            'ZSTD_decompress_usingDict'],
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def packet(name):
    return ROOT / ('RE-002-node115-' + name)


def audit(raw, code):
    inv = json.loads((packet('vendor-inventory') / 'inventory.json').read_bytes())
    prov = json.loads((ROOT / 'RE-002-build-provenance/provenance-115.json').read_bytes())
    assert inv['target']['sha256'] == prov['sha256'] == SHA
    for key, prefix in [('vendored', 'z_vendor'), ('forks', 'z_forks')]:
        paths = {x['directory'] for x in inv[key]}
        reported = {x['value']['dir'] if key == 'vendored' else x['value']
                    for x in prov['facts'] if x['key'] == 'crate.' + prefix + '_dir'}
        observed = set(x.decode() for x in re.findall(prefix.encode() + rb'/([a-zA-Z0-9_.+-]+)/', raw))
        def family(names):
            return {n for n in names if n in MEMBERS or any(n.startswith(m + '-') and
                    n[len(m)+1:][:1].isdigit() for m in MEMBERS)}
        assert family(paths) == family(reported) == family(observed)
        print(prefix, sorted(family(paths)))
    stats = defaultdict(Counter)
    versions = defaultdict(set)
    starts = {}
    for name in ['vendor-census', 'native-libs-wave2-census']:
        d = json.loads((packet(name) / 'census.json').read_bytes())
        bodies = (packet(name) / 'bodies.bin').read_bytes()
        assert d['target']['sha256'] == SHA and digest(bodies) == d['bodies']['sha256']
        for r in d['records']:
            m = r['crate']
            if not r.get('native') or m not in MEMBERS:
                continue
            a, n, o = r['start'], r['end'] - r['start'], r['source_offset']
            assert a not in starts
            starts[a] = (m, r['symbol'], r['raw_equal'], n)
            src, dst = bodies[o:o+n], code(a, n)
            assert digest(src) == r['source_body_sha256'] and digest(dst) == r['target_body_sha256']
            assert (src == dst) == r['raw_equal']
            versions[m].update(r['candidate_versions'])
            stats[m].update(rows=1, size=n, equal=int(src == dst),
                            ambiguous=int(len(r['candidate_versions']) > 1))
    assert set(stats) == MEMBERS
    print('member rows bytes raw-equal-rows multi-version-rows census-candidates')
    for m, s in sorted(stats.items()):
        print(m, s['rows'], s['size'], s['equal'], s['ambiguous'], *sorted(versions[m]))
    return starts


def walk(ins, calls, start):
    """Local may-reach, both conditional successors, opaque returning calls."""
    seen, todo, hits = set(), [start], set()
    while todo:
        pc = todo.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = ins[pc]
        if pc in calls:
            hits.add(calls[pc])
        if i.mnemonic.startswith('j'):
            assert i.operands[0].type == cs.x86.X86_OP_IMM
            if i.operands[0].imm in ins:
                todo.append(i.operands[0].imm)
        assert i.mnemonic != 'notrack jmp'
        if i.mnemonic not in ('jmp', 'ret', 'ud2') and pc+i.size in ins:
            todo.append(pc+i.size)
    return hits


def check_table(data, base, ins, calls, encode):
    operations = OPERATIONS[encode]
    core = {name for group in OPERATIONS.values() for row in group for name in row.split()} - {'-'}
    entries = [base + v for v, in struct.iter_unpack('<i', data)]
    paths = {pc: walk(ins, calls, pc) & core for pc in set(entries)}
    for tag, pc in enumerate(entries):
        expected = operations[7 if tag == 64 else tag if tag < 8 else 0]
        if paths[pc] != set(expected.split()) - {'-'}:
            raise ValueError(f'tag {tag} -> {pc:#x} violates codec mapping')
    assert (entries[4] != entries[5]) == encode
    if len(entries) == 65:
        assert entries[64] == entries[7] and len(set(entries[8:64] + entries[:1])) == 1
        assert entries[6] != entries[0]
    else:
        assert entries[0] == entries[6]
    return entries


def destinations(targets, fdes, read, code, starts):
    pins = {'rocksdb-snappy-' + k: v for k, v in LINKS.items()}
    pins.update({
        'zstd-text-tail': 'c19a30da284d31f1ffe9cb942b7567fb48adf6fa1d15265c3462382573ebf26d',
        'zstd-source-link': 'e4914876a7f3f917cfc95a298152b49f6d18ab8d0fac8705fe90f535921eb435',
        'lz4-source-link': 'daf9083edfc3f4b586df1930335d92e0dec6accb4d0f51dc50fbf3376a5a1bdf',
        'zlib-source-link': 'e1b1299e9303b06903c621a09bf8d5e0857beef3eeb9d1dcedc1d5494bdecd58',
        'bzip2-c-link': '3f10b461cbc631adcf1d2296ec065f3f3a58f3cd4f99385b58ef848dc656f092',
    })
    wanted = {v: k for k, v in targets.items()}
    assert len(wanted) == len(targets)
    matched = {}
    for label, pin in pins.items():
        report = (packet(label) / 'linked-comparison.json').read_bytes()
        assert digest(report) == pin
        d = json.loads(report)
        assert d['target_sha256'] == SHA
        linked = (packet(label) / 'linked-code.bin').read_bytes()
        for r in d['records']:
            o = r['offset']
            a = d['sections']['.code']['va'] + o if label == 'bzip2-c-link' else r['start']
            if a not in wanted:
                continue
            assert wanted[a] in {b['symbol'] for b in r.get('builds', [r])}
            n = r['length'] if 'length' in r else r['end'] - a
            assert digest(linked[o:o+n]) == r['sha256'] == digest(code(a, n))
            assert a not in matched
            matched[a] = (label, n)
    for a, name in sorted(wanted.items()):
        if a not in matched:
            crate, symbol, equal, n = starts[a]
            assert equal and name == symbol
            matched[a] = ('raw-' + crate, n)
        label, n = matched[a]
        f = int(fdes[a]['fde_va'], 16)
        assert struct.unpack('<iI', read('.eh_frame', f+8, 8)) == (a-f-8, n)
        print(f'callee {a:x} {n} {label} {name}')
    print('callee bytes', sum(n for label, n in matched.values()))


def switch(ins, load, cells):
    # Decode the bounded indexed load through the indirect branch.
    i = ins[load]
    seq = []
    while i.address < load + 24:
        seq.append(i.mnemonic + ' ' + i.op_str)
        if i.mnemonic == 'notrack jmp':
            break
        i = ins[i.address+i.size]
    if cells == 65:
        assert seq[1:] == ['movzx edx, al', 'movsxd rdx, dword ptr [rcx + rdx*4]',
                           'add rdx, rcx', 'notrack jmp rdx']
        assert seq[0].startswith('lea rcx, ')
    else:
        index = 'r15' if load == 0x5e21d60 else 'rax'
        extend = ['movzx eax, al'] if load == 0x5db1115 else []
        assert seq[1:] == extend + [f'movsxd rax, dword ptr [rdx + {index}*4]',
                                    'add rax, rdx', 'notrack jmp rax']
        assert seq[0].startswith('lea rdx, ')
    guards = {0x5db1115: (0x5db110d, 0x5db1570), 0x5e21d60: (0x5e21d4f, 0x5e21d78),
              0x60e4120: (0x60e4114, 0x60e4138), 0x616c0b3: (0x616c0ab, 0x616c840),
              0x616c0d8: (0x616c0d0, 0x616c840)}
    guard, high = guards[load]
    cmp = ins[guard]
    branch = ins[guard+cmp.size]
    assert cmp.mnemonic == 'cmp' and cmp.operands[1].imm == cells-1
    assert branch.mnemonic == 'ja' and branch.operands[0].imm == high
    if cells == 8:
        cmp = ins[high]
        branch = ins[high+cmp.size]
        assert cmp.mnemonic == 'cmp' and cmp.operands[1].imm == 64
        assert branch.mnemonic in ('je', 'jne')
        fall = branch.address + branch.size
        while ins[fall].mnemonic == "nop":
            fall += ins[fall].size
        taken = branch.operands[0].imm
        return (taken, fall) if branch.mnemonic == 'je' else (fall, taken)


def replay():
    if not __debug__:
        raise RuntimeError('requires Python assertions')
    raw = NODE.read_bytes()
    assert digest(raw) == SHA
    print('RE-002 #3929 node #115', SHA)
    with NODE.open('rb') as stream:
        elf = ELFFile(stream)
        sections = {s: elf.get_section_by_name(s).header for s in ['.text', '.rodata', '.eh_frame']}

    def read(section, va, n):
        h = sections[section]
        off = va - h.sh_addr
        assert 0 <= off <= h.sh_size - n
        return raw[h.sh_offset+off:h.sh_offset+off+n]

    def code(va, n):
        return read('.text', va, n)

    starts = audit(raw, code)
    with open('work/index/node-115-fde.tsv') as f:
        fdes = {int(r['start_va'], 16): r for r in csv.DictReader(f, delimiter='\t')}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    seen, targets, counts = set(), {}, Counter()
    for suffix, pin in LINKS.items():
        p = packet('rocksdb-snappy-' + suffix)
        report = (p / 'linked-comparison.json').read_bytes()
        assert digest(report) == pin
        d = json.loads(report)
        linked = (p / 'linked-code.bin').read_bytes()
        assert digest(linked) == d['code_sha256'] and d['target_sha256'] == SHA
        if suffix == 'source-link':
            lock = (p / 'rocksdb-zlib131.lock').read_bytes()
            assert digest(lock) == d['lock_sha256']
            for pkg in tomllib.loads(lock.decode())['package']:
                if pkg['name'] in MEMBERS:
                    print('probe', pkg['name'], pkg['version'], pkg['checksum'])
        for r in d['records']:
            a = r['start']
            if a not in ROOTS:
                continue
            build, = r['builds']
            assert a not in seen
            seen.add(a)
            encode, tables = ROOTS[a]
            n, f, o = r['end']-a, r['fde'], r['offset']
            assert f == int(fdes[a]['fde_va'], 16) and r['end'] == int(fdes[a]['end_va'], 16)
            delta, size = struct.unpack('<iI', read('.eh_frame', f+8, 8))
            assert (f+8+delta, size) == (a, n)
            body = code(a, n)
            assert linked[o:o+n] == body and digest(body) == r['sha256']
            counts['bytes'] += n
            print(f'FDE {a:#x} {n}', build['unit'], build['symbol'])
            ins = {i.address: i for i in md.disasm(body, a)}
            assert sum(i.size for i in ins.values()) == n
            fields = {a+x: (kind, name, dest, add) for x, kind, name, dest, add in build['fields']}
            calls = {}
            for field, (kind, name, dest, add) in fields.items():
                if not CODEC.match(name):
                    continue
                pc = field-1
                i = ins[pc]
                assert (kind, add, i.mnemonic, i.size, i.bytes[0]) == (4, -4, 'call', 5, 232)
                assert i.operands[0].imm == dest == targets.setdefault(name, dest)
                assert dest in fdes
                calls[pc] = name
                counts['calls'] += 1
                counts['census_starts'] += int(dest in starts)
                print(f'  {pc:x} {i.bytes.hex()} {dest:x}', name, starts[dest][0] if dest in starts else '-')
            for load, cells in tables:
                i = ins[load]
                assert i.mnemonic == 'lea' and i.operands[1].mem.base == cs.x86.X86_REG_RIP
                base = load+i.size+i.disp
                kind, name, dest, add = fields[load+i.disp_offset]
                assert kind == 2 and name.startswith('.rodata.') and dest+add+4 == base
                data = read('.rodata', base, 4*cells)
                entries = check_table(data, base, ins, calls, encode)
                high = switch(ins, load, cells)
                if high:
                    assert high == (entries[7], entries[6])
                    print('  high tag 64 / other', *map(hex, high))
                counts['cells'] += cells
                print(f'  table {base:x} cells={cells} sha256={digest(data)}')
                for pc in sorted(set(entries)):
                    tags = [str(k) for k, v in enumerate(entries) if v == pc]
                    print('   ', ','.join(tags), '->', hex(pc))
                bad = bytearray(data)
                bad[8:12] = data[12:16]
                try:
                    check_table(bad, base, ins, calls, encode)
                except ValueError as exc:
                    print('  rejected', exc)
                else:
                    raise AssertionError('accepted redirection')
    assert seen == ROOTS.keys()
    destinations(targets, fdes, read, code, starts)
    print('distinct symbols', len(targets), 'distinct destinations', len(set(targets.values())), dict(counts))


if __name__ == '__main__':
    replay()
