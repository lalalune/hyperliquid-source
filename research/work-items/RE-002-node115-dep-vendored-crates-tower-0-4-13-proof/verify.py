"""Replay the sv1 Tower poll section and its two replacement cleanups."""
import csv
import hashlib
import json
import struct
import sys
import tarfile
import tomllib
from io import BytesIO
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
V = HERE.parent / 'RE-002-node115-vendor-inventory'
W = HERE.parent / 'RE-002-node115-thinlto-wave2-census'
L = HERE.parent / 'RE-002-node115-thinlto-external-slots-link'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
P = 0x2e494b0
C = 0x2b71350
KEY = 'tower-0.4.13'
if not __debug__:
    sys.exit('requires assertions')


def sha(b):
    return hashlib.sha256(b).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def only(items):
    item, = items
    return item


def reject(fn, data, name):
    try:
        fn(data)
    except AssertionError:
        print('rejected', name)
        return
    raise ValueError(name)


def calls(data):
    # LSDA with omitted LPStart, indirect PC-relative type table and ULEB call sites.
    assert data[:4] == bytes.fromhex('ff9b2d01')
    stream = BytesIO(data[5:5 + data[4]])
    rows = []
    while stream.tell() < data[4]:
        row = []
        for _ in range(4):
            value = shift = 0
            while True:
                byte = stream.read(1)[0]
                value |= (byte & 127) << shift
                if byte < 128:
                    break
                shift += 7
            row.append(value)
        if row[2]:
            rows.append(row)
    assert rows == [[202, 8, 523, 0], [368, 8, 549, 0], [559, 8, 575, 1]]
    return rows


def main():
    node = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    assert sha(node) == SHA
    print('node115', SHA)
    elf = ELFFile(BytesIO(node))
    assert elf['e_machine'] == 'EM_X86_64'

    def read(section, va, n):
        s = elf.get_section_by_name(section)
        off = va - s['sh_addr']
        assert 0 <= off <= s['sh_size'] - n
        pos = s['sh_offset'] + off
        return node[pos:pos+n]

    wave = load(W / 'census.json')
    lock = wave['locks'][0]
    raw = (ROOT / lock['lockfile']).read_bytes()
    assert sha(raw) == lock['sha256']
    tower = only(x for x in tomllib.loads(raw.decode())['package'] if x['name'] == 'tower')
    assert tower['version'] == '0.4.13'
    assert tower['checksum'] == load(V / 'archive-checksums.json')[KEY]
    source = (HERE / 'oneshot.rs').read_bytes()
    assert sha(source) == '57a665a40472f3f27680bf597613da7f6c81c71d2a004cac5932c16284323652'
    if len(sys.argv) == 2:
        archive = Path(sys.argv[1]).read_bytes()
        assert sha(archive) == tower['checksum']
        with tarfile.open(fileobj=BytesIO(archive)) as tar:
            for file in ['src/util/oneshot.rs', 'LICENSE']:
                assert tar.extractfile(KEY + '/' + file).read() == (HERE / Path(file).name).read_bytes()
    print('sv1 lock', sha(raw), 'tower', tower['checksum'])
    inv = load(V / 'inventory.json')
    coords = load(V / 'source-coordinate-results.json')
    prov = load(HERE.parent / 'RE-002-build-provenance/provenance-115.json')
    assert inv['target']['sha256'] == coords['node_sha256'] == prov['sha256'] == SHA
    assert only(x for x in inv['vendored'] if x['directory'] == KEY)['source_files'] == ['src/util/oneshot.rs']
    item = only(x for x in coords['comparisons'] if x['recorded_directory'] == KEY)
    assert item['coordinates'] == item['inside_line'] == 2
    evidence = only(x for x in prov['facts'] if x['value'] == dict(dir=KEY, version_in_path='0.4.13'))['evidence']
    suffix = b'z_vendor/tower-0.4.13/src/util/oneshot.rs'
    path = b'/home/ubuntu/hl/code_Mainnet/' + suffix
    ro = elf.get_section_by_name('.rodata')
    buf = ro.data()
    assert buf.count(suffix) == evidence['occurrences'] == 1
    assert ro['sh_offset'] + buf.index(suffix) == int(evidence['file_offset'], 16)
    file_va = ro['sh_addr'] + buf.index(path)
    locations = {}
    for addr, info, addend in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
        if info == 8 and addend == file_va:
            size, line, col = struct.unpack('<QII', read('.data.rel.ro', addr+8, 16))
            assert size == len(path) and line not in locations
            locations[line] = (col, addr)
    assert set(locations) == {93, 101}
    texts = []
    for line, prefix in [(93, b'expect("'), (101, b'panic!("')]:
        col, addr = locations[line]
        fragment = source.splitlines()[line-1][col-1:]
        assert fragment.startswith(prefix)
        texts.append(fragment[len(prefix):].split(b'"')[0])
        print('location', hex(addr), line, col, texts[-1].decode(), 'individual hits', buf.count(texts[-1]))
    pair = b''.join(texts)
    assert buf.count(pair) == 1
    first = ro['sh_addr'] + buf.index(pair)

    windows = [r for r in load(ROOT / 'research/catalogue/byte-coverage.json')['windows']
               if r['target'] == 'node115']
    state = only(r for r in windows if 'drop_in_place$LT$tower..util..oneshot..State' in r['label'])
    responses = sorted(r['start'] for r in windows if
                       'drop_in_place$LT$http..response..Response$LT$axum_core..body..Body$GT$$GT$' in r['label'])
    S = state['start']
    assert S == wave['records'][435]['start']
    assert wave['records'][435]['cgu'] == wave['records'][441]['cgu']
    assert 'Infallible' in wave['records'][435]['symbol']
    print('state', hex(S), 'response candidates', *map(hex, responses))
    indexed = {}
    with (ROOT / 'work/index/node-115-fde.tsv').open() as f:
        for row in csv.DictReader(f, delimiter='\t'):
            va = int(row['start_va'], 16)
            if va in (P, C, S, *responses):
                indexed[va] = row
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    def function(va):
        row = indexed[va]
        fde = int(row['fde_va'], 16)
        _, delta, rel, size = struct.unpack('<IIiI', read('.eh_frame', fde, 16))
        assert fde + 8 + rel == va and va + size == int(row['end_va'], 16)
        if va == P:
            cie = fde + 4 - delta
            assert read('.eh_frame', cie+8, 5) == b'\x01zPLR'
            assert read('.eh_frame', cie+23, 2) == b'\x1b\x1b'
            n, off = struct.unpack('<Bi', read('.eh_frame', fde+16, 5))
            assert n == 4 and fde+17+off == int(row['lsda_va'], 16)
        body = read('.text', va, size)
        w = only(r for r in windows if r['start'] == va)
        assert sha(body) == w['target_body_sha256']
        ins = {i.address: i for i in md.disasm(body, va)}
        assert sum(i.size for i in ins.values()) == size
        for i in ins.values():
            if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if va <= dest < va+size:
                    assert dest in ins
                else:
                    assert va not in (P, C)
        return body, ins

    _, caller = function(C)
    assert caller[C+139].op_str == hex(P) and caller[C+139].mnemonic == 'call'
    assert caller[C+144].op_str == 'dword ptr [rbx], 3'
    print('RouteFuture', hex(C+139), 'call', hex(P), 'then', caller[C+144].op_str)
    _, drop = function(S)
    target, ins = function(P)
    for group in [drop, ins]:
        ops = [(i.mnemonic, i.op_str) for i in group.values()]
        assert ('sub', 'rcx, 3') in ops and ('cmovae', 'rax, rcx') in ops
    lsda = read('.gcc_except_table', int(indexed[P]['lsda_va'], 16), 48)
    rows = calls(lsda)
    corrupt = bytearray(lsda)
    corrupt[corrupt.index(b'\x8b\x04')] ^= 1
    reject(calls, corrupt, 'LSDA first landing pad moved one byte')
    for start, size, pad, action in rows:
        assert P+start in ins and P+start+size in ins and P+pad in ins
        call = only(i for a, i in ins.items() if P+start <= a < P+start+size and i.mnemonic == 'call')
        print('LSDA', start, size, pad, action, hex(call.address), '->', hex(P+pad))
    for off in [0x42, 0x6d, 0xc1, 0xef, 0xfd, 0xd2, 0x178, 0x20e, 0x215, 0x219, 0x220, 0x228, 0x22f, 0x23a]:
        i = ins[P+off]
        print(hex(i.address), i.mnemonic, i.op_str)
    for off, value in [(0xd2, 4), (0x178, 5), (0x20e, 4), (0x228, 5)]:
        assert ins[P+off].op_str == f'qword ptr [r14], {value}'
    assert ins[P+0x220].op_str == ins[P+0x23a].op_str == '0x63f0a50'
    assert ins[P+0x22f].op_str == 'rdi, rsp'
    assert ins[P+0x215].op_str == ins[P+0xdc].op_str
    assert ins[P+0x219].op_str == ins[P+0xe0].op_str

    linked = load(L / 'linked-comparison.json')
    assert linked['target_sha256'] == wave['target']['sha256'] == SHA
    original = wave['records'][441]
    row = only(r for r in linked['records'] if r['start'] == P)
    assert row['index'] == 441 and row['wave'] == 'wave2' and original['start'] == P
    assert 'oneshot..Oneshot' in original['symbol'] and original['bin_name'] == lock['bin_name']
    def section(folder, name, record):
        pos = record['source_offset']
        body = (folder / name).read_bytes()[pos:pos+len(target)]
        assert sha(body) == record['source_body_sha256']
        return body
    raw = section(W, 'bodies.bin', original)
    base = section(L, 'linked-code.bin', row)
    assert sha(raw) == row['unlinked_sha256'] and sha(target) == row['target_body_sha256']
    def diff(a, b):
        return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]
    print('sv1 .text', raw.hex())
    print('ELF offset/type/addend', ' '.join(
        f"{r['offset']}/{r['kind']}/{r['addend']}" for r in original['relocations']))
    assert set(diff(raw, base)) <= {n+j for n in row['placed'] for j in range(4)}
    gaps = diff(base, target)
    assert gaps == only(w for w in windows if w['start'] == P)['raw_difference_offsets']
    assert gaps == [r['offset']+j for r in row['relocations'] for j in range(4)]
    print('raw / external / size', len(raw)-len(diff(raw, target)), len(base)-len(gaps), len(target))
    bindings = {206:S, 372:S, 476:first+len(texts[0]), 483:locations[101][1],
                501:first, 508:locations[93][1]}
    def compare(offset, dest):
        r = only(r for r in row['relocations'] if r['offset'] == offset)
        assert r in original['relocations'] and r['width'] == 4 and r['addend'] == -4
        assert r['kind'] == (4 if offset in [206, 372, 563] else 2)
        i = ins[P+offset-(1 if r['kind'] == 4 else 3)]
        assert i.mnemonic == ('call' if r['kind'] == 4 else 'lea')
        expected = struct.pack('<i', dest+r['addend']-(P+offset))
        actual = target[offset:offset+4]
        print('field', offset, r['kind'], hex(dest), expected.hex(), actual.hex())
        assert expected == actual
    for off, dest in bindings.items():
        compare(off, dest)
    print('conditional equality', len(base)-len(gaps)+4*len(bindings), 'of', len(base))
    reject(lambda addr: compare(483, addr), locations[93][1], 'swapped panic coordinate')
    matches = []
    for addr in responses:
        function(addr)
        if struct.pack('<i', addr-P-567) == target[563:567]:
            matches.append(addr)
    compare(563, only(matches))
    print('response selected by target only, excluded from conditional score')


if __name__ == '__main__':
    main()
