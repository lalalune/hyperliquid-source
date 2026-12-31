"""RE-008 #3928. Compare the CStaking bin visitor across an Error crate boundary."""
import importlib.util
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('bin_control', HERE/'verify.py')
old = importlib.util.module_from_spec(spec)
spec.loader.exec_module(old)
check, sha = old.check, old.sha
START, END = old.START, old.END
WINDOW_PREFIX = 'node115-staking-cstaking-bin-48099b0'
REL = 'research/work-items/RE-008-staking-cstaking-bin-48099b0'
SITES = [(dst, dst, kind, symbol, va) for _, dst, kind, symbol, va in old.SITES]


def build_delta(records, bodies_sha, census_sha):
    r, = records
    check((r['start'], r['end']) == (START, END), 'extent')
    check(r['placed_sha256'] == r['target_sha256'] == bodies_sha, 'hash')
    return dict(windows=[dict(id=WINDOW_PREFIX, component='staking', target='node115',
        label='CStaking byte sequence rejection (0x48099b0)', start=START, end=END,
        target_body_sha256=bodies_sha, source=dict(path=REL+'/bodies.bin', encoding='binary',
        offset=0, body_sha256=bodies_sha), source_kind='first-party clean-room Rust rebuild',
        boundary_basis='Full #115 FDE and rustc 1.95.0 read_seq section with ten ELF RELA placements',
        evidence=REL+'/census.json')], evidence_sha256={REL+'/census.json': census_sha, REL+'/bodies.bin': bodies_sha})


def split(source):
    start = source.index(b'use std::fmt;')
    stop = source.index(b'#[derive(Deserialize)]')
    failure = source[start:stop].replace(b'#[inline(never)]\n    fn invalid_length',
                                         b'#[inline]\n    fn invalid_length')
    check(b'#[inline]\n    fn invalid_length' in failure, 'inline hint')
    return source[:start]+b'use std::fmt;\nuse failure::Error;\n'+source[stop:], failure


def check_data(root, name, binary, elf):
    """Follow the read_seq object edges through the two Expected vtables."""
    def read(va, n):
        off = next(elf.address_offsets(va))
        return binary[off:off+n]

    def one(section, offset, kind=1, addend=0):
        r, = obj.get_section_by_name('.rela'+section.name).iter_relocations()
        check((r['r_offset'], r['r_info_type'], r['r_addend']) == (offset, kind, addend), 'data RELA')
        return syms.get_symbol(r['r_info_sym'])

    def section(sym):
        check(sym['st_value'] == 0, 'data offset')
        return obj.get_section(sym['st_shndx'])

    objects = [ELFFile(io.BytesIO(path.read_bytes())) for path in root.glob('lib.probe.*.rcgu.o')]
    obj, = [o for o in objects if o.get_section_by_name('.text.'+name)]
    syms = obj.get_section_by_name('.symtab')
    refs = {r['r_offset']: syms.get_symbol(r['r_info_sym'])
            for r in obj.get_section_by_name('.rela.text.'+name).iter_relocations()}
    desc = section(refs[32])
    check(desc.data() == read(0x6499748, 16) and
          section(one(desc, 0)).data() == read(0x458340, 32), 'length descriptor')
    methods = []
    for site, ptr in [(39, 0x64978f8), (108, 0x649acb8)]:
        table = section(refs[site])
        method = one(table, 24)
        check(table.data() == read(ptr, 32) and 'Expected' in method.name, 'vtable')
        methods.append(method.name)
    fmt = section(method)
    ref = one(fmt, 14, 2, -4)
    check(section(ref).data() == read(0x916728, 19), 'EpochTracker descriptor')
    raw = fmt.data()
    placed = bytearray(raw)
    check(len(raw) == 25 and raw[14:18] == bytes(4), 'fmt extent')
    struct.pack_into('<i', placed, 14, 0x916728-0x4d9c5b0-18)
    check(placed == read(0x4d9c5b0, 25), 'existing EpochTracker window')
    return dict(methods=methods, raw=raw.hex(), placed=placed.hex(), expected=desc.data().hex(),
                vtables=[section(refs[site]).data().hex() for site in (39, 108)])


def main():
    old.main()
    control = json.loads((HERE/'comparison.json').read_bytes())
    binary = Path('artifacts/node/115/hl-node').read_bytes()
    check(sha(binary) == control['node'] == old.NODE, 'digest')
    elf = ELFFile(io.BytesIO(binary))
    text = elf.get_section_by_name('.text')
    off = text['sh_offset']+START-text['sh_addr']
    target = binary[off:off+END-START]
    check(target.hex() == control['target'], 'control bytes')
    probe, failure = split((HERE/'probe.rs').read_bytes())
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp).resolve()
        env = dict(os.environ, CARGO_HOME=str(root/'home'), CARGO_TARGET_DIR=str(root/'build'),
                   RUSTFLAGS='-Cembed-bitcode=yes')
        env.pop('CARGO_ENCODED_RUSTFLAGS', None)
        subprocess.run(['cargo', '+1.95.0', 'build', '--offline', '--release', '--locked', '-j4',
                        '--manifest-path', old.MANIFEST, '-p', 'rmp-serde', '-p', 'serde'], env=env, check=True)
        deps = root/'build/release/deps'
        primary = old.build(root/'a', deps, probe, True, failure)
        check(primary == old.build(root/'b', deps, probe, failure=failure), 'double build')
        linked = check_data(root/'a', primary[0], binary, elf)
        check(linked == check_data(root/'b', primary[0], binary, elf), 'data replay')
        cold = failure.replace(b'#[inline]', b'#[inline(never)]')
        neg = old.build(root/'c', deps, probe, failure=cold)
        check(len(neg[1]) == 226 and neg[2][2][1] == 9, 'indirect length call')
    name, raw, fields, (cie, fde, lsda) = primary
    placed = old.place(raw, fields, target, SITES)
    check(placed == target and placed != binary[off+1:off+1+len(raw)], 'placed equality')
    check(not lsda and cie.hex() == control['node_cie'] and
          fde[12:].rstrip(bytes(1)) == bytes.fromhex(control['node_fde'])[12:].rstrip(bytes(1)), 'CFI')
    for i in range(len(raw)):
        damaged = bytearray(raw)
        damaged[i] ^= 1
        try:
            result = old.place(damaged, fields, target, SITES)
        except ValueError:
            continue
        check(result != target, 'single-byte corruption')
    for i, (src, dst, typ, symbol, va) in enumerate(SITES):
        for mutated in (fields[:i]+[(src, typ, -3, fields[i][3])]+fields[i+1:], fields[:i]+fields[i+1:]):
            try:
                old.place(raw, mutated, target, SITES)
            except ValueError:
                continue
            raise ValueError('bad relocation accepted')
        wrong = SITES.copy()
        wrong[i] = (src, dst, typ, symbol, va+1)
        try:
            old.place(raw, fields, target, wrong)
        except ValueError:
            continue
        raise ValueError('wrong destination accepted')
    skip = {j for site in SITES for j in range(site[0], site[0]+4)}
    peers = []
    for _, addr in control['peer_scores']:
        start = off+int(addr, 16)-START
        diff = sum(a != b and i not in skip for i, (a, b) in
                   enumerate(zip(raw, binary[start:start+len(raw)], strict=True)))
        peers.append((diff, addr))
    peers.sort()
    check(peers[0] == (0, hex(START)) and peers[1][0] > 0, 'ambiguous FDE')
    row = dict(**control['frame'], symbol=name, raw=raw.hex(), fields=fields, sites=SITES,
               target_sha256=sha(target), placed_sha256=sha(placed), cie_hex=cie.hex(), fde_hex=fde.hex(),
               raw_equal=sum(x == y for x, y in zip(raw, target)), peer_scores=peers)
    doc = dict(target=old.NODE, compiler=control['compiler'], flags=old.FLAGS, lock=control['lock'],
               source=sha(probe), failure=sha(failure), control=sha((HERE/'comparison.json').read_bytes()),
               data_edges=linked, indirect_raw=neg[1].hex(), indirect_fields=neg[2], records=[row])
    for file, data in [('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', placed)]:
        if sys.argv[1:] == ['--write']:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print('Cross-crate', hex(START), 'raw', row['raw_equal'], 'placed', len(placed), 'RELA', len(fields))
    print('Closest FDEs', peers[:3], 'indirect control', len(neg[1]))
    print('PASS', old.NODE, 'two builds, CFI, unique outside RELA, corruption controls')


if __name__ == '__main__':
    main()
