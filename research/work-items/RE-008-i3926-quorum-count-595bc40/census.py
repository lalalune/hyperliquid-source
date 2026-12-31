"""RE-008 #3926. Static quorum policy comparison against node #115."""
from io import BytesIO
import json
from pathlib import Path
import runpy
import struct
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, 'tools')
import vaults_registry_i3925 as registry

prev = runpy.run_path('research/work-items/RE-008-i3926-tc-admit-5b2b460/census.py')
uw, base, compare, digest = (prev[k] for k in ('uw', 'base', 'compare', 'digest'))
START, END = 0x595bc40, 0x595c268
SHARD = 'research/byte-windows/fp-consensus.json'
ENTRY = 0x64e8780
CALLS = {0x64e6a98: ('weights5stake17', 0x4d3e1a0), 0x64dfb50: ('memcmp', None),
         0x64df830: ('unwrap_failed', 0x1680c10), 0x64df520: ('panic_const_add_overflow', 0x1681da0)}
POOL = {0x4592b0: 8, 0x459a10: 8, 0x451210: 8, 0x450170: 16}
LOC = {0x64a3718: ('navigate.rs', 534, 47), 0x64a2068: ('navigate.rs', 161, 36),
       0x64b68c8: ('accum.rs', 204, 1)}
EDGES = {0x1f: 0x64e6a98, 0x55: 0x4592b0, 0x78: 0x459a10, 0x325: 0x64dfb50,
         0x3b9: 0x451210, 0x3c5: 0x450170, 0x600: 0x64a3718, 0x606: 0x64df830,
         0x60f: 0x64a2068, 0x615: 0x64df830, 0x61c: 0x64b68c8, 0x622: 0x64df520}


def callers(node, im):
    assert node.slots[ENTRY] == hex(START)
    print('RELATIVE', hex(ENTRY), hex(START))
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for start, end, site, branch, dest, tag in (
        (0x2e112f0, 0x2e11afb, 0x2e118bc, 0x2e118f5, 0x2e11a2c, None),
        (0x595f880, 0x595fd17, 0x595f903, 0x595f90b, 0x595f9dd, 7),
        (0x5960390, 0x59608a8, 0x5960714, 0x5960720, 0x596079c, 8),
    ):
        assert im.ends[start] == end
        code = {i.address: i for i in dis.disasm(im.body(start), start)}
        assert code[site].bytes[:2] == b'\xff\x15' and im.operand(site, 2) == ENTRY
        assert code[branch].mnemonic == 'je' and code[branch].op_str == hex(dest)
        if tag:
            assert code[branch-2].bytes == b'\x84\xc0'
            assert code[dest].bytes == bytes([0xc6, 3, tag])
        else:
            assert code[site+6].op_str == 'r12d, eax' and code[branch-3].bytes == b'\x45\x84\xe4'
        print('caller', hex(start), hex(end), hex(site), im.at(site, branch+code[branch].size-site).hex(),
              hex(dest), code[dest].bytes.hex())


def glob_dat(image, addr, name='memcmp'):
    elf = ELFFile(BytesIO(image.data))
    rel, = [r for r in elf.get_section_by_name('.rela.dyn').iter_relocations() if r['r_offset'] == addr]
    assert rel['r_info_type'] == 6 and rel['r_addend'] == 0
    sym = elf.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym'])
    assert sym.name == name
    if name == 'quorum':
        assert sym['st_value'] == image.symbols[name] and sym['st_size'] == END-START
    else:
        assert sym['st_shndx'] == 'SHN_UNDEF'


def constant(obj, sec, off, size):
    kind, sym, add = obj.relocations(sec)[off]
    assert kind == 2
    _, _, idx, value, _ = obj.syms[sym]
    # The field is relative to the next instruction, so its addend is four low.
    at = value + add + 4
    assert at >= 0
    return obj.section(idx)[at:at+size]


def check_frame(actual, target, padding):
    assert not uw.differences(actual, dict(target, cfa=target['cfa'] + bytes(padding)))


def function(out, pattern, stem):
    objects = (uw.Object(f.read_bytes()) for f in out.glob(pattern))
    item, = [(o, i, size, name) for o in objects for names, i, pos, size in o.functions()
             for name in names if stem in name and pos == 0]
    return item


def certificate(out, link, node, im, qc):
    g = prev['g']
    if qc:
        va, length, padding = 0x595f880, 1175, 0
        obj, sec, size, name = function(out, 'consensus_types.consensus_types.*.rcgu.o', '2Qc17verify_signatures')
        edges = [0x64e64b0, 0x4e00160, ENTRY, 0x513b200, 0x64e64b8, 0x51dc470, 0x51dc470,
                 0x5242510, prev['RESUME'], 0x64df4c0]
        roles = dict(g['ROLES']) | {0x64e64b0: 'stakes_for', 0x4e00160: 'collect_signers',
                                    0x5242510: 'drop_in_place$LT$alloc..collections..btree..set..BTreeSet',
                                    0x513b200: 'next_large', 0x64e64b8: 'verify_signature'}
    else:
        va, length, padding = prev['VERIFY'], 1304, 4
        obj, sec, size, name = function(out, 'node.node.*.rcgu.o', g['ROLES'][va])
        edges, roles = g['EDGES'][va], g['ROLES']
    addr = link.symbols[name]
    raw, linked, target = obj.section(sec), link.body(addr, size), im.body(va)
    assert len(raw) == len(target) == size == length
    frame = node.frame(va)
    check_frame(obj.frame(sec, 0), frame, padding)
    check_frame(link.frame(addr), frame, padding)
    print(hex(va), 'extra CFA nops', padding, frame['cfa'].hex(), frame['sites'])
    placed = bytearray(raw)
    fields = []
    for (off, (kind, idx, add)), dest in zip(sorted(obj.relocations(sec).items()), edges, strict=True):
        ref = g['symbol'](obj, idx)
        role = 'quorum' if dest == ENTRY else roles[dest]
        assert role in ref and im.operand(va, off) == dest and add == -4
        at = base['destination'](linked, addr, off)
        if qc and dest in (ENTRY, 0x64e64b0, 0x64e64b8):
            assert kind == 9 and role == ref
            glob_dat(link, at, ref)
            assert node.slots[dest] == hex({ENTRY: START, 0x64e64b0: 0x595e5c0, 0x64e64b8: 0x57e8bd0}[dest])
            if dest == ENTRY:
                assert off == 0x85
        elif dest in g['SLOTS']:
            assert kind == 9 and link.slots[at] == ref and node.slots[dest] == hex(g['SLOTS'][dest])
            if dest == ENTRY:
                assert ref == 'quorum' and off == 0x386
        elif dest == prev['RESUME']:
            assert kind == 4
            base['check_resume'](link, at)
            base['check_resume'](node, dest)
        else:
            assert kind == 4 and link.symbols[ref] == at
        fields.append(dict(offset=off, width=4, kind=kind, addend=add))
        struct.pack_into('<i', placed, off, dest + add - va - off)
        print(hex(off), kind, add, ref, hex(at), hex(dest))
    result = compare(raw, target, fields)
    assert placed == target and result['relocation_qualified']
    assert compare(linked, target, fields)['relocation_qualified']
    print(hex(va), digest(raw), digest(placed), result)


def check(directory, joint=False, qc=False):
    node = uw.load_target()
    im = base['Image'](node.data)
    print('Linux x86-64 node #115', base['SHA'])
    callers(node, im)
    if joint:
        out = directory/'out'
        prefix = 'consensus_types' if qc else 'node'
        obj, sec, n, name = function(out, prefix+'.policy.*.rcgu.o', 'quorum')
        assert name == 'quorum'
    else:
        out = directory/'u3'
        obj, sec, n = prev['functions'](out)['quorum']
    raw, target = obj.section(sec), im.body(START)
    link = uw.Image((out/('libconsensus_types.so' if qc else 'node')).read_bytes())
    addr = link.symbols['quorum']
    linked = link.body(addr, n)
    frame = node.frame(START)
    assert n == END-START == len(raw) == len(target) == frame['range']
    padding = 4 if joint else 0
    check_frame(obj.frame(sec, 0), frame, padding)
    check_frame(link.frame(addr), frame, padding)
    print('extra CFA nops', padding)
    print('FDE', hex(frame['fde']), hex(START), hex(END), digest(target))
    print('object and link match', frame['personality'], frame['cie'].hex(), frame['cfa'].hex(),
          hex(frame['lsda_va']), frame['lsda'].hex(), frame['sites'])
    relocations, mask = [], {}
    placed = bytearray(raw)
    assert sorted(obj.relocations(sec)) == list(EDGES)
    for off, dest in EDGES.items():
        kind, idx, add = obj.relocations(sec)[off]
        name = obj.text(obj.syms[idx][0]) or obj.section_name(obj.syms[idx][2])
        at = base['destination'](linked, addr, off)
        assert kind == (9 if dest in CALLS else 2) and add == -4 and raw[off:off+4] == bytes(4)
        assert im.operand(START, off) == dest
        if dest in CALLS:
            role, va = CALLS[dest]
            assert role in name
            if va is None:
                glob_dat(node, dest)
                glob_dat(link, at)
                detail = 'GLOB_DAT memcmp'
            else:
                assert node.slots[dest] == hex(va) and link.slots[at] == name
                detail = 'RELATIVE ' + hex(va)
                if off == 0x1f:
                    actual = link.frame(link.symbols[name])['range']
                    assert len(im.body(va)) == 365 != actual
                    print('stake callee unmatched', actual, 365)
        elif dest in POOL:
            length = POOL[dest]
            data = constant(obj, sec, off, length)
            pos = link._offset('.rodata', at)
            assert data == im.at(dest, length) == link.data[pos:pos+length]
            detail = data.hex()
        else:
            if link.slots[at] in link.symbols:
                link.slots[at] = hex(link.symbols[link.slots[at]])
            loc = base['location'](node, dest)
            assert loc == base['location'](link, at)
            assert (Path(loc[0]).name, *loc[1:]) == LOC[dest]
            detail = str(loc)
        print(hex(off), kind, add, name, hex(at), hex(dest), detail)
        struct.pack_into('<i', placed, off, dest + add - START - off)
        mask.update({i: off for i in range(off, off+4)})
        relocations.append(dict(offset=off, width=4, kind=kind, addend=add))
    result = compare(raw, target, relocations)
    assert result['relocation_qualified'] and placed == target
    assert compare(linked, target, relocations)['relocation_qualified']
    print('object', digest(raw), result)
    print('link', digest(linked), 'placed', digest(placed))
    for i in range(n):
        bad = bytearray(target)
        bad[i] ^= 1
        assert compare(raw, bad, relocations)['relocation_qualified'] == (i in mask)
        if i in mask:
            off = mask[i]
            assert base['destination'](bad, START, off) != EDGES[off]
    for bad in (raw[:-1], raw+b'\0'):
        try:
            compare(bad, target, relocations)
        except ValueError:
            continue
        raise AssertionError('extent')
    print('rejected', n, 'bit flips and both extent changes')
    if joint:
        assert raw == (HERE/'bodies.bin').read_bytes()
        certificate(out, link, node, im, qc)
        return
    for variant in ('u2', 'u4', 'cap', 'inclusive'):
        alt, index, size = prev['functions'](directory/variant)['quorum']
        data = alt.section(index)
        print(variant, size, digest(data))
        if variant == 'cap':
            other = constant(alt, index, 0x78, 8)
            assert data == raw and other == struct.pack('<d', 0.6)
            assert im.at(EDGES[0x78], 8) == struct.pack('<d', 0.7) != other
            print('rejected cap', other.hex(), 'despite identical object code')
        elif variant == 'inclusive':
            assert size == n and [i for i in range(n) if data[i] != raw[i]] == [0x401]
            assert not compare(data, target, relocations)['relocation_qualified']
            print('rejected inclusive', data[0x400:0x403].hex(), target[0x400:0x403].hex())
        else:
            assert size == len(data) == 1542
    return raw, dict(target_sha256=base['SHA'], start=START, end=END, source_body_sha256=digest(raw),
                     target_body_sha256=digest(target), comparison=result, relocations=relocations,
                     destinations=list(EDGES.values()), sites=frame['sites'])


def main():
    if not __debug__ or len(sys.argv) not in (2, 3) or sys.argv[2:] not in ([], ['--record'], ['--register'], ['--joint']):
        raise SystemExit('python3 census.py BUILD [--record|--register|--joint] with assertions enabled')
    if '--joint' in sys.argv:
        check(Path(sys.argv[1]), joint=True)
        return check(Path(sys.argv[1]), joint=True, qc=True)
    raw, report = check(Path(sys.argv[1]))
    body, census = HERE/'bodies.bin', HERE/'census.json'
    files = {body: raw, census: (json.dumps(report, indent=2, sort_keys=True)+'\n').encode()}
    if '--record' in sys.argv:
        for f, data in files.items():
            f.write_bytes(data)
        return
    assert all(f.read_bytes() == data for f, data in files.items())
    pins = {str(f): digest(data) for f, data in files.items()}
    row = dict(id='node115-re008-quorum-count-595bc40', component='consensus', target='node115',
               start=START, end=END, label='Stake prerequisite and strict signer membership fraction',
               target_body_sha256=report['target_body_sha256'],
               source=dict(path=str(body), encoding='binary', offset=0, body_sha256=digest(raw)),
               source_kind='Rust 1.95.0 local ThinLTO',
               boundary_basis='Complete .text FDE and STT_FUNC, QC and TC calls through 0x64e8780',
               evidence=str(census), relocations=dict(path=str(census), pointer=['relocations']))
    index = registry.load()
    overlaps = [w for w in index['windows'] if w['target'] == 'node115'
                and w['start'] < END and w['end'] > START]
    if '--register' in sys.argv:
        assert overlaps in ([], [row])
        registry.upsert_windows([row], shard=SHARD, evidence=pins)
    else:
        assert overlaps == [row] and row in json.loads(Path(SHARD).read_text())['windows']
        assert all(index['evidence_sha256'][k] == v for k, v in pins.items())


if __name__ == '__main__':
    main()
