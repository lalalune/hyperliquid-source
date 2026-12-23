"""RE-007 #3916. Static ELF evidence for the four helpers behind the spot selector."""
from hashlib import sha256
from pathlib import Path
import json
import re
import struct
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile


HERE = Path(__file__).resolve().parent
ROOT = Path('research/work-items')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
ROUTE, HASH, SHORT, LONG, WRITE = 0x3bf61d0, 0x47172c0, 0x3ed2180, 0x3ed2b10, 0x45927a0
# .eh_frame record VAs. These are checked against the ELF, independent of the local TSV.
FDE = {ROUTE: 0xe4f88c, HASH: 0xef9fa4, SHORT: 0xe6e37c, LONG: 0xe6e574, WRITE: 0xed66f8,
       0x3bf4cb0: 0xe4f7b0, 0x366cc80: 0x11ee2e4, 0x366f900: 0xdfdba8, 0x38b60e0: 0x121dd90,
       0x38dfb50: 0x121f74c, 0x483cdf0: 0x12cdf78, 0x4487fa0: 0xebcde4}
ARCHIVE = {
    0x38dfb50: ('risk-builtin-tier-aligned', 'initializer.bin', 14, 19),
    0x38b60e0: ('risk-margin-vec-writer', 'writer.bin', 24, 93),
    0x483cdf0: ('risk-oracle-bin', 'bodies.bin', 0, 688),
    ROUTE: ('risk-spot-price-route', 'route.bin', 19, 13),
    0x366f900: ('risk-oracle-special-duration', 'evaluate.bin', 0, 276),
    0x366cc80: ('node115-mark-price-ranges', 'body.bin', 10, 0),
    0x4487fa0: ('i3916-resting-fee-rate', 'body.bin', 13, 7),
}
EDGE = {99: HASH, 115: SHORT, 240: HASH, 256: SHORT, 376: HASH, 392: LONG}
LOOKUP = (0x647a958, 0x64df520, 0x647a970, 0x64df520, 0x647a850, 0x64df620,
          0x647a940, 0x64df520)
SLOTS = {0x64df520: 0x1681da0, 0x64df620: 0x1680cbf, 0x64df830: 0x1680c10,
         0x64e4e90: 0x3c11570, 0x64e78d0: ROUTE, 0x64768d8: 0x432b6f,
         0x6476678: 0x432b6f, 0x6493b30: 0x449ca9, 0x647a850: 0x4336b3,
         0x647a940: 0x43b901, 0x647a958: 0x43b901, 0x647a970: 0x43b901}
DISTINCT = [122, 123, 124, 130, 131]
DIS = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
DIS.detail = True


def digest(blob):
    return sha256(blob).hexdigest()


def u32(b, i):
    return struct.unpack_from('<I', b, i)[0]


def pc(b, i, va):
    return va + i + 4 + struct.unpack_from('<i', b, i)[0]


def read(va, size):
    pos, = node.address_offsets(va, size)
    node.stream.seek(pos)
    body = node.stream.read(size)
    assert len(body) == size
    return body


def frame(va):
    f = FDE[va]
    raw = read(f, u32(read(f, 4), 0) + 4)
    cie_va = f + 4 - u32(raw, 4)
    cie = read(cie_va, u32(read(cie_va, 4), 0) + 4)
    assert cie_va in (0xca6ed8, 0x103d604) and cie[4:8] == bytes(4)
    assert cie[9:12] == b'zR\0' or cie[9:14] == b'zPLR\0'
    assert va == pc(raw, 8, f) - 4
    return raw, cie


def instructions(body, va):
    seq = list(DIS.disasm(body, va))
    assert sum(i.size for i in seq) == len(body)
    return seq


def counts(body, captured, offsets):
    assert len(body) == len(captured)
    mask = {i for off in offsets for i in range(off, off+4)}
    assert len(mask) == 4*len(offsets) and mask <= set(range(len(body)))
    raw = [i for i, (a, b) in enumerate(zip(body, captured)) if a != b]
    return dict(bytes=len(body), raw_equal=len(body)-len(raw), fields=offsets,
                fixed=len(body)-len(mask), unequal_fixed=sorted(set(raw)-mask))


def archive():
    result = {}
    for va, (name, filename, nfields, ndiff) in ARCHIVE.items():
        directory = ROOT / ('RE-007-' + name)
        meta = json.loads((directory/'records.json').read_bytes())
        row = meta.get('records', meta.get('functions', [meta]))[0]
        body = (directory/filename).read_bytes()
        f, _ = frame(va)
        assert (row['start'], row['end']) == (va, va+len(body)) and u32(f, 12) == len(body)
        captured = read(va, len(body))
        assert digest(body) == row.get('source_body_sha256', row.get('source_sha256'))
        assert digest(captured) == row['target_body_sha256']
        relocations = row.get('relocations', [])
        assert len(relocations) == nfields and all(r['width'] == 4 for r in relocations)
        test = counts(body, captured, [r['offset'] for r in relocations])
        assert len(test['unequal_fixed']) == ndiff
        result[hex(va)] = dict(**test, captured_sha256=digest(captured), source_sha256=digest(body))
    return result


def rels(obj, section):
    rel = obj.get_section_by_name('.rela'+section.name)
    if rel is not None:
        assert obj.get_section(rel['sh_info']).name == section.name
        syms = obj.get_section(rel['sh_link'])
        for r in rel.iter_relocations():
            yield r['r_offset'], r['r_info_type'], r['r_addend'], syms.get_symbol(r['r_info_sym'])


def location(obj, sym, dest):
    sec = obj.get_section(sym['st_shndx'])
    assert sym['st_value'] == 0 and len(sec.data()) == 24
    (offset, kind, add, path), = rels(obj, sec)
    assert (offset, kind) == (0, 1)
    position = path['st_value'] + add
    blob = obj.get_section(path['st_shndx']).data()
    zero, size, line, col = struct.unpack('<QQII', sec.data())
    raw = blob[position:position+size]
    assert len(raw) == size
    zero2, size2, line2, col2 = struct.unpack('<QQII', read(dest, 24))
    assert zero == zero2 == 0
    target = read(SLOTS[dest], size2)
    # Keep source filenames and content hashes without emitting machine-specific prefixes.
    def describe(name, line, col):
        return [name.decode().split('vendor/')[-1], len(name), line, col, digest(name)]
    return dict(object=describe(raw, line, col), target=describe(target, line2, col2),
                coordinates_equal=(line, col) == (line2, col2), file_equal=raw == target)


def unwind(obj, idx, va):
    eh = obj.get_section_by_name('.eh_frame')
    (off, kind, add, _), = [r for r in rels(obj, eh) if r[3]['st_shndx'] == idx]
    assert (kind, add) == (2, 0)
    at = off-8
    data = eh.data()
    raw = data[at:at+4+u32(data, at)]
    base = at+4-u32(raw, 4)
    cie = data[base:base+4+u32(data, base)]
    target, expected = frame(va)
    assert cie == expected and raw[8:12] == bytes(4)
    assert raw[:4] == target[:4] and raw[12:] == target[12:]
    return dict(fde=hex(FDE[va]), cie=cie.hex(), target=target.hex(), object=raw.hex())


def sections(obj):
    functions = {s['st_shndx']: s for s in obj.get_section_by_name('.symtab').iter_symbols()
                 if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int)}
    idx, = [k for k, s in functions.items() if '5route17' in s.name]
    mapping = {ROUTE: idx}
    for start, edges in ((ROUTE, EDGE), (HASH, {124: WRITE})):
        sec = obj.get_section(mapping[start])
        found = set()
        for off, kind, add, sym in rels(obj, sec):
            if off not in edges:
                continue
            assert (kind, add, sec.data()[off-1]) == (4, -4, 0xe8)
            assert sym['st_info']['type'] == 'STT_SECTION' and sym['st_value'] == 0
            assert mapping.setdefault(edges[off], sym['st_shndx']) == sym['st_shndx']
            found.add(off)
        if start == HASH and len(sec.data()) == 355:
            assert not found
        else:
            assert found == set(edges)
    assert len(set(mapping.values())) == len(mapping)
    for va, index in mapping.items():
        sec, fn = obj.get_section(index), functions[index]
        assert fn['st_value'] == 0 and fn['st_size'] == sec.data_size
        assert sec.name == '.text.'+fn.name and sec['sh_flags'] & 4
        assert {ROUTE: '5route17', HASH: '4hash17', SHORT: '12get_index_of17',
                LONG: '12get_index_of17', WRITE: '5write17'}[va] in fn.name
    return mapping


def fixed_operand_checks(va, src, tgt, offsets):
    # For each RELA operand require an actual instruction field in both complete decodes.
    for blob in (src, tgt):
        fields = set()
        for insn in instructions(blob, va):
            for start, size in ((insn.disp_offset, insn.disp_size), (insn.imm_offset, insn.imm_size)):
                if size == 4:
                    fields.add(insn.address-va+start)
        assert set(offsets) <= fields
    if va == ROUTE:
        pairs = []
        for s, t in zip(instructions(src, va), instructions(tgt, va), strict=True):
            assert (s.address, s.size, s.mnemonic) == (t.address, t.size, t.mnemonic)
            if any(s.address <= va+off < s.address+s.size for off in offsets):
                continue
            if s.bytes != t.bytes:
                assert re.sub(r'\br[89]\b', lambda m: 'r9' if m[0]=='r8' else 'r8', s.op_str) == t.op_str
                pairs.append([hex(s.address), s.mnemonic, s.op_str, t.op_str])
        assert len(pairs) == 11
        return pairs
    return []


def analyze(path, mode):
    with path.open('rb') as stream:
        obj = ELFFile(stream)
        assert obj['e_type'] == 'ET_REL' and obj['e_machine'] == 'EM_X86_64'
        output, binding = {}, {}
        for va, idx in sections(obj).items():
            sec = obj.get_section(idx)
            body = sec.data()
            if mode == 'baseline' and va == HASH:
                assert len(body) == 355 and u32(frame(va)[0], 12) == 371
                output[hex(va)] = dict(object_bytes=355, target_bytes=371, object_sha256=digest(body))
                continue
            captured = read(va, u32(frame(va)[0], 12))
            fields, locs = [], {}
            for off, kind, add, sym in rels(obj, sec):
                assert kind in (2, 4, 9) and add == -4 and body[off:off+4] == bytes(4)
                dest = pc(captured, off, va)
                label = sym.name or obj.get_section(sym['st_shndx']).name
                assert binding.setdefault(label, dest) == dest
                if kind == 2:
                    locs[hex(dest)] = location(obj, sym, dest)
                if kind == 9:
                    assert dest in SLOTS and sym['st_shndx'] == 'SHN_UNDEF'
                    stem = {0x64e4e90: '5price17', 0x64df520: 'panic_const_add_overflow',
                            0x64df620: 'panic_bounds_check', 0x64df830: 'unwrap_failed'}[dest]
                    assert stem in label
                if kind == 4:
                    expected = {**EDGE, 732: 0x3c201e0} if va == ROUTE else {124: WRITE}
                    assert dest == expected[off]
                fields.append([off, kind, add, hex(dest)])
            targets = {ROUTE: (*EDGE.values(), 0x64e4e90, 0x64e4e90, 0x3c201e0,
                               0x64768d8, 0x64df830, 0x6476678, 0x64df620, 0x6476678,
                               0x64df620, 0x6493b30, 0x64df620, 0x6493b30, 0x64df620),
                       HASH: (WRITE,), SHORT: LOOKUP, LONG: LOOKUP, WRITE: ()}
            assert tuple(int(f[3], 16) for f in fields) == targets[va]
            offsets = [f[0] for f in fields]
            result = counts(body, captured, offsets)
            expected = prior[hex(ROUTE)]['unequal_fixed'] if va == ROUTE else []
            if va == WRITE and mode == 'slice':
                expected = [35]
            assert result['unequal_fixed'] == expected
            if va == ROUTE:
                assert digest(body) == prior[hex(ROUTE)]['source_sha256']
            swaps = fixed_operand_checks(va, body, captured, offsets)
            output[hex(va)] = dict(**result, object_hex=body.hex(), target_sha256=digest(captured),
                                   relocations=fields, locations=locs, frame=unwind(obj, idx, va),
                                   register_pairs=swaps)
        return output


def controls(fixed):
    # A wrong helper of the right size has even the right outgoing fields.
    swaps = {}
    for a, b in ((SHORT, LONG), (LONG, SHORT)):
        row = fixed[hex(a)]
        actual = counts(bytes.fromhex(row['object_hex']), read(b, 244), row['fields'])
        assert actual['unequal_fixed'] == DISTINCT
        swaps[hex(a)] = actual['unequal_fixed']
    edited = 0
    for va in (SHORT, LONG, HASH, WRITE):
        row = fixed[hex(va)]
        original = bytes.fromhex(row['object_hex'])
        captured = bytearray(read(va, len(original)))
        for i in range(len(original)):
            captured[i] ^= 1
            if not counts(original, captured, row['fields'])['unequal_fixed']:
                assert any(pc(captured, off, va) != int(dest, 16)
                           for off, _, _, dest in row['relocations'])
            captured[i] ^= 1
            edited += 1
        assert digest(captured) == row['target_sha256']
    assert edited == 1330
    return dict(swapped_lookup_residuals=swaps, rejected_one_byte_edits=edited)


def run(root):
    dynamic = node.get_section_by_name('.rela.dyn')
    found = {}
    for off, kind, add in struct.iter_unpack('<QQq', dynamic.data()):
        if off in SLOTS:
            assert kind == 8 and off not in found
            found[off] = add
    assert found == SLOTS
    caller = read(0x3bf4cb0, u32(frame(0x3bf4cb0)[0], 12))
    seq = {i.address:i for i in instructions(caller, 0x3bf4cb0)}
    ref = seq[0x3bf4db2]
    assert ref.mnemonic == 'mov' and ref.op_str.startswith('r13, qword ptr [rip + ')
    assert ref.address+ref.size+ref.disp == 0x64e78d0
    assert seq[0x3bf4e3b].bytes == bytes.fromhex('41ffd5')
    assert not any(cs.x86.X86_REG_R13 in ins.regs_access()[1] for va, ins in seq.items()
                   if 0x3bf4db2 < va < 0x3bf4e3b)
    modes = {}
    for mode in ('baseline', 'slice', 'fixed', 'vendor'):
        result = analyze(root/'one'/mode/'main.o', mode)
        assert result == analyze(root/'two'/mode/'main.o', mode)
        print('two builds agree', mode, flush=True)
        modes[mode] = result
    fixed = modes['fixed']
    for mode, data in modes.items():
        for va, row in data.items():
            if mode == 'baseline' and va == hex(HASH):
                continue
            if mode == 'slice' and va == hex(WRITE):
                continue
            assert row['object_hex'] == fixed[va]['object_hex']
            assert row['relocations'] == fixed[va]['relocations']
            # The object-local CIE pointer moves as earlier functions change size.
            # unwind() already binds both CIEs and all bytes after initial_location.
            assert row['frame']['object'][24:] == fixed[va]['frame']['object'][24:]
    lookup = modes['vendor'][hex(SHORT)]['locations']
    assert lookup == modes['vendor'][hex(LONG)]['locations']
    assert all(l['coordinates_equal'] for l in lookup.values())
    assert sum(l['coordinates_equal'] for l in fixed[hex(SHORT)]['locations'].values()) == 1
    assert not any(l['file_equal'] for l in lookup.values())
    print('hashbrown 0.15.2 helper locations', len(lookup), 'coordinate pairs agree, file bytes differ')
    reject = controls(fixed)
    print('negative controls', reject)
    return dict(target_sha256=SHA, archive=prior, caller=[hex(ref.address), hex(0x3bf4e3b)],
                relative={hex(k): hex(v) for k,v in SLOTS.items()}, fixed=fixed,
                baseline_hash=modes['baseline'][hex(HASH)], slice_write=modes['slice'][hex(WRITE)],
                vendor_lookup_locations=lookup, controls=reject)


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Python assertions required')
    print(HERE.name, SHA)
    print('Python', sys.version.split()[0], 'pyelftools', elftools.__version__, 'capstone', cs.__version__)
    with open('artifacts/node/115/hl-node', 'rb') as stream:
        h = sha256()
        while block := stream.read(1 << 20):
            h.update(block)
        assert h.hexdigest() == SHA
        stream.seek(0)
        node = ELFFile(stream)
        assert node['e_machine'] == 'EM_X86_64' and node.little_endian
        prior = archive()
        for va, x in prior.items():
            print(va, 'bytes', x['bytes'], 'raw', x['raw_equal'], 'outside fields',
                  x['fixed']-len(x['unequal_fixed']), '/', x['fixed'])
        report = run(Path(sys.argv[1]))
    for va, row in report['fixed'].items():
        print(va, 'bytes', row['bytes'], 'raw', row['raw_equal'], 'fixed residual',
              row['unequal_fixed'], 'CIE and FDE program equal')
    payload = (json.dumps(report, indent=2)+'\n').encode()
    if sys.argv[2:] == ['--write']:
        (HERE/'records.json').write_bytes(payload)
    assert payload == (HERE/'records.json').read_bytes()
    print('records.json', digest(payload))
