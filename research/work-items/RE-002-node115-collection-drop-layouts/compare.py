"""Rebuild Vec and VecDeque layout probes against pinned x86-64 node #115."""
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

import capstone as cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from elf_index import sections
from fde_extents import fde_extents

DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PRIOR = HERE.parent / 'RE-002-i3929-harness-same-extent-census'
SDALLOC = 0x64DF4A0
PANIC = 0x64DF4C0
RESUME = 0x63F0A50


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pinned(path, expected):
    data = path.read_bytes()
    assert sha(data) == expected, path
    return data


def read_objects(target):
    """Keep the whole symbol section. Every compared operand is still zero."""
    symbols = {}
    for obj in sorted((target / 'release/deps').glob('hl_deque_probe-*.hl_deque_probe.*rcgu.o')):
        with obj.open('rb') as stream:
            elf = ELFFile(stream)
            assert elf['e_type'] == 'ET_REL' and elf['e_machine'] == 'EM_X86_64'
            funcs = collections.defaultdict(list)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC':
                    funcs[sym['st_shndx']].append(sym)
            for index, sec in enumerate(elf.iter_sections()):
                if not sec.name.startswith('.text.') or not sec['sh_flags'] & 4:
                    continue
                name = sec.name[6:]
                selected = [q for q in funcs[index] if q.name == name]
                if not selected:
                    continue
                sym, = selected
                raw = sec.data()
                assert sym['st_value'] == 0 and sym['st_size'] == len(raw)
                rel = elf.get_section_by_name('.rela' + sec.name)
                if not rel:
                    continue
                fields, refs = [], []
                assert rel['sh_info'] == index
                for r in rel.iter_relocations():
                    link = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                    dest = link.name or elf.get_section(link['st_shndx']).name.removeprefix('.text.')
                    refs.append(dest)
                    fields.append(dict(offset=r['r_offset'], width=4, kind=r['r_info_type'], addend=r['r_addend']))
                record = (raw, fields, refs)
                assert symbols.setdefault(name, record) == record
    assert symbols
    return symbols


class Image:
    def __init__(self):
        self.elf = pinned(ROOT / 'artifacts/node/115/hl-node', DIGEST)
        text, = [s for s in sections(self.elf) if s['name'] == '.text']
        self.bias = text['offset'] - text['address']
        self.ends = {f['start']: f['end'] for f in fde_extents(self.elf)[1] if f['section'] == '.text'}
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        self.md.detail = True

    def body(self, va):
        return self.elf[self.bias + va:self.bias + self.ends[va]]

    def decode(self, va):
        body = self.body(va)
        ops = list(self.md.disasm(body, va))
        assert sum(i.size for i in ops) == len(body)
        return ops

    def destinations(self, va, fields):
        sites = {}
        for i in self.decode(va):
            if i.disp_size == 4 and any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP
                                       for op in i.operands):
                sites[i.address + i.disp_offset - va] = (9, i.address + i.size + i.disp)
            if i.imm_size == 4 and i.mnemonic in ('call', 'jmp') and i.operands[0].type == cs.CS_OP_IMM:
                dest = i.operands[0].imm
                if not va <= dest < self.ends[va]:
                    sites[i.address + i.imm_offset - va] = (4, dest)
        assert sorted(sites) == [f['offset'] for f in fields], (hex(va), sites)
        out = []
        for f in fields:
            k = f['offset']
            kind, dest = sites[k]
            assert kind == f['kind'] and f['addend'] == -4 and f['width'] == 4
            assert dest == va + k + 4 + struct.unpack_from('<i', self.body(va), k)[0]
            if kind == 4:
                assert dest == RESUME or dest in self.ends, hex(dest)
            out.append(dest)
        return out

    def direct(self, parent, child):
        edges = [i.address - parent for i in self.decode(parent) if i.mnemonic == 'call'
                 and i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm == child]
        assert edges, (hex(parent), hex(child))
        return edges


def select(symbols, length, *parts):
    names = [n for n, (raw, _, _) in symbols.items() if (length is None or len(raw) == length) and all(p in n for p in parts)]
    assert len(names) == 1, (length, parts, names)
    return names[0]


def run(target):
    symbols = read_objects(target)
    image = Image()
    old = pinned(PRIOR / 'bodies.bin', '01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3')
    census = json.loads(pinned(PRIOR / 'census.json', 'a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf'))
    assert census['target_sha256'] == DIGEST
    prior = {r['start']: r for r in census['records']}
    offsets = {}
    archive = bytearray()
    records = []
    controls = []
    all_edges = {}
    counts = collections.Counter()

    def check(va, symbol, role, stride, field, destinations, parent=None):
        raw, relocs, refs = symbols[symbol]
        actual = image.body(va)
        assert len(actual) == len(raw)
        for f in relocs:
            off = f['offset']
            assert raw[off:off + 4] == bytes(4)
        assert image.destinations(va, relocs) == destinations, hex(va)
        for name, dest in zip(refs, destinations):
            if name == '_rjem_sdallocx':
                assert dest == SDALLOC
            if name == '_Unwind_Resume':
                assert dest == RESUME
            if 'panic_in_cleanup' in name:
                assert dest == PANIC
        trial = compare(raw, actual, relocs)
        assert trial['relocation_qualified'] and not trial['raw_equal']
        if symbol not in offsets:
            offsets[symbol] = len(archive)
            archive.extend(raw)
        r = dict(start=va, end=image.ends[va], role=role, stride=stride, member_offset=field,
                 source_symbol=symbol, source_offset=offsets[symbol], source_body_sha256=sha(raw),
                 target_body_sha256=sha(actual), relocations=relocs, object_references=refs,
                 target_references=[hex(d) for d in destinations], comparison=trial)
        if parent is not None:
            r['parent'] = hex(parent)
            r['incoming_calls'] = image.direct(parent, va)
        if va in prior:
            p = prior[va]
            assert p['target_body_sha256'] == sha(actual) and p['end'] == image.ends[va]
            b = old[p['source_offset']:p['source_offset'] + p['source_body_len']]
            assert sha(b) == p['source_body_sha256']
            prev = compare(b, actual, p['relocations'])
            assert not prev['relocation_qualified'] and prev['raw_equal_bytes'] < trial['raw_equal_bytes']
            assert p['relocations'] == relocs
            r['prior_id'] = p['id']
            r['prior_comparison'] = prev
            counts.update(upgrades=1, gain=trial['raw_equal_bytes'] - prev['raw_equal_bytes'])
        else:
            counts['added'] += 1
        if symbol in all_edges:
            assert destinations == all_edges[symbol], (hex(va), symbol)
        all_edges[symbol] = destinations
        # Test both literal and operand boundaries without changing the candidate.
        excluded = {f['offset'] + k for f in relocs for k in range(4)}
        for pos in {0, len(raw) - 1} | {p + d for p in excluded for d in (-1, 1)}:
            if 0 <= pos < len(raw) and pos not in excluded:
                changed = bytearray(raw)
                changed[pos] ^= 1
                assert not compare(changed, actual, relocs)['relocation_qualified']
                counts['corruptions'] += 1
        for j in range(len(relocs)):
            assert not compare(raw, actual, relocs[:j] + relocs[j + 1:])['relocation_qualified']
            counts['omissions'] += 1
        counts.update(windows=1, size=len(raw), raw=trial['raw_equal_bytes'],
                      outside=trial['non_relocation_bytes'], fields=len(relocs))
        r['id'] = r.get('prior_id', f'node115-collection-cleanup-{va:x}')
        records.append(r)
        return refs

    def wrapper(va, kind, payload, stride, child):
        symbol = select(symbols, 94, 'drop_in_place$LT$alloc..' + kind, 'hl_deque_probe..' + payload)
        refs = check(va, symbol, kind.split('..')[-1] + ' allocation cleanup', stride, None,
                     [child, SDALLOC, SDALLOC, RESUME])
        assert refs[1:] == ['_rjem_sdallocx', '_rjem_sdallocx', '_Unwind_Resume']
        return refs[0]

    # A Vec reads its length at +16. A VecDeque reads the head there and length at +24.
    vec = 'vec..Vec'
    deque = 'collections..vec_deque..VecDeque'
    for va in (0x24297A0, 0x2775CA0, 0x2DD9F30):
        pair_vec = wrapper(va, vec, 'Pair', 160, 0x2325030)
    pair_deque = wrapper(0x2DDEB00, deque, 'Pair', 160, 0x24FE800)
    four = wrapper(0x3016040, vec, 'Four', 160, 0x3DA54C0)
    assert len({pair_vec, pair_deque, four}) == 3
    check(0x3DA54C0, four, 'Vec four-buffer element loop', 160, None, [SDALLOC], 0x3016040)
    vrefs = check(0x2325030, pair_vec, 'Vec tagged element loop', 160, 80,
                  [SDALLOC, 0x246E590, 0x2312B50, RESUME, PANIC], 0x24297A0)
    drefs = check(0x24FE800, pair_deque, 'VecDeque tagged element loop', 160, 80,
                  [SDALLOC, 0x246E590, SDALLOC, 0x246E590, 0x24B6660, PANIC,
                   0x24B6660, 0x24AF340, RESUME, PANIC, PANIC], 0x2DDEB00)
    assert drefs[4] == drefs[6] and drefs[1] == drefs[3] == vrefs[1]
    cleanup = check(0x24AF340, drefs[7], 'VecDeque second slice cleanup', 160, 80,
                    [SDALLOC, 0x246E590, 0x24B6660, RESUME, PANIC], 0x24FE800)
    assert cleanup[2] == drefs[4]
    check(0x24B6660, drefs[4], 'Tagged element cleanup', 160, 80,
          [SDALLOC, SDALLOC, 0x246E590, SDALLOC], 0x24FE800)
    # Equal size and related callers do not suffice for the Vec unwind helper.
    raw, fields, _ = symbols[vrefs[2]]
    negative = compare(raw, image.body(0x2312B50), fields)
    assert len(negative['non_relocation_difference_offsets']) == 31
    controls.append(dict(start=0x2312B50, symbol=vrefs[2], candidate=raw.hex(),
                         relocations=fields, comparison=negative))

    # Use only the same-address cohort. Check its wrapped head and length
    # accesses independently of the caller's 3 * 64 byte allocation calculation.
    for va in (0x187E270, 0x1D973B0, 0x29E21C0, 0x2A98EA0, 0x2C86F30, 0x2DDB6F0):
        wrapper(va, deque, 'Item$LT$0_usize$C$23_usize', 192, 0x24F9B00)
    ops = image.decode(0x24F9B00)
    assert any(i.op_str == 'r15, qword ptr [rdi + 0x18]' for i in ops)
    assert any(i.op_str == 'rax, qword ptr [rdi + 0x10]' for i in ops)
    assert any(i.mnemonic == 'add' and i.op_str == 'rbx, 0xc0' for i in ops)

    # Bind each unnamed monomorphization through its typed allocation wrapper.
    for va, stride, item, dropper in [
        (0x24FB750, 112, 0x24AA740, 0x24B0DB0),
        (0x24FBEB0, 80, 0x24B66C0, 0x24AF400),
        (0x24FD440, 104, 0x24AC890, 0x24B2F30),
    ]:
        arg = f'Item$LT$0_usize$C${stride // 8 - 1}_usize'
        outer = select(symbols, None, 'drop_in_place$LT$alloc..' + deque + '$LT$hl_deque_probe..' + arg)
        inner = symbols[outer][2][0]
        refs = check(va, inner, 'VecDeque two-slice drop', stride, 0,
                     [item, item, item, PANIC, item, dropper, RESUME, PANIC, PANIC])
        assert refs[0] == refs[1] == refs[2] == refs[4]
        assert image.destinations(dropper, symbols[refs[5]][1]) == [item, item, RESUME, PANIC]
        if dropper != 0x24B0DB0:
            check(dropper, refs[5], 'VecDeque second slice cleanup', stride, 0,
                  [item, item, RESUME, PANIC], va)

    # VecDeque::truncate and the second-slice guard can emit the same loop.
    # A matching parent and element call establish the layout, not the type.
    for stride, field, item, sites in [
        (96, 40, 0x24716C0, [(0x24AEA60, 0x24C1E90), (0x24B0E90, 0x24F9930)]),
        (104, 32, 0x24B45F0, [(0x24AEBC0, 0x24C1880), (0x24B1900, 0x24FB630)]),
        (120, 48, 0x24B45F0, [(0x24B0B20, 0x24C3050), (0x24B2C20, 0x24FB270)]),
        (40, 16, 0x392FFE0, [(0x36D87A0, 0x3657E80)]),
    ]:
        name = f'Item$LT${field // 8}_usize$C${(stride - field) // 8 - 1}_usize'
        symbol = select(symbols, 116, '..truncate..Dropper', name)
        for va, parent in sites:
            check(va, symbol, 'Slice member loop', stride, field, [item, item, RESUME, PANIC], parent)

    for other, accepted in [(0x3005BB0, 0x187E270), (0x301BD10, 0x187E270),
                            (0x24FC560, 0x24FB750), (0x24FD330, 0x24FB750),
                            (0x24FED70, 0x24FBEB0), (0x24B1570, 0x24AF400)]:
        ref, = [r for r in records if r['start'] == accepted]
        raw, fields, _ = symbols[ref['source_symbol']]
        trial = compare(raw, image.body(other), fields)
        assert trial['relocation_qualified']
        edges = [hex(x) for x in image.destinations(other, fields)]
        assert edges != ref['target_references']
        controls.append(dict(start=other, compared_with=accepted, target_references=edges,
                             comparison=trial, reason='different destination vector'))
    assert counts['windows'] == 28 and counts['added'] == 5 and len(controls) == 7, counts
    # The historical census explicitly compares these five failed candidates
    # with the Alloy / Serde peer. Keep this independent result beside them.
    sibling = HERE.parent / 'RE-002-node115-deps-wave-alloy-serde'
    peer = json.loads(pinned(sibling / 'census.json',
                             '858e8a118998083e0b2e954b0fd356eaff3bec57a66ea239e11ae5854ddf54ae'))
    data = pinned(sibling / 'bodies.bin', '0aa9441f8f222aafc22f157c1570dc6a3065ba7478cdae8ca5ea23a85f4ca3b1')
    for index, va in zip([141, 172, 196, 197, 213],
                         [0x24297A0, 0x2775CA0, 0x2DD9F30, 0x2DDEB00, 0x3016040], strict=True):
        other = peer['records'][index]
        r, = [q for q in records if q['start'] == va]
        off = other['source_offset']
        assert other['start'] == va and other['end'] == r['end']
        assert sha(data[off:off + 94]) == other['source_body_sha256'] == r['source_body_sha256']
        assert other['target_body_sha256'] == r['target_body_sha256']
        r['peer_index'] = index
        r['comparison_only'] = True
    doc = dict(target_sha256=DIGEST, captured_binary_executed=False, counts=dict(counts),
               records=records, excluded=controls)
    return bytes(archive), (json.dumps(doc, indent=2) + '\n').encode(), counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('target', type=Path, help='Cargo output directory')
    parser.add_argument('--build', action='store_true')
    parser.add_argument('--out', type=Path, help='Write into a new comparison directory')
    args = parser.parse_args()
    target = args.target.resolve()
    if args.build:
        assert not target.exists()
        env = dict(os.environ, RUSTFLAGS='-C save-temps')
        subprocess.run(['cargo', '+1.95.0', 'rustc', '--locked', '--offline', '--release', '-j', '2',
                        '--target-dir', str(target), '--', '-Ccodegen-units=16'],
                       cwd=HERE / 'harness', env=env, check=True)
    bodies, report, counts = run(target)
    if args.out:
        args.out.mkdir()
    for name, data in [('bodies.bin', bodies), ('records.json', report)]:
        if args.out:
            (args.out / name).write_bytes(data)
        else:
            assert (HERE / name).read_bytes() == data, name
        print(sha(data), name)
    print(DIGEST, dict(counts))
    print('No captured execution, no placement, no raw-equal FDEs.')


if __name__ == '__main__':
    if not __debug__:
        raise RuntimeError("Run without Python optimization")
    main()
