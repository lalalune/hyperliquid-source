"""Static comparison of rebuilt core sections against #115. Run from repository root."""
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import struct
import subprocess

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")
P = Path(__file__).resolve().parent
TARGET = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
COMMIT = '59807616e1fa2540724bfbac14d7976d7e4a3860'
LO, HI = 0x167bb81, 0x168be60


def digest(data):
    return sha256(data).hexdigest()


def rustc(*args):
    return subprocess.check_output(['rustc', '+1.95.0', *args], text=True).strip()


def source_hash(profile):
    root = Path(rustc('--print', 'sysroot')) / 'lib/rustlib/src/rust/library'
    paths = Path(f'work/whole-dep-rust-core/{profile}/{profile}.d').read_text().splitlines()[0].split()[1:]
    files = {Path(p).resolve().relative_to(root) for p in paths}
    return len(files), digest(''.join(f'{digest((root / f).read_bytes())}  {f}\n'
                                     for f in sorted(files)).encode())


def load_target():
    data = Path('artifacts/node/115/hl-node').read_bytes()
    assert digest(data) == TARGET
    elf = ELFFile(BytesIO(data))
    assert COMMIT[:9].encode() in elf.get_section_by_name('.comment').data()
    text = elf.get_section_by_name('.text')
    base = text['sh_offset'] - text['sh_addr']
    previous = P.parent / 'RE-002-node115-std-float-link/linked-text.bin'
    assert previous.read_bytes() == data[LO+base:HI+base]
    eh = elf.get_section_by_name('.eh_frame')
    assert eh['sh_addr'] == eh['sh_offset']
    bodies = {}
    for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
        start, end, size, section, fde, cie, *_ = line.split()
        a, b, f, c = [int(x, 16) for x in (start, end, fde, cie)]
        if not LO <= a < HI:
            continue
        # Both CIEs specify PC-relative signed four-byte initial locations.
        assert data[c+8:c+17].hex() == '017a5200017810011b' or (
            data[c+8:c+19].hex() == '017a504c5200017810079b' and data[c+24] == 27)
        length, back, delta, span = struct.unpack_from('<IIiI', data, f)
        assert length >= 12 and f+4-back == c and f+8+delta == a
        assert span == b-a == int(size) and section == '.text' and b <= HI
        bodies[a] = data[a+base:b+base]
    assert len(bodies) == 184
    rela = elf.get_section_by_name('.rela.dyn')
    got = elf.get_section_by_name('.got')
    slots = {r['r_offset']: r['r_addend'] for r in rela.iter_relocations()
             if r['r_info_type'] == 8 and
             got['sh_addr'] <= r['r_offset'] < got['sh_addr']+got['sh_size']}
    return bodies, slots


def equal(src, target, refs):
    copy = bytearray(target)
    for off, _, _ in refs:
        copy[off:off+4] = src[off:off+4]
    return copy == src


def compare(raw, bodies):
    obj = ELFFile(BytesIO(raw))
    syms = obj.get_section_by_name('.symtab')
    sections = list(obj.iter_sections())
    reloc = {s['sh_info']: s for s in sections if s['sh_type'] == 'SHT_RELA'}
    by_size = defaultdict(list)
    for a, body in bodies.items():
        by_size[len(body)].append(a)
    hits = defaultdict(list)
    sizes = {}
    for idx, sec in enumerate(sections):
        if not sec.name.startswith('.text._R'):
            continue
        name = sec.name[6:]
        src = sec.data()
        sizes[name] = len(src)
        refs = []
        if idx in reloc:
            for r in reloc[idx].iter_relocations():
                sym = syms.get_symbol(r['r_info_sym'])
                label = sym.name
                if sym['st_info']['type'] == 'STT_SECTION':
                    label = sections[sym['st_shndx']].name.removeprefix('.text.')
                kind, off = r['r_info_type'], r['r_offset']
                assert kind in (2, 4, 9) and 0 <= off <= len(src)-4
                refs.append((off, kind, label if r['r_addend'] == -4 else ''))
        for a in by_size[len(src)]:
            if equal(src, bodies[a], refs):
                hits[a].append((name, src, refs))
    return hits, sizes


def edges(hits, bodies, slots):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    results = []
    counts = Counter()
    for a, choices in sorted(hits.items()):
        if len(choices) != 1:
            continue
        name, src, refs = choices[0]
        ins = list(md.disasm(bodies[a], a))
        assert sum(i.size for i in ins) == len(src)
        for off, kind, sym in refs:
            site = a + off
            op = next(i for i in ins if i.address <= site < i.address+i.size)
            if op.mnemonic not in ('call', 'jmp'):
                counts['other'] += 1
                continue
            assert op.address+op.size == site+4
            dest = site+4+struct.unpack_from('<i', bodies[a], off)[0]
            if kind == 9:
                assert op.operands[0].mem.base == cs.x86.X86_REG_RIP
                dest = slots.get(dest)
            else:
                assert op.operands[0].type == cs.x86.X86_OP_IMM
            if dest not in hits:
                counts['outside_hits'] += 1
            elif sym in [h[0] for h in hits[dest]]:
                counts['unique' if len(hits[dest]) == 1 else 'alias'] += 1
                results.append(f'{op.address:x}/{kind}->{dest:x}')
            else:
                counts['different_name'] += 1
                raise ValueError(f'wrong callee at {site:x}: {sym} -> {dest:x}')
    print('refs', sorted(counts.items()), ' '.join(results) or '-')
    return results


def incoming(libdir, published, rebuilt, slots):
    prior = json.loads((P.parent / 'RE-002-node115-rust-sysroot-identity/identity.json').read_text())
    node = ELFFile(open('artifacts/node/115/hl-node', 'rb'))
    text = node.get_section_by_name('.text')
    base = text['sh_offset'] - text['sh_addr']
    sizes = {}
    for line in Path('work/index/node-115-fde.tsv').read_text().splitlines()[1:]:
        start, _, size, *_ = line.split()
        sizes[int(start, 16)] = int(size)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    for pin in prior['sysroot_inputs']:
        if not pin['file'].startswith(('libstd-', 'liballoc-')):
            continue
        lib = libdir / pin['file']
        assert digest(lib.read_bytes()) == pin['sha256']
        objects = {}
        count = Counter()
        for w in prior['windows']:
            if w['link_rlib'] != lib.name or w['status'] not in ('label-link-consistent', 'relabel'):
                continue
            count['prior'] += 1
            member = w['link_member']
            if member not in objects:
                objects[member] = ELFFile(BytesIO(subprocess.check_output(['ar', 'p', lib, member])))
            obj = objects[member]
            name = '.text.' + w['link_symbol']
            sec = obj.get_section_by_name(name)
            rel = obj.get_section_by_name('.rela' + name)
            a = w['start']
            if not sec or not rel or sec['sh_size'] != sizes[a] or sizes[a] != w['end']-a:
                continue
            refs = []
            syms = obj.get_section_by_name('.symtab')
            for r in rel.iter_relocations():
                sym = syms.get_symbol(r['r_info_sym'])
                refs.append((r['r_offset'], r['r_info_type'], sym.name if r['r_addend'] == -4 else ''))
            if any(k not in (2, 4, 9) for _, k, _ in refs):
                continue
            node.stream.seek(base+a)
            body = node.stream.read(sizes[a])
            if not equal(sec.data(), body, refs):
                continue
            count['caller_match'] += 1
            ins = {i.address+i.size: i for i in md.disasm(body, a)}
            for off, kind, label in refs:
                if '4core' not in label:
                    continue
                pc = a+off+4
                op = ins.get(pc)
                if not op or op.mnemonic not in ('call', 'jmp'):
                    continue
                count['core_named'] += 1
                dest = pc+struct.unpack_from('<i', body, off)[0]
                if kind == 9:
                    assert op.operands[0].mem.base == cs.x86.X86_REG_RIP
                    dest = slots.get(dest)
                else:
                    assert op.operands[0].type == cs.x86.X86_OP_IMM
                if len(published.get(dest, [])) != 1 or len(rebuilt.get(dest, [])) != 1:
                    continue
                assert published[dest][0][0] == label
                assert label.replace('CsgEmfK2I1SDS_', 'Cs1peUGmbrgHn_') == rebuilt[dest][0][0]
                count['both'] += 1
                print(f'in {a:x} {op.address:x}/{kind}->{dest:x}', w['link_symbol'])
        print(lib.name, sorted(count.items()))


def main():
    assert COMMIT in rustc('-Vv')
    bodies, slots = load_target()
    print('RE-002 #3929 node115', TARGET, 'FDEs', len(bodies), 'bytes', sum(map(len, bodies.values())))
    lib = next(Path(rustc('--print', 'target-libdir')).glob('libcore-*.rlib'))
    assert digest(lib.read_bytes()) == 'ab33e4effb345047ed8302d2d278518b04ab70d53f21cc9924066394bfc8d4e2'
    raw = subprocess.check_output(['ar', 'p', lib, lib.stem[3:]+'.core.c1f1a4ba060b9bfa-cgu.0.rcgu.o'])
    groups = {}
    for profile in ['published', '3yes', '3no', '2yes', '3non-leaf', '3debug']:
        if profile != 'published':
            inputs = source_hash(profile)
            assert inputs == (384, 'd463580e7fb61a8ebb93d32713c5c51a2954ac6532fa18d27ea9ef40500b954b')
            print('sources', *inputs)
            raw = Path(f'work/whole-dep-rust-core/{profile}/{profile}.o').read_bytes()
        hits, sizes = compare(raw, bodies)
        groups[profile] = hits
        unique = {a for a in hits if len(hits[a]) == 1}
        exact = {a for a in unique if hits[a][0][1] == bodies[a]}
        code = b''.join(s.data() for s in ELFFile(BytesIO(raw)).iter_sections()
                        if s.name.startswith('.text._R'))
        print(profile, 'text_sha256', digest(code), 'sections', len(sizes), 'Duration', [v for k,v in sizes.items() if k.endswith('11fmt_decimal')])
        for key, group in [('raw', exact), ('masked_only', unique-exact), ('ambiguous', set(hits)-unique)]:
            print(key, len(group), sum(len(bodies[a]) for a in group))
        edges(hits, bodies, slots)
    assert not (groups['3yes'].keys() & groups['3no'].keys())
    assert groups['3debug'].keys() <= groups['published'].keys()
    incoming(lib.parent, groups['published'], groups['3debug'], slots)
    # Redirect a genuine masked call operand to another genuine core GOT slot.
    a = 0x167bc20
    site = 0x167be7c
    name, src, refs = hits[a][0]
    assert any(off == site-a and kind == 9 for off, kind, _ in refs)
    slot = next(k for k, v in slots.items() if v == 0x1680eb0)
    bad = bytearray(bodies[a])
    struct.pack_into('<i', bad, site-a, slot-site-4)
    assert equal(src, bad, refs)
    try:
        edges(hits, {**bodies, a: bytes(bad)}, slots)
    except ValueError as error:
        assert 'wrong callee at 167be7c:' in str(error)
        print('control masked pass, edge rejected', error)
    else:
        raise AssertionError('accepted redirected GOT call')
    bad = bytearray(bodies[a])
    bad[0] ^= 1
    assert not equal(src, bad, refs)
    print('control opcode flip rejected', hex(a))
    print('patterns', Counter(''.join('1' if a in h else '0' for h in groups.values()) for a in bodies))
    for a in sorted(bodies):
        print(f'{a:x}', ''.join('-' if a not in h else '?' if len(h[a])>1 else
                                 '=' if h[a][0][1]==bodies[a] else '~' for h in groups.values()),
              ','.join(row[0] for row in groups['published'].get(a, [])) or '-')


if __name__ == '__main__':
    main()
