"""Static comparison only. Run from repository root with assertions enabled."""
from pathlib import Path
import hashlib
import json
import os
import struct
import subprocess

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

items = Path(__file__).resolve().parent.parent
ws = items / 'RE-006-node115-orderbook-ws-thinlto'
foundation = items / 'RE-001-node115-map-removal-references'
node = Path('artifacts/node/115/hl-node')
digest = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
owners = (0x58dfbc0, 0x58dff20)
peers = (0x58df360, 0x58df790, 0x5911b30)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build():
    version = subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip()
    assert version.startswith('rustc 1.95.0 ')
    print(version, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    out = Path('work/ob').resolve()
    env = {k: v for k, v in os.environ.items() if not k.startswith('CARGO_PROFILE')}
    env.update(CARGO_TARGET_DIR=str(out), RUSTFLAGS='-C save-temps')
    triple = 'x86_64-unknown-linux-gnu'
    subprocess.run(['cargo', '+1.95.0', 'build', '-j2', '--release', '--target',
                    triple, '--offline', '--locked'], cwd=ws / 'harness', env=env, check=True)
    return out / triple / 'release/deps'


def fde(start):
    # #115 .eh_frame uses signed pcrel sdata4 and a four-byte range.
    f, size = index[start]
    length, back, delta, span = struct.unpack_from('<IIiI', frame, f - frame_base)
    assert f + 4 - back == 0x103d604 and length >= 16
    assert f + 8 + delta == start and span == size
    data = code[start - base:start - base + size]
    ins = list(md.disasm(data, start))
    assert sum(i.size for i in ins) == size
    boundaries = {i.address for i in ins}
    for i in ins:
        if i.group(capstone.CS_GRP_JUMP) and i.operands[0].type == capstone.CS_OP_IMM:
            assert i.operands[0].imm in boundaries
    print(f'FDE {f:#x} start={start:#x} size={size} insns={len(ins)} sha256={sha(data)}')
    return data, ins


# Source site roles in harness/l1/src/unlink.rs, in decimal ELF field offsets.
source_sites = {369: (27, 9), 564: (39, 44), 671: (43, 44), 793: (29, 47)}


def objects(deps):
    doc = json.loads((ws / 'windows.json').read_text())
    rows = {w['start']: (w, t['compiled_symbol'], r) for w, t, r in
            zip(doc['windows'], doc['records'], doc['relocations'])}
    found = {}
    for path in sorted(deps.glob('hl_re006_ob_bin-*.hl_re006_ob_l1-*.rcgu.o')):
        with path.open('rb') as fp:
            elf = ELFFile(fp)
            for a in peers + owners:
                w, name, expected = rows[a]
                rel = elf.get_section_by_name('.rela.text.' + name)
                if rel is None:
                    continue
                body = elf.get_section(rel['sh_info']).data()
                assert a not in found and sha(body) == w['source']['body_sha256']
                fields = {}
                for r in rel.iter_relocations():
                    sym = elf.get_section(rel['sh_link']).get_symbol(r['r_info_sym'])
                    label = sym.name or elf.get_section(sym['st_shndx']).name
                    if a in owners and r['r_offset'] in source_sites:
                        location = elf.get_section(sym['st_shndx']).data()
                        assert struct.unpack_from('<QII', location, 8) == (
                            len('l1/src/unlink.rs'), *source_sites[r['r_offset']])
                    fields[r['r_offset']] = (r['r_info_type'], r['r_addend'], label)
                assert {o: (k, n) for o, (k, n, _) in fields.items()} == {
                    r['offset']: (r['kind'], r['addend']) for r in expected}
                found[a] = path, body, fields
    assert len(found) == 5 and len({v[0] for v in found.values()}) == 1
    return found


def check_body(a):
    _, body, fields = compiled[a]
    data, ins = fde(a)
    assert len(data) == len(body)
    covered = set()
    for o, (kind, addend, _) in fields.items():
        assert kind in (2, 4, 9) and addend == -4 and body[o:o+4] == bytes(4)
        i, = [i for i in ins if i.address + i.size == a + o + 4]
        assert (i.imm_size if kind == 4 else i.disp_size) == 4
        assert i.mnemonic in ('call', 'jmp') if kind == 4 else 'rip' in i.op_str
        covered.update(range(o, o+4))
    assert all(i in covered or x == y for i, (x, y) in enumerate(zip(data, body)))
    print(f'object {a:#x} {sha(body)} fields={len(fields)} invariant={len(data)-len(covered)}')
    return data, ins


def locate_remove():
    row = json.loads((foundation / 'comparison.json').read_text())['records'][21]
    pos = row['source_offset']
    pattern = (foundation / 'placed.bin').read_bytes()[pos:pos+613]
    assert sha(pattern) == row['source_body_sha256']
    assert [r['offset'] for r in row['relocations']] == [455, 557]
    offsets = [i for i in range(613) if not (455 <= i < 459 or 557 <= i < 561)]
    hits = [s for s, (_, n) in index.items() if n == 613 and
            all(code[s-base+i] == pattern[i] for i in offsets)]
    a, = hits
    data, _ = fde(a)
    assert sha(data) == row['target_body_sha256']
    print('foundation remove unique FDE', hex(a), 'raw', sum(x == y for x, y in zip(data, pattern)),
          'of 613, excluded fields 455 557')
    return a


def locations(elf):
    section = elf.get_section_by_name('.data.rel.ro')
    lo, raw = section['sh_addr'], section.data()
    ro = elf.get_section_by_name('.rodata')
    strings = ro.data()
    result = {}
    for va, kind, ptr in struct.iter_unpack('<QQq', elf.get_section_by_name('.rela.dyn').data()):
        if kind != 8 or not lo <= va <= lo + len(raw) - 24:
            continue
        size, line, col = struct.unpack_from('<QII', raw, va-lo+8)
        off = ptr - ro['sh_addr']
        if 0 <= off < len(strings) and 0 < size < 100 and strings[off:off+3] == b'l1/':
            result[va] = strings[off:off+size], line, col
    return result


def anchors():
    # Only disjoint functions supply reference operands.
    symbols, refs = {}, {}
    for a in peers:
        data, _ = check_body(a)
        for o, (kind, _, label) in compiled[a][2].items():
            dest = a + o + 4 + struct.unpack_from('<i', data, o)[0]
            refs[a, o] = dest
            symbols.setdefault((kind, label), set()).add((dest, a, o))
    book = b'l1/src/book/book_orders.rs'
    seq = [(book, 81, 40), (book, 89, 40), (b'l1/src/qtys/impl_sz.rs', 9, 1),
           (book, 137, 44), (book, 145, 44)]
    clusters = [p for p in loc if all(loc.get(p+24*i) == x for i, x in enumerate(seq))]
    assert len(clusters) == 2
    p, = [p for p in clusters if all(refs[a, 948] == p and refs[a, 961] == p+24
                                     for a in peers[:2])]
    level = refs[peers[2], 618]
    assert loc[level] == (b'l1/src/book/level.rs', 32, 54)
    print('location clusters', *map(hex, clusters), 'link+948/+961 select', hex(p),
          'insert+618 selects', hex(level))
    special = {369: p+48, 564: p+72, 671: p+96, 793: level}
    plans = {}
    for a in owners:
        plan = {}
        for o, (kind, addend, label) in compiled[a][2].items():
            if o in special:
                assert kind == 2 and '.data.rel.ro' in label
                dest, via = special[o], f'unlink.rs{source_sites[o]} to {loc[special[o]]}'
            elif 'PriorityMap6remove' in label:
                assert kind == 4
                dest, via = remove, 'foundation'
            else:
                sources = symbols[kind, label]
                dest, = {x for x, _, _ in sources}
                _, peer, off = min(sources)
                via = f'{peer:#x}+{off}'
            plan[o] = dest
            print(f'{a:#x}+{o} type={kind} A={addend} S={dest:#x} via={via} {label}')
        plans[a] = plan
    return plans, next(x for x in clusters if x != p)


def errors(a, data, plan):
    # Compare the ELF expression directly, without writing an instruction.
    return [o for o, dest in plan.items()
            if struct.unpack_from('<i', data, o)[0] != dest + compiled[a][2][o][1] - (a+o)]


deps = build()
compiled = objects(deps)
assert sha(node.read_bytes()) == digest
print('node115', digest)
with node.open('rb') as fp:
    elf = ELFFile(fp)
    frame, code = [elf.get_section_by_name(s).data() for s in ('.eh_frame', '.text')]
    frame_base, base = [elf.get_section_by_name(s)['sh_addr'] for s in ('.eh_frame', '.text')]
    loc = locations(elf)

index = {}
with open('work/index/node-115-fde.tsv') as f:
    next(f)
    for line in f:
        s, _, n, section, fva, *_ = line.split()
        if section == '.text':
            index[int(s, 16)] = int(fva, 16), int(n)

remove = locate_remove()
plans, decoy = anchors()
for a, other in zip(owners, reversed(owners)):
    data, ins = check_body(a)
    _, body, fields = compiled[a]
    print('compiled hex', body.hex())
    assert len(fields) == 18 and not errors(a, data, plans[a])
    assert sum(x != y for x, y in zip(body, data)) == 56
    for i in ins:
        if i.address-a in (0x1cf, 0x1d7, 0x1e0, 0x1fb, 0x200):
            print(hex(i.address), i.mnemonic, i.op_str)
    assert any(i.address == a+0x1d7 and i.mnemonic == 'je' and
               i.operands[0].imm == a+0x200 for i in ins)
    assert any(i.address == a+0x1fb and i.mnemonic == 'call' and
               i.operands[0].imm == remove for i in ins)
    bad = dict(plans[a])
    bad.update({369: decoy+48, 564: decoy+72, 671: decoy+96})
    assert sorted(errors(a, data, bad)) == [369, 564, 671]
    assert sorted(errors(a, data, plans[other])) == [296, 827]
    for o in fields:
        corrupt = bytearray(data)
        corrupt[o] ^= 1
        assert errors(a, corrupt, plans[a]) == [o]
    print('804/860 raw, 788 invariant, 18/18 predicted (72 bytes), 860/860 accounted')
    print('rejected 18 corrupt fields, duplicate location cluster, opposite event grow/drop')

for caller, target in zip((0x58e1400, 0x58e1f40, 0x58e2a80, 0x58e36c0),
                          (owners[0], owners[0], owners[1], owners[1])):
    _, ins = fde(caller)
    j, = [j for j, i in enumerate(ins) if i.mnemonic == 'call' and
          i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm in owners]
    call, cmp, branch = ins[j:j+3]
    assert call.operands[0].imm == target
    assert cmp.mnemonic == 'cmp' and cmp.operands[0].size == 4 and cmp.operands[1].imm == 2
    assert branch.mnemonic == 'je'
    for i in (call, cmp, branch):
        print(hex(i.address), i.mnemonic, i.op_str)
