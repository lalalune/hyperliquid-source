"""Offline #3917 deposit removal. Run with python3 -B from the repository root."""
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from struct import iter_unpack, pack, unpack_from

import capstone as cs

P = Path(__file__).parent.relative_to(Path.cwd())
W = Path('work/i3917-pair-a')
W.mkdir(parents=True, exist_ok=True)
os.environ['TMPDIR'] = str(W.resolve())
sys.path.insert(0, 'tools')
from fde_extents import parse_cie

TARGET = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
SUPPORT = P.parent / 'RE-010-i3917-bridge-rebuild-word-collector/allocator.rs'
WAVE = P.parent / 'RE-011-i3917-bridge-fde-wave5'
TAKE, OUTER = 0x51d53b0, 0x4de0010
TRACK, FIX, DROP = 0x4d36080, 0x4d1f5f0, 0x51ba1d0
DEQUE, TREE_DROP, OTHER = 0x57facc0, 0x524c240, 0x51d5130
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def remap_std():
    """Keep std paths at /rustc/COMMIT/ (as in 115) when the toolchain has rust-src installed."""
    sysroot = subprocess.check_output(['rustc', '+1.95.0', '--print', 'sysroot'], text=True).strip()
    info = subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True)
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith('commit-hash:'))
    return '--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s' % (sysroot, commit)


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def one(items):
    item, = items
    return item


def string(data, i):
    return data[i:data.index(b'\0', i)].decode()


class Elf:
    """ELF64 LE sections, symbols and RELA for the two pinned image types."""
    def __init__(self, data):
        self.data = data
        check(data[:6] == b'\x7fELF\x02\x01' and data[18:20] == b'>\0', 'ELF')
        pos, = unpack_from('<Q', data, 40)
        stride, n, names = unpack_from('<HHH', data, 58)
        self.sh = [unpack_from('<IIQQQQIIQQ', data, pos + i*stride) for i in range(n)]
        table = self.buf(names)
        self.names = [string(table, s[0]) for s in self.sh]

    def buf(self, section):
        i = self.names.index(section) if isinstance(section, str) else section
        off, n = self.sh[i][4:6]
        return self.data[off:off+n]

    def va(self, a, size, section):
        s = self.sh[self.names.index(section)]
        check(s[3] <= a <= s[3]+s[5]-size, section)
        i = s[4]+a-s[3]
        return self.data[i:i+size]

    def rela(self, name):
        sym = self.sh[self.names.index(name)][6]
        syms, strings = self.buf(sym), self.buf(self.sh[sym][6])
        for off, info, add in iter_unpack('<QQq', self.buf(name)):
            idx, _, _, sec, val, _ = unpack_from('<IBBHQQ', syms, 24*(info >> 32))
            check(not val, 'nonzero symbol offset')
            symbol = self.names[sec] if name.startswith('.rela.data.') else string(strings, idx)
            yield off, info & 0xffffffff, add, symbol or self.names[sec]


def build(out, mutant=False):
    out.mkdir()
    compiler = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', remap_std()]
    lib = out/'libsupport.rlib'
    subprocess.run(compiler + ['--crate-name=support', '--crate-type=rlib',
                   '-Cembed-bitcode=yes', SUPPORT, '-o', lib], check=True)
    subprocess.run(compiler + ['--crate-name=probe', '--crate-type=bin', '--emit=obj',
                   '-Coverflow-checks=yes', '-Clto=thin', '-Ccodegen-units=2',
                   '--extern', f'support={lib}', P/'probe.rs', '--out-dir', out]
                   + (['--cfg=pair_drop'] if mutant else []), check=True)
    files = {p.name: p.read_bytes() for p in sorted(out.glob('probe.probe.*.o'))}
    check(len(files) == 2, 'CGUs')
    return files


def section(objs, fragment):
    return one((e, s) for e in objs for s in e.names if s.startswith('.text.') and fragment in s)


def compare(src, target, rels):
    check(len(src) == len(target), 'extent')
    mask = set()
    for off, kind, add, symbol in rels:
        check(kind in (2, 4, 9) and add == -4 and src[off:off+4] == bytes(4), symbol)
        mask.update(range(off, off+4))
    return [i for i, (a, b) in enumerate(zip(src, target)) if a != b and i not in mask]


def place(src, va, rels, destinations):
    out = bytearray(src)
    check(len(rels) == len(destinations), 'missing relocation')
    for (off, kind, add, symbol), dest in zip(rels, destinations):
        check(kind in (2, 4, 9) and add == -4 and out[off:off+4] == bytes(4), symbol)
        out[off:off+4] = pack('<i', dest + add - va - off)
    return bytes(out)


def verify(files, negative):
    node = Elf(TARGET.read_bytes())
    check(sha(node.data) == SHA, 'target digest')
    report = dict(packet=P.name, node115_sha256=SHA, input_hashes={str(p): sha(p.read_bytes())
        for p in (P/'probe.rs', SUPPORT, Path('src/bridge/src/small_map.rs'),
                  WAVE/'comparison.json', WAVE/'placed.bin')},
        object_hashes={n: sha(b) for n, b in files.items()}, fdes={}, xrefs=[], helpers={})
    hdr = node.buf('.eh_frame_hdr')
    base = node.sh[node.names.index('.eh_frame_hdr')][3]
    check(hdr[:4] == bytes.fromhex('011b033b'), 'unwind header')
    index = {base+a: base+b for a,b in iter_unpack('<ii', hdr[12:])}
    check(len(index) == unpack_from('<I', hdr, 8)[0], 'index count')

    def frame(a, n):
        return node.va(a, n, '.eh_frame')

    def body(a):
        f = index[a]
        size, back, delta, n = unpack_from('<IIiI', frame(f, 16))
        c = f + 4 - back
        cie = frame(c, 4 + unpack_from('<I', frame(c, 4))[0])
        fmt = parse_cie(cie, 0, 8, len(cie), c, 0)
        check(fmt['fde_encoding'] == 0x1b and f+8+delta == a, 'FDE start')
        b = node.va(a, n, '.text')
        report['fdes'][hex(a)] = dict(end=hex(a+n), size=n, fde=hex(f),
            frame=frame(f, size+4).hex(), cie=hex(c), cie_bytes=cie.hex(), sha256=sha(b))
        return b

    def reference(a, pc, opcode):
        i = one(i for i in md.disasm(body(a), a) if i.address == pc)
        check(i.mnemonic == opcode, 'instruction')
        if i.bytes[0] == 0xe8:
            addr = i.operands[0].imm
        else:
            check(i.operands[-1].mem.base == cs.x86.X86_REG_RIP, 'RIP')
            addr = pc + i.size + i.disp
        report['xrefs'].append([hex(a), hex(pc), bytes(i.bytes).hex(), opcode, hex(addr)])
        return addr

    # Disjoint bridge callers and table/drop witnesses, decoded from FDE starts.
    for owner, pc, dest in [(0x5afedf0, 0x5afef73, 0x53758a0),
                            (0x5aff7c0, 0x5aff943, 0x53758a0),
                            (0x53758a0, 0x53758c3, OUTER),
                            (TREE_DROP, 0x524c2d4, DROP),
                            (TRACK, 0x4d361a8, FIX), (TRACK, 0x4d3637b, FIX)]:
        check(reference(owner, pc, 'call') == dest, 'xref')
    locations = [reference(OTHER, pc, 'lea') for pc in (0x51d5380, 0x51d538d, 0x51d5394)]
    dyn = list(node.rela('.rela.dyn'))
    def got(name):
        if isinstance(name, int):
            return one(a for a,k,d,_ in dyn if k == 8 and d == name)
        return one(a for a,k,d,s in dyn if k == 6 and d == 0 and s == name)

    plt = node.sh[node.names.index('.plt')][3]
    resume = one(plt+16*(j+1) for j, (_,k,_,s) in enumerate(node.rela('.rela.plt'))
                 if k == 7 and s == '_Unwind_Resume')
    objs = [Elf(b) for b in files.values()]
    obj, name = section(objs, '5probe4take17')
    src = obj.buf(name)
    rels = list(obj.rela('.rela'+name))
    names = ['memcmp','remove_kv_tracking','memcpy','_rjem_sdallocx','anon.',
             'unwrap_failed','anon.','anon.','panicking5panic','drop_in_place$LT$probe..Votes',
             '_Unwind_Resume','panic_in_cleanup']
    check([r[1] for r in rels] == [9,4,9,9,2,9,2,2,9,4,4,9] and
          all(token in r[3] for token,r in zip(names, rels)), 'compiler references')
    destinations = [got('memcmp'), TRACK, got('memcpy'), got(0x635de30), locations[0],
                    got(0x1680c10), locations[1], locations[2], got(0x1680e60),
                    DROP, resume, got(0x1680cab)]
    # Resolve the source Locations including their separate file pointer RELA.
    for j, a in zip((4, 6, 7), locations):
        sym = rels[j][3]
        e, s = one((e,s) for e in objs for s in e.names if s.endswith(sym) and not s.startswith('.rela'))
        data = e.buf(s)
        if j == 6:
            check(data == node.va(a, 33, '.rodata'), 'assertion string')
            report['assertion'] = data.decode()
        else:
            off,k,add,file = one(e.rela('.rela'+s))
            check((off,k,add) == (0,1,0) and len(data)==24 and
                  data[8:] == node.va(a+8, 16, '.data.rel.ro'), 'Location')
            length,line,col = unpack_from('<QII', data, 8)
            ptr = one(d for x,k,d,_ in dyn if k==8 and x==a)
            path = e.buf(one(n for n in e.names if n.endswith(file)))[:length]
            check(path == node.va(ptr, length, '.rodata'), 'Location file')
            report[hex(a)] = [path.decode(), line, col]
    # Select the tree arm by the complete placed compiler image, without
    # using the caller's displacement or any field of the compared body.
    candidates = [a for a,f in index.items()
                  if unpack_from('<I', node.data, f+12)[0] == len(src)]
    check(node.sh[node.names.index('.eh_frame')][3] ==
          node.sh[node.names.index('.eh_frame')][4], 'frame address mapping')
    hit = one(a for a in candidates if place(src, a, rels, destinations)
              == node.va(a, len(src), '.text'))
    check(hit == TAKE and len(src) == 739, 'unique complete match')
    report['same_size_fdes'] = len(candidates)
    target = body(hit)
    check(not compare(src, target, rels), 'fixed bytes')
    lsda = obj.buf(name.replace('.text.', '.gcc_except_table.'))
    field = index[hit]+17
    addr = field + unpack_from('<i', frame(field,4))[0]
    check(frame(field-1,1) == b'\x04' and len(lsda)==36 and
          lsda == node.va(addr,len(lsda),'.gcc_except_table'), 'LSDA')
    report['lsda'] = [hex(addr), lsda.hex()]
    for va, fragment in [(TRACK,'remove_kv_tracking'), (FIX,'remove_leaf_kv'),
                         (DROP,'drop_in_place$LT$probe..Votes$GT$')]:
        e, s = section(objs, fragment)
        b, r = e.buf(s), list(e.rela('.rela'+s))
        if va in (TRACK, DROP):
            check(s.removeprefix('.text.') == rels[1 if va==TRACK else 9][3].removeprefix('.text.'),
                  'source callee')
        if va == TRACK:
            leaf = section(objs, 'remove_leaf_kv')[1]
            check([x[3] for x in r] == [leaf, 'memcpy', leaf, 'memcpy'], 'tracking symbols')
            check(place(b, TRACK, r, [FIX, got('memcpy')]*2) == body(TRACK), 'tracking')
        check(not compare(b, body(va), r), 'helper '+hex(va))
        report['helpers'][hex(va)] = dict(symbol=s, sha256=sha(b), size=len(b),
            raw_equal=sum(x==y for x,y in zip(b,body(va))), fields=[i[0] for i in r])
    # Only the three outstanding PLT32s in the registered wave 5 caller.
    rec = json.loads((WAVE/'comparison.json').read_text())['records'][0]
    prior = (WAVE/'placed.bin').read_bytes()[:691]
    check(sha(prior)==rec['source_body_sha256'] and rec['start']==OUTER, 'prior')
    pending = [(r['offset'],r['kind'],r['addend'],label)
               for r,label in zip(rec['relocations'],['tree removal','deque search','tree drop'],strict=True)]
    check([r[:3] for r in pending]==[(61,4,-4),(193,4,-4),(423,4,-4)], 'prior fields')
    body(DEQUE)
    for va, code, fields, dests in [(TAKE,src,rels,destinations),
                                    (OUTER,prior,pending,[hit,DEQUE,TREE_DROP])]:
        actual = body(va)
        placed = place(code, va, fields, dests)
        check(placed == actual, 'unmasked comparison')
        ins = list(md.disasm(actual, va))
        check(sum(i.size for i in ins)==len(actual), 'decode')
        starts = {i.address for i in ins}
        check(all(i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in starts
                  for i in ins if i.group(cs.CS_GRP_JUMP)), 'branch outside decoded body')
        if va == TAKE:
            (W/'take.bin').write_bytes(placed)
        for off, kind, _, _ in fields:
            i = one(i for i in ins if i.address+i.size == va+off+4)
            check((kind==4 and i.bytes[0]==0xe8 and i.imm_size==4) or
                  (kind in (2,9) and i.disp_size==4 and i.mnemonic==('lea' if kind==2 else 'call')),
                  'field boundary')
        for j, dest in enumerate(dests):
            for delta in (-1,1):
                wrong = dests.copy()
                wrong[j] = dest+delta
                check(place(code,va,fields,wrong)!=actual, 'redirect')
            check(place(code,va,fields[:j]+fields[j+1:],dests[:j]+dests[j+1:])!=actual, 'omission')
        fixed = set(range(len(code))) - {x for off,*_ in fields for x in range(off,off+4)}
        for off in fixed:
            mutant = bytearray(code)
            mutant[off] ^= 1
            check(place(mutant,va,fields,dests)!=actual, 'fixed byte')
        check(placed != node.va(va+1,len(actual),'.text'), 'shifted start')
        try:
            compare(code[:-1], actual, fields)
        except ValueError as exc:
            check(str(exc) == 'extent', 'unexpected rejection')
        else:
            raise ValueError('accepted truncation')
        report[hex(va)] = dict(unplaced_hex=code.hex(), placed_sha256=sha(placed),
            raw_diffs=[j for j,(x,y) in enumerate(zip(code,actual)) if x!=y],
            raw_equal=sum(x==y for x,y in zip(code,actual)), fixed_equal=len(fixed),
            placed_equal=len(placed), instructions=len(ins), fields=[
                dict(offset=o, kind=k, width=4, addend=d, symbol=s, destination=hex(a),
                     placed_hex=placed[o:o+4].hex()) for (o,k,d,s),a in zip(fields,dests)],
            controls=dict(flips=len(fixed), omissions=len(fields), redirects=2*len(fields)))
        print(f'{va:#x}: {report[hex(va)]["raw_equal"]}/{len(code)} before, '
              f'{len(fields)} fields, {len(placed)}/{len(code)} placed, {len(fixed)} fixed')
    e,s = section([Elf(b) for b in negative.values()], '5probe4take17')
    wrong = e.buf(s)
    diff = compare(wrong, target, list(e.rela('.rela'+s)))
    check(diff == [716], 'pair drop control')
    report['pair_drop'] = dict(sha256=sha(wrong), fixed_diffs=diff, unplaced_hex=wrong.hex(),
                               fields=list(e.rela('.rela'+s)))
    print('Rejected pair-drop compilation at +716, all fixed-byte flips, redirects and omissions')
    # Read one registry shard at a time and retain only relevant intersections.
    root = json.loads(Path('research/byte-windows.json').read_text())
    check(root['targets']['node115']['sha256']==SHA, 'registry digest')
    registry, overlaps = {}, []
    for path in [None]+root['shards']:
        for r in (root if path is None else json.loads(Path(path).read_text()))['windows']:
            if r['target']!='node115':
                continue
            if r['start']<TAKE+len(src) and r['end']>TAKE:
                check((r['start'],r['end'])==(TAKE,TAKE+len(src)), 'partial overlap')
                overlaps.append(r['id'])
            a = r['start']
            if a in (OUTER, TRACK, FIX, DROP, TREE_DROP, DEQUE, OTHER):
                check(r['end']==a+len(body(a)) and r['target_body_sha256']==sha(body(a)), 'registry')
                registry[hex(a)] = r['id']
    check(len(registry)==7, 'registry anchors')
    report['registry_anchors'] = registry
    print('Overlaps for new body:', overlaps)
    print('Unique placed match among', len(candidates), 'same-size FDEs. LSDA 36/36.')
    print('Checked', len(root['shards']), 'shards and inline rows,', len(registry), 'anchors')
    return json.dumps(report, indent=2, sort_keys=True)+'\n'


if __name__ == '__main__':
    print(P.name, SHA, 'Python', platform.python_version(), 'capstone', cs.__version__, flush=True)
    with tempfile.TemporaryDirectory(dir=W) as temp:
        d = Path(temp)
        first = build(d/'one')
        check(first==build(d/'two'), 'rebuild')
        print('Two identical post-ThinLTO object sets')
        result = verify(first, build(d/'control', True))
        (W/'records.json').write_text(result)
        check((P/'records.json').read_text()==result, 'records drift')
        check((W/'take.bin').read_bytes()==(P/'take.bin').read_bytes(), 'placed body drift')
        print('records.json reproduced', sha(result.encode()))
