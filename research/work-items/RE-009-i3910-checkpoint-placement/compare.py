"""RE-009 #3910. Predict scanner and fold references from disjoint #115 evidence."""
import argparse
import bisect
from collections import defaultdict
import itertools
import json
from pathlib import Path
import re
import struct

import capstone
import elftools
from elftools.elf.elffile import ELFFile

from capture import check, i32, one, sha

HERE = Path(__file__).resolve().parent
WORK = Path('research/work-items')
TARGET = Path('artifacts/node/115/hl-node')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
CALLERS = dict(prefix=0x3c27d33, slot=0x3c282bf, account=0x3c27fdf, contract=0x3c2859f)
STRIDES = dict(prefix=96, slot=88, account=96, contract=40)
TABLES = ('slot', 'account', 'contract')
LO, HI = 0x3d4a1f0, 0x3d4c310
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def packet(name):
    return WORK / ('RE-009-i3910-' + name)


def decode(data, va):
    code = list(CS.disasm(data, va))
    check(sum(i.size for i in code) == len(data), 'incomplete decode at ' + hex(va))
    return code


def signed(x):
    return struct.pack('<i', x)


def resolve(ins):
    return ins.address + ins.size + i32(ins.bytes, ins.size - 4)


def target_at(data, base, off):
    return base + off + 4 + i32(data, off)


def body(ref):
    return bytes.fromhex(ref['raw'])


def fixed_parts(ref):
    data, start, ranges = body(ref), 0, []
    for off, name, typ, add in ref['fields']:
        check(start <= off and data[off:off + 4] == bytes(4) and typ in (2, 4, 9)
              and add == -4, 'bad compiler operand ' + name)
        ranges.append((start, data[start:off]))
        start = off + 4
    ranges.append((start, data[start:]))
    return ranges


def prior(name, which, wrappers=False):
    """Select only compiler bytes and relocation offsets, ignoring linked operands."""
    folder = packet(name)
    doc = json.loads((folder / 'census.json').read_text(encoding="utf-8"))
    check(doc['target_sha256'] == SHA, 'peer identity')
    r = one(z for z in doc['wrappers' if wrappers else 'records'] if which(z))
    if wrappers:
        data = bytes.fromhex(r['raw'])
    else:
        off = r['source_offset']
        data = (folder / 'bodies.bin').read_bytes()[off:off + r['end'] - r['start']]
    check(sha(data) == r['source_body_sha256'], 'peer source ' + name)
    if 'unplaced' in r:
        data = bytes.fromhex(r['unplaced'])
    fields = [(z['offset'], z['symbol'], z.get('type', z.get('kind')), z['addend'])
              for z in r.get('relocations', r.get('fields'))]
    return dict(raw=data.hex(), fields=fields)


class Outside:
    """All seven target bodies, their padding and their FDEs are unavailable here."""

    def __init__(self, elf):
        self.base = {}
        self.sections = {}
        for name in ('.text', '.rodata', '.data.rel.ro', '.eh_frame', '.eh_frame_hdr',
                     '.plt', '.got'):
            s = elf.get_section_by_name(name)
            self.base[name] = s['sh_addr']
            self.sections[name] = bytearray(s.data())
        self.starts = {}
        hdr = self.sections['.eh_frame_hdr']
        h = self.base['.eh_frame_hdr']
        check(hdr[:4] == bytes.fromhex('011b033b') and h + 4 + i32(hdr, 4)
              == self.base['.eh_frame'], 'unwind header format')
        for off, pos in struct.iter_unpack('<ii', hdr[12:]):
            self.starts[h + off] = h + pos
        self.order = sorted(self.starts)
        self.group = [a for a in self.order if LO <= a < HI]
        check(len(self.starts) == i32(hdr, 8) and len(self.group) == 7,
              'unwind-index cardinality')
        self.hidden = [(LO, HI), (self.starts[LO], self.starts[HI])]
        for name, (start, end) in zip(('.text', '.eh_frame'), self.hidden):
            pos = start - self.base[name]
            self.sections[name][pos:pos + end - start] = b'\xcc' * (end - start)
        self.by_size = defaultdict(list)
        for va, pos in self.starts.items():
            if LO <= va < HI:
                continue
            data = self.at(pos + 8, 8, '.eh_frame')
            check(pos + 8 + i32(data) == va, 'FDE start')
            self.by_size[i32(data, 4)].append(va)
        self.dyn, self.imports, self.plt = {}, {}, {}
        for section in ('.rela.dyn', '.rela.plt'):
            rel = elf.get_section_by_name(section)
            syms = elf.get_section(rel['sh_link'])
            for addr, info, add in struct.iter_unpack('<QQq', rel.data()):
                kind = info & 0xffffffff
                if kind == 8:
                    self.dyn[addr] = add
                elif kind in (6, 7):
                    check(add == 0, 'import addend')
                    self.imports[addr] = syms.get_symbol(info >> 32).name
        for off in range(16, len(self.sections['.plt']), 16):
            addr = self.base['.plt'] + off
            op = self.at(addr, 6, '.plt')
            check(op[:2] == b'\xff\x25', 'PLT stub')
            self.plt[self.imports[target_at(op, addr, 2)]] = addr
        self.got = range(self.base['.got'], self.base['.got'] + len(self.sections['.got']), 8)

    def at(self, addr, n, section='.text'):
        p = addr - self.base[section]
        data = self.sections[section]
        check(0 <= p and p+n <= len(data) and
              all(addr+n <= lo or addr >= hi for lo, hi in self.hidden), 'hidden or invalid read')
        return bytes(data[p:p+n])

    def code(self, va):
        size = i32(self.at(self.starts[va] + 12, 4, '.eh_frame'))
        return decode(self.at(va, size), va)

    def hits(self, ref):
        parts = fixed_parts(ref)
        n = len(body(ref))
        return [va for va in self.by_size[n]
                if all(self.at(va + i, len(chunk)) == chunk for i, chunk in parts)]

    def got_for(self, child):
        tab = self.imports if isinstance(child, str) else self.dyn
        return one(v for v, name in tab.items() if name == child and v in self.got)

    def incoming(self, candidates):
        # Broad byte search followed by decoding from disjoint FDE entries.
        out = {a: [] for a in candidates}
        text, base = self.sections['.text'], self.base['.text']
        for m in re.finditer(b'[\xe8\xe9]', text):
            off = m.start() + 1
            if off + 4 > len(text):
                continue
            target = target_at(text, base, off)
            if target not in out:
                continue
            pc = base + off - 1
            owner = self.order[bisect.bisect_right(self.order, pc) - 1]
            if owner in self.group:
                continue
            if any(i.address == pc and i.size == 5 and i.mnemonic in ('call', 'jmp')
                   and resolve(i) == target for i in self.code(owner)):
                out[target].append(hex(pc))
        check(not set(candidates).intersection(self.dyn.values()), 'address-taken candidate')
        return out


def witnesses(img, registry):
    data = json.loads((HERE / 'witnesses.json').read_text(encoding="utf-8"))
    result = {}
    for name, info in data.items():
        a, b = int(info['start'], 16), int(info['end'], 16)
        check(sha(img.at(a, b-a)) == info['sha256'] and a in img.by_size[b-a],
              'disjoint registered witness ' + name)
        if name.startswith(('_', 'rocksdb_', 'rust_')):
            check(info['label'].endswith(' ' + name), 'symbol role')
        result[name] = a
    if registry:
        for path in sorted(set(r['shard'] for r in data.values())):
            records = {r['id']: r for r in json.loads(Path(path).read_text(encoding="utf-8"))['windows']}
            for r in data.values():
                if r['shard'] == path:
                    x = records[r['id']]
                    check((x['label'], x['start'], x['end'], x['target_body_sha256']) ==
                          (r['label'], int(r['start'], 16), int(r['end'], 16), r['sha256']),
                          'witness registration')
    return result


def scans(img, src):
    starts = {}
    for lane, pc in CALLERS.items():
        caller = img.order[bisect.bisect_right(img.order, pc) - 1]
        ins = one(i for i in img.code(caller) if i.address == pc)
        check(ins.bytes[0] == 232 and ins.size == 5, 'caller')
        if lane != 'prefix':
            check(img.at(pc - 11, 5) == b'\xba' + signed(1_000_000), 'batch count')
        starts[lane] = resolve(ins)
    check(list(starts.values()) == img.group[:4], 'constructor-to-scan assignments')
    for name, va, following in zip([*starts] + [k+'_fold' for k in TABLES],
                                   img.group, img.group[1:] + [HI]):
        check((va + len(body(src[name])) + 15) & -16 == following, 'compiler boundary')
    return starts


def direct_refs(img, va):
    return {i.address: resolve(i) for i in img.code(va) if i.bytes[0] == 232}


def growth(img, sym):
    # All four names are distinct despite the two rows of length 96.
    by_stride = {}
    for width in set(STRIDES.values()):
        va = sym['growth' + str(width)]
        check(any(i.mnemonic == 'mov' and i.op_str == f'r9d, {width:#x}' for i in img.code(va)),
              'compiled row stride')
        by_stride[width] = va
    expected = [by_stride[n] for n in STRIDES.values()]
    start = one(a for a in img.got if [img.dyn.get(a+8*i) for i in range(4)] == expected)
    for name, va in sym.items():
        if name.startswith('delete_'):
            refs = [resolve(i) for i in img.code(va) if i.mnemonic=='call' and 'rip' in i.op_str]
            check([a for a in refs if a in (start+32, start+40)] == [start+32, start+40],
                  'next two slots at delete callers')
    return {k:start+8*i for i,k in enumerate(STRIDES)}


def iterators(img, src, location):
    # Read independent vacant-entry callers. Their Location takes the same
    # 109:51 argument and their exceptional paths drop ReadOptions.
    loc = bytes.fromhex(location['raw'])
    path = location['path'].encode()
    check(loc == struct.pack('<QQII', 0, len(path), 109, 51) and
          location['relocation'] == [0, 'iterator_source_file', 1, 0], 'object Location')
    ro = img.sections['.rodata']
    check(ro.count(path) == 1, 'unique vendor path')
    text = img.base['.rodata'] + ro.index(path)
    locations = [a for a, v in img.dyn.items() if v == text and img.at(a, 24, '.data.rel.ro') == loc]
    options = img.hits(src['options'])
    check(len(locations) == 3 and len(options) == 5, 'ambiguity controls')
    data = json.loads((packet('vacant-scan') / 'records.json').read_text(encoding="utf-8"))
    links = []
    for record in data['records'].values():
        va = int(record['start'],16)
        pc = int(record['caller'][0],16)
        check(target_at(img.at(pc, 5), pc, 1) == va and img.at(pc, 1) == b'\xe8' and
              sha(img.at(va, int(record['end'],16)-va)) == record['target_sha256'], 'vacant entry')
        locsite = one(i for i in img.code(va) if i.mnemonic=='lea' and 'rip' in i.op_str
                      and resolve(i) in locations)
        opts = one(i for i in img.code(va) if i.bytes[0] == 232 and resolve(i) in options)
        links.append([locsite.address, resolve(locsite), opts.address, resolve(opts)])
    check(len(links)==3, 'three independent users')
    addr, drop = one(set((l, d) for _,l,_,d in links))
    return addr, drop, dict(path=path.decode(), path_va=hex(text), location=hex(addr),
                            locations=list(map(hex, locations)), options=list(map(hex, options)),
                            links=[[hex(n) for n in e] for e in links])


def search_helper(img, ref, needle):
    field = one(off for off, sym, typ, add in ref['fields'] if needle in sym and typ == 4)
    return {v:target_at(img.at(v, len(body(ref))), v, field) for v in img.hits(ref)}


def helpers(img, src, symbols):
    result, detail = {}, {}
    for name in ['status', 'prefix_decode', 'slot_decode', 'account_decode', 'contract_decode']:
        result[name] = one(img.hits(src[name]))
    check(src['slot_decode'] == src['prefix_decode'], 'one shared slot decoder')
    # The 48-byte handler is also used by IntoIter's unwind continuation.
    release = prior('slot-release', lambda r: 'release_error' in r['symbol'])
    result['release_error'] = one(img.hits(release))
    check(result['release_error'] in direct_refs(img, symbols['row_release_user']).values(),
          'independent release caller')

    # The three typed delete callers reuse a Vec concatenator. The one
    # reserve call shared with the slice concatenator eliminates two aliases.
    shared = set.intersection(*(set(direct_refs(img, va).values())
                                for name, va in symbols.items() if name.startswith('delete_')))
    linked = set().union(*(set(direct_refs(img, va).values())
                           for va in shared if va in img.by_size[406]))
    linked.intersection_update(img.by_size[142])
    candidates = img.hits(src['concat'])
    check(len(candidates) == 3, 'concat alternatives')
    result['concat'] = one(a for a in candidates if linked.intersection(direct_refs(img,a).values()))
    detail['concat_candidates'] = list(map(hex, candidates))
    detail['reserve'] = hex(one(linked.intersection(direct_refs(img, result['concat']).values())))

    # The code row destructor must release the same Arc<Bytecode> as the row scan.
    child = img.got_for(symbols['arc_release'])
    candidates = img.hits(src['code_drop'])
    check(len(candidates) == 12, 'code destructor alternatives')
    result['code_drop'] = one(v for v in candidates if any(
        i.mnemonic == 'mov' and 'rip' in i.op_str and resolve(i)==child for i in img.code(v)))
    detail['arc_slot'] = hex(child)
    detail['code_drop_candidates'] = list(map(hex, candidates))

    # The single-build Vec drop is 241 bytes, with its element loop inlined.
    # Use the independent 94-byte wrapper and the 164-byte row-loop probe.
    wrapper = prior('slot-vector-release', lambda r:r['build']=='both', wrappers=True)
    loop = prior('slot-vector-release', lambda r:r['end'] - r['start']==164)
    loops = img.hits(loop)
    outer = search_helper(img, wrapper, '4drop17h')
    valid = [v for v, to in outer.items() if to in loops]
    detail['row_drop'] = dict(wrapper_candidates=len(outer), loop_candidates=list(map(hex,loops)),
                              same_build=len(body(src['row_drop'])))
    check(len(valid)==2, 'row wrapper alternatives')
    iters = img.hits(src['iterator'])
    check(len(iters)==5, 'iterator alternatives')
    incoming = img.incoming(valid + iters)
    detail['other_direct_users'] = {hex(v):refs for v, refs in incoming.items()}
    # Additional discriminator independent of caller operands. The iterator
    # and row vector are owned by the same CGU and there is only one pair
    # of adjacent matching iterator/vector destructors in the whole index.
    adjacent = one((i, v) for i in iters for v in valid
                   if (i + len(body(src['iterator'])) + 15) & -16 == v)
    detail['adjacent'] = list(map(hex, adjacent))
    result['row_drop'] = one(v for v in valid if not incoming[v])
    result['iterator'] = one(v for v in iters if not incoming[v])
    check(adjacent == (result['iterator'], result['row_drop']), 'cleanup assignment')
    return result, detail


def dispatchers(img, src):
    results, details = {}, {}
    for lane in TABLES:
        driver = src[lane + '_extend']
        bridges = search_helper(img, driver, 'bridge_producer_consumer6helper')
        bridge = prior('checkpoint-rayon', lambda r:r['role']==lane + ' bridge')
        reads = search_helper(img, bridge, '12consume_iter')
        row = prior('checkpoint-consumers', lambda r:r['lane']==lane)
        encoders = search_helper(img, row, '6encode17h')
        driver_va = one(a for a,b in bridges.items() if b in reads and reads[b] in encoders)
        work = bridges[driver_va]
        consumer = reads[work]
        encoder = encoders[consumer]
        check(len(body(driver)) == 769 and len(body(bridge)) == 790 and
              len(body(row)) in (656,688), 'dispatcher chain extents')
        results[lane] = driver_va
        details[lane] = dict(candidates=list(map(hex, bridges)),
                             chain=list(map(hex,[driver_va, work, consumer, encoder])),
                             row_bytes=STRIDES[lane])
    check(len(set(results.values())) == 3, 'dispatcher roles')
    return results, details


def bindings(img, captured, registry):
    src = captured['functions']
    check(len({r['unit'] for r in src.values() if 'fde' in r}) == 1, 'single CGU')
    calls = scans(img, src)
    native = witnesses(img, registry)
    growth_slots = growth(img, native)
    loc, opts, iterator = iterators(img, src, captured['location'])
    helpers_by_name, children = helpers(img, src, native)
    drivers, rayon = dispatchers(img, src)
    names = {src[k]['symbol']: v for k, v in helpers_by_name.items() if k in src}
    names[src['options']['symbol']] = opts
    names['iterator_location'] = loc
    names['_Unwind_Resume'] = img.plt['_Unwind_Resume']
    aliases = {}
    for lane in STRIDES:
        for off, raw, typ, add in src[lane]['fields']:
            name = raw.removeprefix('.text.')
            if typ == 9:
                if '8grow_one17h' in name:
                    check(name not in aliases, 'separate growth specializations')
                    aliases[name] = growth_slots[lane]
                    names[name] = growth_slots[lane]
                elif '9drop_slow17h' in name:
                    check(lane == 'contract' and 'Arc$LT$' in name, 'code handle')
                    names[name] = img.got_for(native['arc_release'])
                elif name in ('memcpy', 'bcmp'):
                    names[name] = img.got_for(name)
                else:
                    names[name] = img.got_for(native[name])
            elif '13release_error17h' in name:
                names[name] = helpers_by_name['release_error']
    for lane in TABLES:
        names[src[lane+'_extend']['symbol']] = drivers[lane]
    check(len(aliases)==4, 'growth coverage')
    trace = dict(iterators=iterator, helpers=children, rayon=rayon,
                 first_use_slots={k:hex(v) for k,v in growth_slots.items()},
                 references={k:hex(v) for k,v in sorted(names.items())})
    return calls, drivers, names, native['rust_eh_personality'], trace


def predict_unwind(img, src, personality):
    # The three folds have identical unwind payloads once the local CIE
    # backreference is removed. No table assignment is needed for placement.
    keys = [*CALLERS] + [t+'_fold' for t in TABLES]
    records = [src[k] for k in keys]
    check(len({(r['fde'][16:],r['lsda']) for r in records[-3:]})==1, 'fold unwind class')
    frames = [img.starts[a] for a in img.group + [HI]]
    after = img.at(frames[-1], 21, '.eh_frame')
    check(after[16] == 4, 'next LSDA pointer')
    cie = frames[-1] + 4 - i32(after, 4)
    prev = img.starts[img.order[img.order.index(LO)-1]]
    check(prev+4-i32(img.at(prev+4,4,'.eh_frame'))==cie, 'common adjacent CIE')
    lsda = b''.join(bytes.fromhex(r['lsda']) for r in records)
    ls = frames[-1] + 17 + i32(after, 17) - len(lsda)
    pc = ls
    blocks = []
    for start, pos, following, r in zip(img.group, frames, frames[1:], records):
        f = bytearray.fromhex(r['fde'])
        check(len(f)==following-pos and len(f)==i32(f)+4 and i32(f,12)==len(body(r)), 'CFI length')
        check(f[8:12] == f[17:21] == bytes(4), 'FDE object relocations')
        f[4:8] = signed(pos+4-cie)
        f[8:12] = signed(start-pos-8)
        f[17:21] = signed(pc-pos-17)
        pc += len(bytes.fromhex(r['lsda']))
        blocks.append(bytes(f))
    common = bytearray.fromhex(one(set(r['cie'] for r in records)))
    check(common[19:23] == bytes(4), 'personality reference')
    slot = one(a for a,v in img.dyn.items() if v == personality)
    common[19:23] = signed(slot-cie-19)
    return dict(cie=(cie, bytes(common)), fde=(frames[0], b''.join(blocks)), lsda=(ls, lsda))


def link(va, ref, names, role_specific):
    buf = bytearray(body(ref))
    fixed_parts(ref)
    ends = {i.address+i.size-4:i for i in decode(buf, 0)}
    fields = []
    for off, label, typ, add in ref['fields']:
        ins = ends[off]
        name = label.removeprefix('.text.')
        check((typ==4 and ins.bytes[0]==232) or
              (typ in (2,9) and 'rip' in ins.op_str), 'not a whole RELA operand')
        # All other references have independently fixed roles. Only these
        # two source symbols can distinguish the permutation of the folds.
        crossing = '5apply17h' in name or '10par_extend17h' in name
        if not crossing or role_specific:
            destination = names[name]
            buf[off:off+4] = signed(destination+add-va-off)
        fields.append(dict(offset=off, width=4, symbol=label, type=typ, addend=add,
                           destination=hex(names[name]) if not crossing or role_specific else None,
                           cross_check=crossing))
    return bytes(buf), fields


def predict_group(img, src, starts, names):
    # This stage cannot read any of the seven code bodies. The fold source
    # chosen below is arbitrary since only common fields are placed.
    check(len({body(src[t+'_fold']) for t in TABLES})==1, 'common fold')
    expected = {}
    for key, va in starts.items():
        expected[va] = link(va, src[key], names, False)
    for va in img.group[4:]:
        variants = [link(va, src[t+'_fold'], names, False) for t in TABLES]
        check(len(set(x[0] for x in variants))==1, 'assignment-dependent bytes')
        expected[va] = variants[0]
    return expected


def unresolved(fields):
    return [f['offset'] for f in fields if f['cross_check']]


def from_scans(starts, expected, scans_only):
    # Each full batch and each tail must call the same compiler specialization.
    result = {}
    for t in TABLES:
        va = starts[t]
        sites = unresolved(expected[va][1])
        check(len(sites)==2, 'two fold sites per scanner')
        result[t] = one(set(target_at(scans_only[va], va, off) for off in sites))
    check(len(set(result.values()))==3, 'fold calls must be a bijection')
    return result


def from_folds(drivers, expected, folds_only):
    # Determine the table through the external Rayon chain, independently
    # of the scanner bytes. The input contains only the three fold bodies.
    reverse = {v:k for k,v in drivers.items()}
    role = {}
    for va, data in folds_only.items():
        off = one(unresolved(expected[va][1]))
        role[reverse[target_at(data, va, off)]] = va
    check(len(role)==3, 'dispatch calls must be a bijection')
    return role


def controls(data, want):
    check(data==want and data[:-1]!=want and data[1:]!=want[:-1], 'extent/entry shift')
    for i, b in enumerate(data):
        if data[:i]+bytes([b^1])+data[i+1:] == want:
            raise ValueError('undetected byte flip')
    return len(data)


def layouts(img, src, starts, names):
    """Enumerate the six physically distinct layouts before opening any held-out bytes."""
    images = {}
    for addresses in itertools.permutations(img.group[4:]):
        roles = dict(zip(TABLES, addresses))
        resolved = dict(names)
        by_address = {va:k for k,va in starts.items()}
        for lane, va in roles.items():
            fold = lane+'_fold'
            resolved[src[fold]['symbol']] = va
            by_address[va] = fold
        candidate = {va:link(va,src[by_address[va]],resolved,True) for va in img.group}
        images[addresses] = candidate
    check(len(images)==6 and len({sha(flat(row)) for row in images.values()})==6,
          'six distinct source layouts')
    return images


def flat(image):
    return b''.join(image[a][0] for a in sorted(image))


def distance(a, b):
    check(len(a)==len(b), 'comparison extent')
    return sum(x!=y for x,y in zip(a,b))


def compiler_controls(src, alternate):
    """The retained-wrapper variant is identical except at the checkpoint rejection site."""
    results = {}
    for name in CALLERS:
        before, after = body(alternate[name]), body(src[name])
        row = dict(control_size=len(before), joined_size=len(after),
                   control_sha256=sha(before), joined_sha256=sha(after))
        if len(before)==len(after):
            row['differing_byte_offsets'] = [i for i,(x,y) in enumerate(zip(before,after)) if x!=y]
        check((before==after) == (name=='prefix'), 'unexpected direct-drop control')
        results[name] = row
    for name, obj in src.items():
        if 'fde' not in obj:
            continue
        if name=='prefix':
            ref = prior('slot-scan-match',lambda r:True)
        elif name.endswith('_fold'):
            ref = prior('checkpoint-folds',lambda r:r['lane']==name[:-5])
        else:
            ref = prior('checkpoint-scans',lambda r:r['lane']==name)
        check(body(ref)==body(obj) and fixed_parts(ref)==fixed_parts(obj),
              'previous unlinked bytes and fields ' + name)
    return results


def call_ledger(elf, metrics):
    sec=elf.get_section_by_name('.text')
    base, data=sec['sh_addr'], sec.data()
    lines = ['role\tsite_va\traw_instruction\tassembly\tfield_offset\tlinked_to\tclass']
    for row in metrics['records']:
        a, b = row['start'], row['end']
        code = decode(data[a-base:b-base],a)
        ends = {ins.address+ins.size-a-4:ins for ins in code}
        for f in row['fields']:
            i = ends[f['offset']]
            check(resolve(i) == int(f['destination'],16), 'instruction operand')
            tag = 'cross' if f['cross_check'] else 'external'
            lines.append(f"{row['role']}\t{i.address:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}"
                         f"\t{f['offset']:#x}\t{f['destination']}\t{tag}")
    return ('\n'.join(lines)+'\n').encode()


def compare(elf, img, context, src, group, frames, permutations, control):
    # Verification only. None of the data read in this function is passed
    # back to bindings(), predict_group() or predict_unwind().
    starts, drivers, names, _, trace = context
    foreign = {}
    for key,(va,b) in frames.items():
        sec = elf.get_section_by_name('.gcc_except_table' if key=='lsda' else '.eh_frame')
        off = va - sec['sh_addr']
        target = sec.data()[off:off+len(b)]
        controls(b,target)
        foreign[key] = dict(va=hex(va), size=len(b), sha256=sha(b))
    ranges = elf.get_section_by_name('.text')
    data = ranges.data()
    original = {v:data[v-ranges['sh_addr']:v-ranges['sh_addr']+len(pred)]
                for v,(pred,_) in group.items()}
    for v,(pred,fields) in group.items():
        deferred = {i for k in unresolved(fields) for i in range(k,k+4)}
        check(all(j in deferred or pred[j]==orig for j,orig in enumerate(original[v])),
              'group prediction ' + hex(v))
    target = b''.join(original[va] for va in img.group)
    trials = [{'slot_account_contract':list(map(hex, order)),
               'sha256':sha(flat(candidate)),
               'different_bytes':distance(flat(candidate),target)}
              for order,candidate in permutations.items()]
    winner = one(order for order, candidate in permutations.items() if flat(candidate)==target)
    separation = min(distance(flat(a),flat(b)) for a,b in itertools.combinations(permutations.values(),2))
    check(separation > 4, 'single operand change must fail every competing layout')
    a = from_scans(starts,group,{v:original[v] for v in starts.values()})
    b = from_folds(drivers,group,{v:original[v] for v in img.group[4:]})
    check(a==b==dict(zip(TABLES,winner)), 'scan and fold assignments disagree')
    linked_names = dict(names)
    for t in TABLES:
        linked_names[src[t + '_fold']['symbol']] = b[t]
    mapping = dict(starts)
    mapping.update({t+'_fold':a[t] for t in TABLES})

    rows, common, placed, raw = [], bytearray(), bytearray(), bytearray()
    for role,va in sorted(mapping.items(), key=lambda t:t[1]):
        obj = src[role]
        pred,fields = link(va, obj, linked_names, True)
        got = original[va]
        n = controls(pred, got)
        for f in fields:
            k = f['offset']
            check(pred[:k]+signed(i32(pred,k)+1)+pred[k+4:] != got, 'field shift')
        fixed = group[va][0]
        rows.append(dict(role=role,start=va,end=va+n,source_offset=len(placed),
                         raw_equal=sum(x==y for x,y in zip(body(obj),got)),
                         group_equal=sum(x==y for x,y in zip(fixed,got)),
                         group_fields=len(fields)-len(unresolved(fields)),
                         cross_offsets=unresolved(fields),
                         relocations=[{k:f[k] for k in ('offset','width','type','addend','symbol')}
                                      for f in fields if f['cross_check']],source_sha256=sha(body(obj)),
                         source_body_sha256=sha(fixed),target_body_sha256=sha(pred),fields=fields))
        common.extend(fixed)
        placed.extend(pred)
        raw.extend(body(obj))
    # Five role permutations must fail. This never selects a layout.
    wrong = 0
    for order in itertools.permutations(a.values()):
        if list(order)==list(a.values()):
            continue
        permuted = dict(zip(TABLES, order))
        check(any(link(va,src[t+'_fold'],names,True)[0] != original[va]
                  for t,va in permuted.items()), 'false dispatcher assignment')
        wrong += 1
    nfields = sum(len(r['fields']) for r in rows)
    outside = sum(r['group_fields'] for r in rows)
    check((len(raw),nfields,outside,wrong)==(8452,161,152,5), 'comparison denominator')
    check(placed==flat(permutations[winner]), 'held-out and candidate placements')
    details = dict(layouts=trials, minimum_separation=separation, control=control)
    metrics = dict(target_sha256=SHA, records=rows, witnesses=trace, unwind=foreign,
                   controls=details,
                   group_fields=outside, fields=nfields, permutations_rejected=wrong,
                   raw_equal=sum(r['raw_equal'] for r in rows),
                   group_equal=sum(r['group_equal'] for r in rows),
                   per_body_equal=len(placed), independent_fold_order=False)
    return {'calls.tsv':call_ledger(elf,metrics), 'raw.bin':bytes(raw), 'group.bin':bytes(common), 'placed.bin':bytes(placed),
            'unwind.bin':b''.join(b for _,b in frames.values()),
            'comparison.json':(json.dumps(metrics,indent=2,sort_keys=True)+'\n').encode()},metrics


def falsify(img, src, context, slots, location):
    """Exercise solver failures on disjoint inputs before comparing held-out code."""
    native = slots
    _, _, names, personality, _ = context
    passed = []

    def reject(key, thunk):
        try:
            thunk()
        except (ValueError, KeyError):
            passed.append(key)
            return
        raise AssertionError('unrejected ' + key)

    def without(addr, thunk):
        absent = img.dyn.pop(addr)
        try:
            return thunk()
        finally:
            img.dyn[addr] = absent

    for k, addr in growth(img, native).items():
        reject('growth-' + k, lambda: without(addr, lambda: growth(img, native)))
    reject('missing-location', lambda: without(names['iterator_location'],
          lambda: iterators(img, src, location)))
    reject('missing-personality', lambda: without(
          one(address for address, v in img.dyn.items() if v == personality),
          lambda: predict_unwind(img,src,personality)))
    for key in ('rocksdb_create_iterator', 'rocksdb_iter_next', '_rjem_sdallocx'):
        reject('missing-' + key, lambda: without(names[key],lambda:img.got_for(native[key])))
    for va in img.group:
        reject('hidden-body-' + hex(va), lambda:img.at(va,1))
        reject('hidden-FDE-' + hex(va), lambda:img.at(img.starts[va],1,'.eh_frame'))
    return passed


def main(args):
    captured = json.loads(args.source.read_text(encoding="utf-8"))
    src = captured['functions']
    check(sha(TARGET.read_bytes()) == SHA, 'node identity')
    print('node115', SHA, 'capstone', capstone.__version__, 'pyelftools', elftools.__version__)
    with TARGET.open('rb') as file:
        elf = ELFFile(file)
        img = Outside(elf)
        binds = bindings(img, captured, args.registry)
        failed = falsify(img, src, binds, witnesses(img, False), captured['location'])
        print('Rejected disjoint-input and hidden-read controls', len(failed))
        predictions = predict_group(img,src,binds[0],binds[2])
        frames = predict_unwind(img,src,binds[3])
        variants = layouts(img,src,binds[0],binds[2])
        control = compiler_controls(src,json.loads(args.control.read_text(encoding="utf-8"))['functions'])
        outputs, metrics = compare(elf,img,binds,src,predictions,frames,variants,control)
    print('All seven prior unlinked bodies and field ranges agree in one codegen unit.')
    print('Direct-drop control lengths', {k:v['control_size'] for k,v in control.items()})
    print('Six layouts, mismatching bytes', [r['different_bytes'] for r in metrics['controls']['layouts']])
    print('Minimum pairwise byte distance', metrics['controls']['minimum_separation'])
    for r in metrics['records']:
        print(f"{r['start']:#x}..{r['end']:#x}", r['role'], 'size', r['end']-r['start'],
              'raw',r['raw_equal'],'group',r['group_equal'],'fields',r['group_fields'],
              '/',len(r['fields']),'cross offsets',','.join(map(hex,r['cross_offsets'])) or '-')
    for k,v in metrics['unwind'].items():
        print(k,v['va'],v['size'],v['sha256'])
    print('8452 code bytes. Raw',metrics['raw_equal'],'group',metrics['group_equal'],
          'per body',metrics['per_body_equal'])
    print('Rejected 8452 code and',len(outputs['unwind.bin']),'unwind flips, 161 field shifts,',
          metrics['permutations_rejected'],'wrong assignments')
    for filename,data in outputs.items():
        if args.write:
            (args.write/filename).write_bytes(data)
        else:
            check((HERE/filename).read_bytes() == data, 'stale file ' + filename)
        print(filename,len(data),sha(data))


if __name__=='__main__':
    ap=argparse.ArgumentParser()
    ap.add_argument('--source',type=Path,default=HERE/'object.json')
    ap.add_argument('--control',type=Path,default=HERE/'control.json')
    ap.add_argument('--registry',action='store_true')
    ap.add_argument('--write',type=Path)
    main(ap.parse_args())
