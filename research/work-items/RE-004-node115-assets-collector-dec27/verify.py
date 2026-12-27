#!/usr/bin/env python3
"""RE-004 #3908. Predict the all-assets collector's link fields offline. MIT."""
import argparse
import bisect
import hashlib
import io
import json
import platform
import re
import struct
from collections import defaultdict
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
START, END = 0x23446c0, 0x2344d70
NODE = 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
INPUTS = '3722631cf4b761c9b6fefc414a2aa23de5dc6cb5c46d85501c2d5eaea6c23e95'
PDI = (0x22b3160, 0x234b760, 0x236a120)
ORACLE, TOTAL = 0x2357a10, 0x234b000
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def dest(body, base, off):
    return base + off + 4 + struct.unpack_from('<i', body, off)[0]


def load(root):
    registry = json.loads((root / 'research/byte-windows.json').read_bytes())
    check(registry['targets']['node115'] == dict(path=NODE, sha256=SHA), 'registry target')
    shard = 'research/byte-windows/api7-collectors-match-1226.json'
    check(shard in registry['shards'], 'registry shard')
    window, = [w for w in json.loads((root/shard).read_bytes())['windows'] if w['start'] == START]
    while window['source']['path'].split('/')[-2:] != ['RE-004-node115-universe-assets', 'bodies.bin']:
        window = window['prior_candidate']
    check(window['end'] == END and window['id'] == 'node115-i3908-universe-assets-23446c0'
          and window['source']['offset'] == 0 and window['source']['length'] == END-START
          and window['relocations']['pointer'] == ['records', 0, 'relocations'], 'registry source')
    files = {}

    def get(name, filename):
        path = 'research/work-items/' + name + '/' + filename
        b = (root / path).read_bytes()
        files[path] = sha(b)
        return b

    sources, peer_hashes = {}, {}
    groups = [('universe-assets', (START,)), ('pdi-collectors', PDI),
              ('oracle-price-rows', (ORACLE,)), ('token-total-rows', (TOTAL,))]
    for suffix, starts in groups:
        name = 'RE-004-node115-' + suffix
        doc = json.loads(get(name, 'census.json'))
        data = get(name, 'bodies.bin')
        check(doc['node_sha256'] == SHA, name)
        if suffix == 'universe-assets':
            check(sha(data) == window['source']['body_sha256'], 'registry body hash')
            for filename, digest in doc['inputs'].items():
                check(sha((root / 'research/work-items' / name / 'harness' / filename).read_bytes())
                      == digest, 'Rust input')
        for va, r in zip(starts, doc['records'][:len(starts)], strict=True):
            pos = r['source_offset']
            raw = data[pos:pos + r['end'] - va]
            check(va == r['start'] and sha(raw) == r['source_body_sha256'], 'source extent/hash')
            if va != START:
                peer_hashes[va] = r['target_body_sha256']
            # Project only object RELA metadata. No linked operand, check text or comparison.
            fields = {}
            for i, f in enumerate(r['relocations']):
                off = f['offset']
                symbol = r['symbols'][i] if va in PDI else f['symbol']
                check(f['width'] == 4 and f['addend'] == -4 and f['kind'] in (2, 4, 9)
                      and off >= max(fields, default=-4) + 4 and raw[off:off+4] == bytes(4), 'RELA')
                fields[off] = (f['kind'], symbol)
            sources[va] = raw, fields
    name = 'RE-002-node115-sort-reverse-link'
    proof = json.loads(get(name, 'linked-comparison.json'))
    linked = get(name, 'linked-code.bin')
    check(proof['target_sha256'] == SHA and sha(linked) == proof['linked_sha256'], 'reserve archive')
    check(sha(''.join(files.values()).encode()) == INPUTS, 'changed inputs')
    raw, fields = sources[START]
    check(len(raw) == END-START and len(fields) == 14, 'original object')
    return sources, peer_hashes, proof, linked, files


class Withheld(io.BytesIO):
    """Deny ELF reads that would touch even one byte of the collector."""
    offset = 0x23436c0

    def read(self, n=-1):
        p = self.tell()
        check(p >= self.offset + END-START or (n >= 0 and p+n <= self.offset), 'held-out ELF bytes')
        return super().read(n)


class Image:
    """Only metadata and disjoint VA ranges are available to the predictor."""
    def __init__(self, data):
        self.elf = ELFFile(Withheld(data))
        check(list(self.elf.address_offsets(START, END-START)) == [Withheld.offset], 'file extent')
        check(self.elf['e_machine'] == 'EM_X86_64' and self.elf.elfclass == 64
              and self.elf.little_endian, 'ELF')
        self.sec = {s.name: s for s in self.elf.iter_sections()}
        self.loads = [(s['p_vaddr'], s['p_vaddr']+s['p_filesz'], s['p_offset'])
                      for s in self.elf.iter_segments('PT_LOAD')]
        hdr = self.sec['.eh_frame_hdr']
        base, h = hdr['sh_addr'], hdr.data()
        check(h[:4] == bytes.fromhex('011b033b') and len(h) == 12+8*struct.unpack_from('<I', h, 8)[0],
              'unwind table format')
        self.frames = defaultdict(list)
        for start, f in struct.iter_unpack('<ii', h[12:]):
            self.frames[base + start].append(base + f)
        self.relative = {v: a for v, info, a in struct.iter_unpack('<QQq', self.sec['.rela.dyn'].data())
                         if info == 8}

    def inside(self, sec, va, n):
        s = self.sec[sec]
        return s['sh_addr'] <= va and va+n <= s['sh_addr'] + s['sh_size']

    def read(self, va, n):
        check(va+n <= START or va >= END, 'held-out collector')
        offset, = [p+va-a for a, z, p in self.loads if a <= va and va+n <= z]
        self.elf.stream.seek(offset)
        b = self.elf.stream.read(n)
        check(len(b) == n, 'short read')
        return b

    def size(self, va):
        f, = self.frames[va]
        length, delta, initial, n = struct.unpack('<IIiI', self.read(f, 16))
        cie = self.read(f + 4 - delta, 25)
        check(self.inside('.eh_frame', f, 4+length) and cie[4:9] == b'\0\0\0\0\1'
              and (cie[9:17] == b'zR\0\1\x78\x10\1\x1b' or
                   (cie[9:18] == b'zPLR\0\1\x78\x10\x07' and cie[23:25] == b'\x1b\x1b'))
              and f + 8 + initial == va and self.inside('.text', va, n), 'FDE ' + hex(va))
        return n


def instructions(raw):
    ins = list(MD.disasm(raw, 0))
    check(sum(i.size for i in ins) == len(raw), 'incomplete disassembly')
    return ins


GOT = {'error': '7raw_vec12handle_error', 'malloc': '_rjem_malloc', 'free': '_rjem_sdallocx',
       'mul': 'panic_const_mul_overflow', 'add': 'panic_const_add_overflow'}
LOCATION = b'l1/src/asset/pdi.rs'
RESERVE = '7reserve21do_reserve_and_handle'


def arithmetic(ins, roles, count):
    """Follow raw-object overflow branches to the Location LEA and typed call."""
    pos = {i.address: n for n, i in enumerate(ins)}
    sites, paths = set(), []
    for idx, mul in enumerate(ins):
        if mul.mnemonic != 'mul' or not mul.op_str.endswith(' + 0x50]'):
            continue
        check(any(i.mnemonic == 'mov' and i.op_str == 'eax, 0x2710'
                  for i in ins[idx-2:idx]), 'PDI multiplier')
        branch = ins[idx+1]
        ok = idx+2
        if branch.mnemonic == 'jno':
            ok = pos[branch.operands[0].imm]
            branch = ins[idx+2]
            check(branch.mnemonic == 'jmp', 'inverted overflow')
        else:
            check(branch.mnemonic == 'jo', 'mul overflow')
        carry = next(j for j in range(ok, ok+5) if ins[j].mnemonic == 'jb')
        check(any(i.mnemonic == 'add' for i in ins[ok:carry]), 'PDI index addition')
        for edge, op in [(branch, 'mul'), (ins[carry], 'add')]:
            lea, call = ins[pos[edge.operands[0].imm]:][:2]
            check(lea.mnemonic == 'lea' and lea.op_str == 'rdi, [rip]'
                  and roles[lea.address+3] == 'location' and roles[call.address+2] == op, 'panic pair')
            sites.add(lea.address+3)
        paths.append(hex(mul.address))
    check(len(paths) == count and sites == {o for o, role in roles.items() if role == 'location'},
          'PDI site coverage')
    return paths


def peers(image, sources, peer_hashes):
    raw, fields = sources[START]
    exact = {}
    for role, suffix in GOT.items():
        symbol, = {s for k, s in fields.values() if k == 9 and s.endswith(suffix)}
        exact[symbol] = role
    exact['_Unwind_Resume'] = 'resume'
    reserve, = [s.removeprefix('unlikely.') for k, s in fields.values() if k == 4 and RESERVE in s]
    refs, paths = defaultdict(list), {}
    for va, (obj, relas) in sources.items():
        check(image.size(va) == len(obj), 'extent')
        ins = instructions(obj)
        by_end = {i.address + i.size - 4: n for n, i in enumerate(ins)}
        roles = {}
        for off, (kind, sym) in relas.items():
            n = by_end[off]
            i = ins[n]
            if kind == 4:
                check(i.bytes[0] == 0xe8 and i.imm_offset == off-i.address, 'PLT32')
            else:
                check(i.disp_offset == off-i.address and '[rip]' in i.op_str and
                      (kind != 9 or i.bytes[:2] == b'\xff\x15'), 'RIP operand')
            if kind == 2 and va != TOTAL:
                role = 'location'
            elif RESERVE in sym:
                check(kind == 4 and (sym.removeprefix('unlikely.').split('.llvm.')[0] == reserve
                      or (va == TOTAL and 'RawVecInnerpE' + RESERVE in sym)), 'reserve symbol')
                layout = 24 if va == ORACLE else 16
                check([j.mnemonic for j in ins[n-4:n]] == ['mov', 'mov', 'lea', 'mov']
                      and ins[n-4].op_str == 'ecx, 8' and ins[n-3].op_str == f'r8d, {layout:#x}'
                      and ins[n-2].op_str.startswith('rdi, [rsp') and ins[n-1].op_str.startswith('rsi, '),
                      'reserve argument layout')
                role = 'reserve'
            elif sym in exact:
                role = exact[sym]
                check(kind == (4 if role == 'resume' else 9), 'symbol kind')
            else:
                continue
            roles[off] = role
        if va != TOTAL:
            check(len({relas[o][1] for o in roles if roles[o] == 'location'}) == 1, 'one Location symbol')
            paths[hex(va)] = arithmetic(ins, roles, 5 if va == START else 2 if va == ORACLE else 1)
        if va == START:
            check(roles.keys() == fields.keys(), 'unbound object field')
            wanted = roles
            continue
        # Hash the full disjoint peer, then verify the instruction carrying each field.
        body = image.read(va, len(obj))
        check(sha(body) == peer_hashes[va], 'peer hash')
        for off, role in roles.items():
            a = ins[by_end[off]].address
            check(obj[a:off] == body[a:off], 'peer instruction ' + hex(va+a))
            refs[role].append((va, off, dest(body, va, off)))
    return wanted, refs, paths


def consensus(refs):
    chosen = {}
    for role, rows in refs.items():
        required = {ORACLE, TOTAL} if role == 'reserve' else {*PDI, ORACLE}
        check(required <= {va for va, _, _ in rows} and len({d for _, _, d in rows}) == 1,
              'missing or conflicting peers ' + role)
        chosen[role] = rows[0][2]
    return chosen


def corroborate(image, chosen, proof, archive):
    # Independent alloc comparison contains multiple copies of the same helper.
    reserves = set()
    for r in proof['records']:
        if RESERVE in r['source_symbol']:
            addr = int(r['id'].rsplit('-', 1)[1], 16)
            b = archive[r['offset']:r['offset']+r['length']]
            check(image.size(addr) == len(b) == 142 and sha(b) == r['sha256']
                  and image.read(addr, len(b)) == b, 'linked reserve')
            reserves.add(addr)
    check(len(reserves) == 34 and chosen['reserve'] in reserves, 'reserve membership')
    locations = set()
    for addr, ptr in image.relative.items():
        if (image.inside('.data.rel.ro', addr, 24) and image.inside('.rodata', ptr, len(LOCATION))
                and image.read(addr+8, 16) == struct.pack('<QII', len(LOCATION), 32, 14)
                and image.read(ptr, len(LOCATION)) == LOCATION):
            locations.add(addr)
    check(len(locations) == 10 and chosen['location'] in locations, 'Location')
    slots, entries = {chosen[k] for k in GOT}, {}
    for role, symbol in GOT.items():
        slot = chosen[role]
        entry = image.relative[slot]
        check(image.inside('.got', slot, 8) and slot % 8 == 0 and image.size(entry) > 0
              and list(image.relative.values()).count(entry) == 1, 'RELATIVE slot')
        entries[role] = entry
        if role in ('mul', 'add'):
            op = 'multiply' if role == 'mul' else 'add'
            msg = f'attempt to {op} with overflow'.encode()
            b = image.read(entry, image.size(entry))
            check(b[7:10] == b'\x48\x8d\x3d' and image.read(dest(b, entry, 10), len(msg)) == msg,
                  'panic text')
        else:
            binding, = [v for s, v in proof['fixed_bindings'].items() if s.endswith(symbol)]
            check(binding == slot and (role == 'error' or proof['allocator_helpers'][symbol] == entry),
                  'allocator binding')
    check(len(slots) == len(GOT), 'slot alias')
    plt, dyn = image.sec['.plt'], image.sec['.dynsym']
    imports = {}
    for idx, r in enumerate(image.sec['.rela.plt'].iter_relocations(), 1):
        addr = plt['sh_addr'] + 16*idx
        stub = image.read(addr, 16)
        check(r['r_info_type'] == 7 and stub[:2] == b'\xff\x25'
              and dest(stub, addr, 2) == r['r_offset'], 'JUMP_SLOT')
        imports[addr] = dyn.get_symbol(r['r_info_sym']).name
    resume, = [a for a, name in imports.items() if name == '_Unwind_Resume']
    check(resume == chosen['resume'] == proof['fixed_bindings']['_Unwind_Resume'], 'resume')
    pools = dict.fromkeys(GOT, slots)
    pools.update(location=locations, reserve=reserves, resume=set(imports))
    return entries, pools


def encode(off, address):
    return struct.pack('<i', address - 4 - (START+off))


def select_location(image, locations, chosen):
    """Predict a copy of the PDI Location, independently of the subject operands."""
    text = image.sec['.text']
    lo = text['sh_addr']
    frames = sorted(image.frames)
    uses, sites = defaultdict(list), defaultdict(set)
    # Enumerate the same adjacent RDI Location / indirect panic call in disjoint code.
    for begin, end in ((lo, START), (END, lo + text['sh_size'])):
        for m in re.finditer(rb'\x48\x8d\x3d....\xff\x15....', image.read(begin, end-begin), re.S):
            va = begin + m.start()
            loc, slot = dest(m[0], va, 3), dest(m[0], va, 9)
            if loc not in locations:
                continue
            f = frames[bisect.bisect_right(frames, va)-1]
            check(f+image.size(f) >= va+13 and slot in (chosen['mul'], chosen['add']), 'PDI xref')
            sites[f].update((va, va+7))
            uses[loc].append((va, slot))
    for f, expected in sites.items():
        ins = MD.disasm_lite(image.read(f, image.size(f)), f)
        check(expected <= {a for a, _, op, _ in ins if op in ('lea', 'call')}, 'off-instruction xref')
    for rows in uses.values():
        check(sum(s == chosen['mul'] for _, s in rows)*2 == len(rows), 'unpaired PDI xrefs')
    residual, = locations - uses.keys()
    # Independent tie-break check from the save_l4_snapshots callers' data neighborhood.
    path = b'info_server/src/save_l4_snapshots.rs'
    calls, anchors = [], set()
    for f in (0x22b6490, 0x22b6cd0, 0x22b7510, 0x22b7d50):
        ins = instructions(image.read(f, image.size(f)))
        call, = [i for i in ins if i.bytes[0] == 0xe8 and f+i.operands[0].imm == START]
        calls.append(hex(f+call.address))
        cols = []
        for i in ins:
            if i.mnemonic != 'lea' or '[rip' not in i.op_str:
                continue
            loc = f+i.address+i.size+i.disp
            length, line, col = struct.unpack('<QII', image.read(loc+8, 16))
            check(length == len(path) and line == 51 and image.read(image.relative[loc], length) == path,
                  'caller Location')
            anchors.add(loc)
            cols.append(col)
        check(sorted(cols) == [45, 80], 'caller anchors')
    check(len(anchors) == 2 and all(abs(a-residual) < abs(a-other)
          for a in anchors for other in locations-{residual}), 'ambiguous caller neighborhood')
    counts = {hex(k): len(uses.get(k, ())) for k in sorted(locations)}
    print(f'PDI copies {len(locations)}, disjoint references {sum(counts.values())}, '
          f'unique residual and nearest to both caller anchors {residual:#x}')
    return residual, dict(disjoint_uses=counts, calls=calls, anchors=sorted(map(hex, anchors)))


def predict(source, wanted, chosen):
    raw, fields = source
    placed = bytearray(raw)
    rows = []
    for off, (kind, symbol) in fields.items():
        role = wanted[off]
        address = chosen[role]
        value = encode(off, address)
        placed[off:off+4] = value
        check(dest(placed, START, off) == address, 'signed displacement')
        rows.append(dict(offset=off, kind=kind, symbol=symbol, width=4, addend=-4,
                         original=raw[off:off+4].hex(), assigned=value.hex(), destination=hex(address),
                         derivation=role, signed_disp32=struct.unpack('<i', value)[0]))
    return bytes(placed), rows


def compare(raw, placed, target, rows, pools, entries):
    check(len(raw) == len(placed) == len(target) == END-START, 'byte extents')
    before = [i for i, b in enumerate(raw) if b != target[i]]
    after = [i for i, b in enumerate(placed) if b != target[i]]
    print(f'raw {len(raw)-len(before)}/{len(raw)} equal, {len(before)} differences')
    print(f'placed {len(placed)-len(after)}/{len(placed)} equal, differences {after}')
    check(placed == target, 'placement mismatch')
    check(before == [r['offset']+i for r in rows for i in range(4)], 'original negative')
    rejected = 0
    for r in rows:
        o, role = r['offset'], r['derivation']
        addr = int(r['destination'], 16)
        wrong = pools[role] - {addr}
        if role in entries:
            wrong = wrong | {entries[role]}  # GOT slot vs its referent
        for alternative in wrong | {addr+4}:  # omitted -4
            bad = placed[:o] + encode(o, alternative) + placed[o+4:]
            check(bad != target, 'accepted wrong destination')
        rejected += len(wrong)
        r['checks'] = dict(decoded=hex(dest(target, START, o)), wrong_destinations_rejected=len(wrong),
                           omitted_addend_rejected=True)
        check(r['checks']['decoded'] == r['destination'], 'field decode')
    bad = bytearray(placed)
    for i in range(len(bad)):
        for bit in range(8):
            bad[i] ^= 1 << bit
            check(bad != target, 'bit flip accepted')
            bad[i] ^= 1 << bit
    print(f'rejected {rejected} wrong destinations, {len(rows)} omitted addends, {8*len(bad)} single-bit flips')
    return dict(length=len(raw), raw_sha256=sha(raw), placed_sha256=sha(placed), target_sha256=sha(target),
                raw_difference_offsets=before, placed_difference_offsets=after, wrong_destinations=rejected,
                single_bit_rejections=8*len(bad))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[3])
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--predict', action='store_true', help='stop before comparison')
    modes.add_argument('--write', action='store_true', help='regenerate records and placed body after checks')
    args = parser.parse_args()
    root = args.root.resolve()
    print(f'{HERE.name} #3908 | python {platform.python_version()} capstone {capstone.__version__} pyelftools {elftools.__version__}')
    print('python3 -B research/work-items/' + HERE.name + '/verify.py' +
          (' --root "$R"' if root != Path(__file__).resolve().parents[3] else '') +
          (' --predict' if args.predict else ' --write' if args.write else ''))
    sources, peer_hashes, proof, archive, files = load(root)
    data = (root / NODE).read_bytes()
    check(sha(data) == SHA, 'not node #115')
    print('Linux x86-64 node #115', SHA)
    image = Image(data)
    for offset in (Withheld.offset, Withheld.offset + END-START-1):
        image.elf.stream.seek(offset)
        try:
            image.elf.stream.read(1)
        except ValueError:
            continue
        raise ValueError('subject readable')
    print('prediction reads blocked at both file boundaries')
    wanted, refs, paths = peers(image, sources, peer_hashes)
    chosen = consensus(refs)
    entries, pools = corroborate(image, chosen, proof, archive)
    bindings = {}
    for role, addr in sorted(chosen.items()):
        check(addr in pools[role], 'untyped destination')
        sites = [f'{va:#x}+{off:#x}' for va, off, _ in refs[role]]
        bindings[role] = dict(destination=hex(addr), peer_fields=sites)
        if role in entries:
            bindings[role]['relative'] = hex(entries[role])
        label = 'PDI peer' if role == 'location' else role
        print(f'{label:8} {addr:#x} from {len(sites)} peer fields, pool {len(pools[role])}')
        # A conflicting observation must prevent a selection, even with a majority.
        va, off, _ = refs[role][0]
        alternate = min(pools[role] - {addr})
        try:
            consensus({**refs, role: [(va, off, alternate), *refs[role][1:]]})
        except ValueError:
            continue
        raise ValueError('peer conflict accepted')
    print(f'rejected {len(chosen)} peer conflicts')
    naive, _ = predict(sources[START], wanted, chosen)
    copy, selection = select_location(image, pools['location'], chosen)
    bindings['location'] = dict(destination=hex(copy), peer_tuple_evidence=bindings['location'],
                                path=LOCATION.decode(), line=32, column=14, **selection)
    placed, rows = predict(sources[START], wanted, {**chosen, 'location': copy})
    print(f'prediction {START:#x}..{END:#x} {len(rows)} fields sha256 {sha(placed)}')
    if args.predict:
        return
    # First read of the subject as code. No linked bytes enter predict().
    pos, = image.elf.address_offsets(START, END-START)
    target = data[pos:pos+END-START]
    failed = [i for i, b in enumerate(naive) if target[i] != b]
    print(f'rejected direct Location transfer {len(naive)-len(failed)}/{len(naive)} equal, differences {failed}')
    check(sha(naive) == 'da4794e84a6fef89a0fce93cd637a5205f47a219c84436658c3e790f6e9a93a3'
          and len(failed) == 12, 'lost direct-transfer negative')
    stats = compare(sources[START][0], placed, target, rows, pools, entries)
    stats['rejected_direct_transfer'] = dict(location=hex(chosen['location']), sha256=sha(naive),
                                             difference_offsets=failed)
    record = dict(node_sha256=SHA, start=START, end=END, file_offset=pos, inputs_sha256=files,
                  expression='LE32(destination + addend - (start + offset))', mul_offsets=paths,
                  bindings=bindings, fields=rows, comparison=stats)
    for name, b in [('records.json', (json.dumps(record, indent=1) + '\n').encode()), ('placed.bin', placed)]:
        if args.write:
            (HERE / name).write_bytes(b)
        check((HERE / name).read_bytes() == b, name + ' differs')
        print(name, sha(b))


if __name__ == '__main__':
    main()
