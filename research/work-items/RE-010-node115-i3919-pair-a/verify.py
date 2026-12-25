#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""RE-010 #3919. Place Pc's two Exchange writers from disjoint #115 witnesses."""
from functools import cache
import hashlib
import json
from pathlib import Path
import re
import struct
import sys

import capstone

P = Path(__file__).resolve().parent
R = P.parent
ROOT = R.parents[1]
W = ROOT / 'work/i3919-pair-a'
sys.path.insert(0, str(ROOT / 'tools'))
from fde_extents import parse_cie, sections

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PC = (0x3694d30, 0x3695200)
PARENT, JSON = 0x418d3e0, 0x3694ed0
OLD = R / 'RE-002-node115-pc-field-writers'
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
pins, frames, sites = {}, {}, {}


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def read(p):
    b = p.read_bytes()
    pins[str(p.relative_to(ROOT))] = sha(b)
    return b


def decode(body, va):
    ops = list(MD.disasm(body, va))
    check(sum(i.size for i in ops) == len(body), hex(va))
    return ops


image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
check(sha(image) == SHA and image[18:20] == b'\x3e\x00', 'Linux x86-64 #115')
secs = {s['name']: s for s in sections(image)}
hdr, eh = secs['.eh_frame_hdr'], secs['.eh_frame']
h = hdr['offset']
check(image[h:h+4] == bytes([1, 27, 3, 59]) and secs['.text']['flags'] & 4, 'section encodings')


def region(name, va, size):
    s = secs[name]
    i = va - s['address']
    check(0 <= i <= s['size'] - size, name)
    start = s['offset'] + i
    return image[start:start+size]


def body(va):
    # Look up the exact start, then decode its CIE and actual FDE range.
    lo, hi = 0, struct.unpack_from('<I', image, h+8)[0]
    while lo < hi:
        mid = (lo + hi) // 2
        start, field = struct.unpack_from('<ii', image, h+12+8*mid)
        if start + hdr['address'] < va:
            lo = mid + 1
        else:
            hi = mid
    start, field = struct.unpack_from('<ii', image, h+12+8*lo)
    fde = hdr['address'] + field
    length, back, delta, size = struct.unpack('<IIii', region('.eh_frame', fde, 16))
    pos = fde + 4 - back - eh['address'] + eh['offset']
    n, zero = struct.unpack_from('<II', image, pos)
    cie = parse_cie(image, pos, pos+8, pos+4+n, eh['address'], eh['offset'])
    check(zero == 0 and cie['fde_encoding'] == 27 and length >= 12 and size > 0
          and start + hdr['address'] == va == fde + 8 + delta, 'FDE ' + hex(va))
    raw = region('.text', va, size)
    frames[hex(va)] = dict(fde=hex(fde), end=hex(va+size), sha256=sha(raw))
    return raw


@cache
def calls(va):
    check(va not in PC, 'self witness')
    return {i.address: i.operands[0].imm for i in decode(body(va), va) if i.bytes[0] == 0xe8}


def witness(va, site, dest):
    check(calls(va)[site] == dest, 'outside call')
    sites[hex(site)] = [hex(va), region('.text', site, 5).hex(), hex(dest)]


def objects(run):
    # Only the primary crate's post-ThinLTO objects. Keep full symbol identity
    # through resolution, including distinct instantiations of write_uint.
    out = {}
    for path in (W / run / 'release/deps').glob('pc-*.deps_pc-*.rcgu.o'):
        data = path.read_bytes()
        ss = sections(data)
        table = {s['name']: data[s['offset']:s['offset']+s['size']] for s in ss}
        symbols = []
        for off, info, _, idx, value, size in struct.iter_unpack('<IBBHQQ', table['.symtab']):
            name = table['.strtab'][off:].split(b'\0', 1)[0].decode()
            symbols.append((name, info & 15, idx, value, size))
        for name, typ, idx, value, size in symbols:
            if typ != 2 or not idx or not any(x in name for x in ('pc_types..Pc', 'write_', 'do_reserve_and_handle')):
                continue
            sec = ss[idx]['name']
            raw = table[sec]
            check(value == 0 and size == len(raw) and ss[idx]['flags'] & 4, 'whole STT_FUNC')
            rels = []
            for off, info, add in struct.iter_unpack('<QQq', table.get('.rela'+sec, b'')):
                ref, kind, index, _, _ = symbols[info >> 32]
                if kind == 3:
                    ref = ss[index]['name']
                    if ref.startswith('.rodata.'):
                        ref = 'key:' + table[ref].decode()
                rels.append((off, info & 0xffffffff, add, ref))
            out[name] = raw, rels
    return out


def mask(fields):
    return {i for r in fields for i in range(r['offset'], r['offset']+r['width'])}


def residual(raw, native, skip):
    check(len(raw) == len(native), 'extent')
    return [i for i, (x, y) in enumerate(zip(raw, native)) if x != y and i not in skip]


def keys():
    d = json.loads(read(R / 'RE-004-i3908-p02g-order-core-pretty/windows.json'))
    w, = [x for x in d['windows'] if x['start'] == JSON]
    src = w['source']
    raw = read(ROOT / src['path'])[src['offset']:src['offset']+w['end']-JSON]
    native = body(JSON)
    rel = d['relocations'][w['relocations']['pointer'][1]]
    check(sha(raw) == src['body_sha256'] and not residual(raw, native, mask(rel)), 'JSON witness')
    ops = decode(native, JSON)
    result = {}
    for j, i in enumerate(ops):
        if i.mnemonic == 'lea' and i.op_str.startswith('rsi, [rip') and ops[j+2].op_str == 'edx, 1':
            addr = i.address + i.size + i.disp
            check(any(r['kind'] == 2 and r['offset'] == i.address+i.disp_offset-JSON for r in rel), 'key relocation')
            result['key:' + region('.rodata', addr, 1).decode()] = addr
            sites[hex(i.address)] = [hex(JSON), bytes(i.bytes).hex(), hex(addr)]
    check(list(result) == ['key:p', 'key:P', 'key:c'], 'JSON keys')
    return result


def families():
    d = json.loads(read(R / 'RE-002-node115-rmp-serializer-link/linked-comparison.json'))
    check(d['target_sha256'] == SHA and len(d['groups']) == 6, 'encoder cohorts')
    witness(0x3699a90, 0x3699def, 0x37bb4f0)
    witness(0x37bb4f0, 0x37bb637, PARENT)
    direct = list(calls(PARENT).items())
    found = {}
    for va in PC:
        j, = [j for j, (_, dest) in enumerate(direct) if dest == va]
        array, uint, child = direct[j-2:j+1]
        for site, dest in (array, uint, child):
            witness(PARENT, site, dest)
        group, = [g for g in d['groups'] if (g['writers']['array_len'], g['writers']['uint']) == (array[1], uint[1])]
        roles = group['writers']
        for example in group['examples']:
            for role, site in example['sites'].items():
                witness(example['owner'], site, roles[role])
        found[va] = roles.copy()
    # Independent corroboration for the two unequal-length write_uint instances.
    extra, = d['additional_writer']
    check(extra['address'] == found[PC[0]]['uint'] and extra['role'] == 'uint', 'borrowed uint')
    for owner, field in extra['sites']:
        witness(owner, owner+field-1, extra['address'])
    link = R / 'RE-002-node115-rmp-encode-link'
    owned = found[PC[1]]['uint']
    row, = [r for r in json.loads(read(link / 'linked-comparison.json'))['records']
            if r['id'].endswith(f'-{owned:x}') and 'write_uint' in r['symbol']]
    at = row['offset']
    check(read(link / 'linked-code.bin')[at:at+row['length']] == body(owned), 'archived uint')
    return found


def role(name):
    if name.startswith('key:'):
        return name
    if 'do_reserve_and_handle' in name:
        return 'reserve'
    return name.split('write_')[1].split('17h')[0]


def place(va, raw, rels, mapping, redirect=None):
    code = bytearray(raw)
    for off, _, add, name in rels:
        addr = redirect[1] if redirect and redirect[0] == off else mapping[role(name)]
        struct.pack_into('<i', code, off, addr + add - va - off)
    return bytes(code)


def forecast(obj):
    groups, literals = families(), keys()
    archive = json.loads(read(OLD / 'windows.json'))
    plan, helpers = {}, {}
    for va in PC:
        row, = [r for r in archive['windows'] if r['start'] == va and r['component'] == 'exchange']
        src = row['source']
        matches = [(k, *v) for k, v in obj.items() if 'pc_types..Pc' in k and len(v[0]) == src['length']]
        check(len({(b, tuple(rs)) for _, b, rs in matches}) == 1, 'different aliases')
        sym, raw, rels = sorted(matches)[0]
        prior = json.loads(read(OLD / 'census.json'))['copies'][row['relocations']['pointer'][1]]
        check(prior['start'] == va and [(r['offset'], r['kind'], r['addend'], r['width'])
              for r in prior['relocations']] == [(o, k, a, 4) for o, k, a, _ in rels], 'archived RELA')
        check(sha(raw) == src['body_sha256'] and raw == read(ROOT / src['path'])[src['offset']:src['offset']+len(raw)], 'stock body')
        dest = groups[va] | literals
        ops = {i.address+i.size-4: i for i in decode(raw, 0)}
        reserves = set()
        for off, kind, add, name in rels:
            i = ops[off]
            check(raw[off:off+4] == bytes(4) and add == -4 and
                  ((kind == 4 and i.bytes[0] == 0xe8 and i.imm_size == 4) or
                   (kind == 2 and name.startswith('key:') and i.disp_size == 4 and i.mnemonic == 'lea')), 'operand')
            if kind == 2 or role(name) not in ('array_len', 'map_len'):
                continue
            b, rs = obj[name]
            addr = dest[role(name)]
            targets = calls(addr)
            skip = {j for o, _, _, _ in rs for j in range(o, o+4)}
            check(not residual(b, body(addr), skip), 'helper ' + name)
            for o, k, a, ref in rs:
                if 'do_reserve_and_handle' in ref and k == 4 and a == -4:
                    site = addr + o - 1
                    reserves.add((ref, targets[site]))
                    witness(addr, site, targets[site])
        (reserve_sym, dest['reserve']), = reserves
        site, = [p for p, target in calls(PARENT).items() if target == dest['reserve']]
        witness(PARENT, site, dest['reserve'])
        for name in sorted({name for _, kind, _, name in rels if kind == 4}):
            addr = dest[role(name)]
            check(role(name) != 'reserve' or name == reserve_sym, 'reserve name')
            b, rs = obj[name]
            target = body(addr)
            skip = {j for o, _, _, _ in rs for j in range(o, o+4)}
            same = len(b) == len(target)
            diff = residual(b, target, skip) if same else None
            check(diff == [] or (not same and role(name) == 'uint'), 'helper comparison')
            helpers[hex(addr)] = dict(role=role(name), source_size=len(b), target_size=len(target),
                                      source_sha256=sha(b), outside_rela_differences=diff,
                                      rela_offsets=[o for o, *_ in rs])
        plan[va] = (sym, raw, rels, dest, place(va, raw, rels, dest))
    return plan, helpers


def recheck():
    for packet, file, index, expected in [
        ('RE-010-node115-bookflags-signed-entry', 'records.json', 0, []),
        ('RE-001-node115-l1-ust-row', 'windows.json', 1, [485, 517, 1034, 1523, 2244, 2552, 2744, 2788]),
    ]:
        row = json.loads(read(R / packet / file))['records'][index]
        va, pos = row['start'], row['source_offset']
        native = body(va)
        src = read(R / packet / 'bodies.bin')[pos:pos+len(native)]
        check(sha(src) == row['source_body_sha256'] and row['end'] == va+len(native), 'existing body')
        diff = residual(src, native, mask(row['relocations']))
        check(diff == expected, 'prior residual')
        print(f'{va:#x} archived raw {len(src)-len(residual(src, native, set()))}/{len(src)}, outside RELA {diff}')


def verify():
    print(P.name, SHA)
    for f in ['RE-009-node115-abci-pc-stock-rmp/MANIFEST.sha256',
              'RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs']:
        read(R / f)
    a, b = objects('a'), objects('b')
    check(a and a == b, 'clean builds disagree')
    plan, helpers = forecast(a)
    check(not set(map(hex, PC)).intersection(frames), 'measured FDE used in prediction')
    print('Both builds agree. Predictions use', len(sites), 'sites outside the two measured FDEs.')
    records = []
    for va, (sym, raw, rels, dest, placed) in plan.items():
        native = body(va)
        check(placed == native, 'full comparison ' + hex(va))
        before = residual(raw, native, set())
        skip = {i for o, *_ in rels for i in range(o, o+4)}
        check(len(skip) == 44 and not residual(raw, native, skip), 'baseline')
        other = plan[PC[1] if va == PC[0] else PC[0]][3]
        fields = []
        for off, kind, add, name in rels:
            r = role(name)
            addr = dest[r]
            if kind == 4:
                alt = 0x231e050 if r == 'reserve' else other[r]
                body(alt)
            else:
                # Same letter from a different pool, used only as a control.
                alt = dict(zip('pPc', (0x924675, 0x924676, 0x924677)))[r[-1]]
                check(region('.rodata', alt, 1) == r[-1].encode(), 'alternate key')
            for wrong in (addr+1, alt):
                check(place(va, raw, rels, dest, (off, wrong)) != native, 'redirect accepted')
            check(place(va, raw, [r for r in rels if r[0] != off], dest) != native, 'missing field')
            fields.append(dict(offset=off, kind=kind, addend=add, symbol=name, role=r,
                               destination=hex(addr), rejected=hex(alt), rel32=placed[off:off+4].hex()))
        for j in range(len(raw)):
            bad = bytearray(placed)
            bad[j] ^= 1
            check(bad != native, 'low-bit flip accepted')
        check(placed[1:] != native and placed[:-1] != native, 'truncation accepted')
        print(f'{va:#x} raw {len(raw)-len(before)}/{len(raw)}, fixed {len(raw)-len(skip)}, '
              f'placed {len(placed)}/{len(native)}, {len(rels)} RELAs, no masks')
        records.append(dict(start=hex(va), symbol=sym, unplaced=raw.hex(), placed=placed.hex(),
                            unplaced_sha256=sha(raw), placed_sha256=sha(placed), initial_differences=before,
                            fields=fields, final_differences=[], length=len(raw)))
    recheck()
    for va, r in helpers.items():
        print(va, r['role'], r['source_size'], r['target_size'],
              'unequal extents' if r['outside_rela_differences'] is None else 'equal outside RELA')
    print('Rejected 22 shifts, 22 alternative referents, 22 omissions, 1083 low-bit flips and 4 truncations.')
    return dict(target_sha256=SHA, inputs=pins, fdes=frames, witnesses=sites, helpers=helpers,
                writers=records, raw_equal_before=0, placed_equal=2, masked_only=0, unmatched=0,
                controls_rejected=dict(shifts=22, alternative=22, omissions=22, flips=1083, truncations=4))


if __name__ == '__main__':
    result = json.dumps(verify(), indent=1, sort_keys=True) + '\n'
    # Rust crate disambiguators can depend on the checkout path.
    result = re.sub(r'17h[0-9a-f]{16}E', '17h<hash>E', result)
    if sys.argv[1:] == ['--emit']:
        (W / 'records.json').write_text(result)
    else:
        check(not sys.argv[1:] and result == (P / 'records.json').read_text(), 'records differ')
    print('records.json', sha(result.encode()))
