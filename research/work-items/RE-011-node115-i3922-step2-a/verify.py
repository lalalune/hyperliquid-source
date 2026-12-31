"""RE-011 #3922. Place compiler operands independently, then compare to node 115."""
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import json
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = 'b796ac147b2f6bf74a207912dc972869861e0ea7'
W = json.loads((HERE / 'witnesses.json').read_text())
SELECT, READ, DROP, TASK, READER = 0x2a0bf50, 0x2a191e0, 0x29e6c90, 0x29ec2f0, 0x29f5570
KEYS = {SELECT: '12get_block_at28_', READ: '6reader5block28_',
        DROP: '70drop_in_place$LT$mybin..reader..block',
        TASK: '229drop_in_place$LT$mybin..lu..background',
        READER: '42drop_in_place$LT$mybin..reader..Reader$GT$'}
COUNT = {SELECT: 19, READ: 28, DROP: 7, TASK: 2, READER: 2}
ROLES = {'_rjem_malloc': 0x6355830, '_rjem_sdallocx': 0x635de30,
         '12handle_error': 0x141e264, 'panic_in_cleanup': 0x1680cab,
         '34panic_const_async_fn_resumed_panic': 0x1681e80,
         '28panic_const_async_fn_resumed': 0x1681e60,
         '9drop_slow': 0x1697b60, 'format_inner': 0x141e3a0,
         'Display$GT$3fmt': 0x24a7c50, '14spawn_blocking': 0x2b3ddb0,
         'JoinHandle$LT$T$GT$': 0x2e4b3d0, '10join_error': 0x29b0880,
         '5mybin11fetch_block28_': READ, 'drop_in_place$LT$mybin..fetch_block': DROP,
         KEYS[TASK]: TASK, KEYS[READER]: READER}
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True


def check(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return sha256(data).hexdigest()


def i32(data, i):
    return struct.unpack_from('<i', data, i)[0]


def only(seq):
    item, = seq
    return item


image = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
check(digest(image) == SHA, 'wrong ELF')
elf = ELFFile(BytesIO(image))
secs = {sec.name: sec for sec in elf.iter_sections() if sec['sh_addr']}


def raw(va, size):
    sec = only(s for s in secs.values() if s['sh_addr'] <= va and
               va + size <= s['sh_addr'] + s['sh_size'])
    off = va - sec['sh_addr'] + sec['sh_offset']
    return image[off:off + size]


def region(name):
    s = secs[name]
    return range(s['sh_addr'], s['sh_addr'] + s['sh_size'])


ro = secs['.rodata'].data()
rova = region('.rodata').start
dyn = {}
got = defaultdict(list)
imports = {}
for name in ['.rela.dyn', '.rela.plt']:
    for at, info, add in struct.iter_unpack('<QQq', secs[name].data()):
        if info == 8:
            dyn[at] = add
            if at in region('.got'):
                got[add].append(at)
        elif info & 0xffffffff in (6, 7):
            sym = secs['.dynsym'].get_symbol(info >> 32).name
            if sym == 'memcpy' and (info & 0xffffffff) == 6:
                check(at in region('.got') and not add, 'memcpy slot')
                imports[sym] = at
            if sym == '_Unwind_Resume' and (info & 0xffffffff) == 7:
                plt = region('.plt')
                imports[sym] = only(pc for pc in range(plt.start, plt.stop, 16)
                                    if raw(pc, 2) == b'\xff\x25' and
                                    pc + 6 + i32(raw(pc, 6), 2) == at)
                imports['resume_slot'] = at

hdr = secs['.eh_frame_hdr'].data()
hb = region('.eh_frame_hdr').start
check(hdr[:4] == bytes.fromhex('011b033b') and len(hdr) == 12 + 8 * i32(hdr, 8), 'header')
index = {hb+x: hb+y for x, y in struct.iter_unpack('<ii', hdr[12:])}
for key, witness in W.items():
    a = int(key, 16)
    check(a == witness['start'] and digest(raw(a, witness['end'] - a)) ==
          witness['target_body_sha256'], 'witness ' + key)


def frame(va, size):
    pc = index[va]
    data = raw(pc, 4 + i32(raw(pc, 4), 0))
    cie = pc + 4 - i32(data, 4)
    check(pc+8+i32(data, 8) == va and i32(data, 12) == size, 'FDE extent')
    if data[16] == 4:
        check(raw(cie+8, 6) == b'\x01zPLR\0' and raw(cie+23, 2) == b'\x1b\x1b', 'CIE LSDA')
        lsda = pc+17+i32(data, 17)
    else:
        check(data[16] == 0 and raw(cie+8, 4) == b'\x01zR\0', 'CIE')
        lsda = None
    return dict(fde=hex(pc), data=data.hex(), lsda=hex(lsda) if lsda else None)


def relocs(obj, sec):
    rela = obj.get_section_by_name('.rela' + sec.name)
    if rela is None:
        return
    syms = obj.get_section(rela['sh_link'])
    for r in rela.iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        idx = sym['st_shndx']
        dest = obj.get_section(idx) if isinstance(idx, int) else None
        yield (r['r_offset'], r['r_info_type'], r['r_addend'],
               sym.name or dest.name, sym['st_value'], dest)


def locate_data(obj, sec, symoff, va, code, targets, symbol):
    # Only the object and target read-only data are used here. Never read the LEA.
    blob = sec.data()
    if sec.name.startswith('.rodata._ZN'):
        n = {SELECT: 10, READ: 8}[va]
        check(not symoff and blob == bytes(4*n), 'table storage')
        offsets = []
        for off, typ, add, sym, val, dst in relocs(obj, sec):
            check(off == len(offsets)*4 and typ == 2 and dst.name == code.name, 'table RELA')
            offsets.append(va + val + add - off)
        check(len(offsets) == n, 'table count')
        # All cells in each contribution use S + A - P. Rust bias for table 2
        # is carried by its object addends, while dispatch uses base + 16.
        starts = {ins.address for ins in MD.disasm(code.data(), va)}
        check(all(x + (16 if j >= 4 else 0) in starts for j, x in enumerate(offsets)),
              'table arm outside instruction starts')
        candidates = []
        for j, (first,) in enumerate(struct.iter_unpack('<i', ro)):
            base = rova + j*4
            if base+first == offsets[0]:
                placed = struct.pack('<' + 'i'*n, *(x-base for x in offsets))
                if ro[j*4:j*4+4*n] == placed:
                    candidates.append((base, placed))
        addr, placed = only(candidates)
        targets[sec.name] = dict(base=hex(addr), raw=blob.hex(), placed=placed.hex(),
                                 arms=[hex(x + (16 if i >= 4 else 0)) for i,x in enumerate(offsets)])
        return addr
    if sec.name.startswith('.data.rel.ro.'):
        off, kind, add, sym, value, ptr = only(relocs(obj, sec))
        check((off, kind, symoff) == (0, 1, 0) and len(blob) in (16, 24) and
              blob[:8] == bytes(8), 'absolute pointer')
        size = struct.unpack_from('<Q', blob, 8)[0]
        data = ptr.data()[value+add:value+add+size]
        check(0 < size == len(data) and ptr.name.startswith('.rodata'), 'descriptor string')
        candidates = []
        idx = ro.find(data)
        while idx != -1:
            candidates.extend((a, v) for a, v in dyn.items() if v == rova+idx
                              and a in region('.data.rel.ro') and raw(a+8, len(blob)-8) == blob[8:])
            idx = ro.find(data, idx+1)
        matches = [hex(a) for a, v in candidates]
        xrefs = []
        if len(candidates) > 1:
            check(data == b'base/src/lu.rs' and len(candidates) == 4, 'unexpected duplicate')
            # The disjoint, previously registered range poll instantiates the same
            # worker wrapper. Test the hypothesis that both share Location objects.
            other = W['0x2a0acc0']
            start = other['start']
            for ins in MD.disasm(raw(start, other['end'] - start), start):
                if ins.mnemonic == 'lea' and ins.disp_size == 4:
                    dest = ins.address + ins.size + ins.disp
                    if hex(dest) in matches:
                        xrefs.append([hex(ins.address), hex(dest), ins.bytes.hex()])
            candidates = [(a, v) for a, v in candidates if any(x[1] == hex(a) for x in xrefs)]
        addr, string = only(candidates)
        targets[sec.name] = dict(base=hex(addr), raw=blob.hex(), string=data.decode(),
                                 relative_addend=hex(string), pointer_addend=add, matches=matches, range_xrefs=xrefs)
        return addr
    label = only(obj.get_section_by_name('.symtab').get_symbol_by_name(symbol))
    blob = blob[symoff:symoff + label['st_size']]
    check(sec.name == '.rodata.str1.1' and blob.endswith(b'\0') and ro.count(blob) == 1,
          'unique format data')
    addr = rova + ro.index(blob)
    targets[sec.name] = dict(base=hex(addr), raw=blob.hex())
    return addr


def resolve(obj, code, va):
    rows, data = [], {}
    insns = list(MD.disasm(code.data(), va))
    check(sum(i.size for i in insns) == code.data_size, 'partial decode')
    for off, kind, add, sym, val, ref in relocs(obj, code):
        ins = only(i for i in insns if i.address + i.size == va+off+4)
        if kind == 2:
            check(ins.mnemonic == 'lea' and ins.disp_size == 4, 'PC32 instruction')
        elif kind == 4:
            check(ins.mnemonic == 'call' and ins.imm_size == 4, 'PLT32 instruction')
        else:
            check(kind == 9 and ins.mnemonic in ('call', 'jmp') and ins.disp_size == 4,
                  'GOTPCREL instruction')
        if ref and ref.name.startswith(('.rodata', '.data.rel.ro')):
            if ref.name not in data:
                locate_data(obj, ref, val, va, code, data, sym)
            base = int(data[ref.name]['base'], 16)
        elif sym in imports:
            base = imports[sym]
        else:
            dest = only(a for key, a in ROLES.items() if key in sym)
            check(hex(dest) in W and val == 0, 'helper witness')
            base = only(got[dest]) if kind == 9 else dest
        check(add == (12 if (va, off) in [(SELECT, 88), (READ, 284)] else -4), 'addend')
        rows.append(dict(offset=off, kind=kind, addend=add, name=sym, base=base,
                         pc=hex(ins.address), effective=hex(base+add+4)))
    return rows, data


def place(va, code, rows, source=None):
    source = source or va
    check(len(rows) == COUNT[source] and len(code) == W[hex(source)]['end'] - source, 'extent/field count')
    out = bytearray(code)
    end = 0
    for row in rows:
        off = row['offset']
        check(end <= off <= len(code)-4 and code[off:off+4] == bytes(4), 'field bounds')
        struct.pack_into('<i', out, off, row['base'] + row['addend'] - (va+off))
        end = off+4
    return bytes(out)


def extract(folder, control=False):
    selected = {}
    for path in sorted(list(folder.glob('mybin.mybin.*.rcgu.o')) + list(folder.glob('solo/mybin.mybin.*.rcgu.o'))):
        obj = ELFFile(BytesIO(path.read_bytes()))
        for sec in obj.iter_sections():
            if not sec.name.startswith('.text._ZN'):
                continue
            for va, key in KEYS.items():
                if key not in sec.name:
                    continue
                name = sec.name[6:]
                sym = only(obj.get_section_by_name('.symtab').get_symbol_by_name(name))
                check(sym['st_info']['type'] == 'STT_FUNC' and not sym['st_value'] and
                      sym['st_size'] == sec.data_size, 'whole function')
                which = 0 if va == SELECT and path.parent == folder else va
                check(which not in selected, 'duplicate')
                selected[which] = (obj, sec, digest(path.read_bytes()))
    expected = set(KEYS) | {0}
    check(set(selected) == (expected-{SELECT} if control else expected), 'object set')
    return selected


def lsda_sites(blob, va, body):
    """Decode the two observed GCC call-site table forms, all values ULEB."""
    pos = 2

    def leb():
        nonlocal pos
        val = 0
        for shift in range(0, 35, 7):
            byte = blob[pos]
            pos += 1
            val |= (byte & 127) << shift
            if byte < 128:
                return val
        raise ValueError('invalid LEB')

    check(blob[:2] in [b'\xff\xff', b'\xff\x9b'], 'LSDA encodings')
    if blob[1] == 0x9b:
        leb()
    check(leb() == 1, 'site encoding')
    length = leb()
    end = pos + length
    insns = {i.address: i for i in MD.disasm(body, va)}
    bounds = set(insns) | {va + len(body)}
    sites = []
    last = va
    while pos < end:
        a = va + leb()
        b = a + leb()
        pad, action = leb(), leb()
        check(last <= a < b and a in bounds and b in bounds and
              (pad == 0 or va + pad in insns), 'landing boundary')
        sites.append(dict(start=hex(a), end=hex(b), pad=hex(va+pad) if pad else None,
                          action=action, calls=[hex(pc) for pc, ins in insns.items()
                                                if a <= pc < b and ins.mnemonic == 'call']))
        last = b
    check(pos == end, 'site table size')
    return sites


def unwind(obj, sec, va, placed, fr):
    eh = obj.get_section_by_name('.eh_frame')
    rel = [(i, k, a, n) for i, k, a, n, _, _ in relocs(obj, eh)]
    pc = only(i for i, k, a, n in rel if (k, a, n) == (2, 0, sec.name))
    data = eh.data()
    check(i32(data, pc+4) == len(placed), 'compiler FDE')
    fr['object_fde'] = data[pc-8:pc-4+i32(data, pc-8)].hex()
    compiled = bytes.fromhex(fr['object_fde'])
    target = bytes.fromhex(fr['data'])
    # Compare complete instruction streams after the augmented address header.
    # The reader's compiler record adds four DW_CFA_nop padding bytes.
    check(compiled[12:17] == target[12:17] and
          compiled[17+compiled[16]:] == target[17+target[16]:] + bytes(4 if va==READ else 0),
          'frame program')
    name = '.gcc_except_table.' + sec.name[6:]
    lsda = obj.get_section_by_name(name)
    if lsda:
        check(data[pc+8] == 4 and (pc+9, 2, 0, name) in rel, 'LSDA link')
        table = lsda.data()
        check(not list(relocs(obj, lsda)) and raw(int(fr['lsda'], 16), len(table)) == table,
              'LSDA mismatch')
        fr['lsda_bytes'] = table.hex()
        fr['sites'] = lsda_sites(table, va, placed)
        fr['changed_lsda_bytes_rejected'] = sum(
            table[:j]+bytes([b ^ 1])+table[j+1:] != raw(int(fr['lsda'], 16), len(table))
            for j,b in enumerate(table))
    else:
        check(not fr['lsda'] and data[pc+8] == 0, 'missing object LSDA')


def trial(va, code, target, fields):
    try:
        return place(va, code, fields) == target
    except ValueError:
        return False


def controls(va, code, rows, target, data):
    # Go through the complete placer even when changing a relocation placeholder.
    check(not trial(va, code[:-1], target, rows) and
          not trial(va, code+b'\0', target, rows), 'extent controls')
    for j, b in enumerate(code):
        bad = code[:j] + bytes([b^1]) + code[j+1:]
        check(not trial(va, bad, target, rows), 'changed raw byte')
    for j, row in enumerate(rows):
        check(not trial(va, code, target, rows[:j]+rows[j+1:]), 'removed field')
        changed = rows.copy()
        changed[j] = dict(row, base=row['base'] + 1)
        check(not trial(va, code, target, changed), 'redirected field')
    # Preserve the instruction and field type, but choose another real function
    # or a byte-identical descriptor in a different CGU.
    alternatives = {TASK: 0x29ec150, READER: 0x3d545e0, DROP: 0x29e7380,
                    READ: 0x2a0acc0}
    redirects = []
    for j, row in enumerate(rows):
        base = row['base']
        choices = [alternatives[base]] if base in alternatives else []
        for item in data.values():
            if item['base'] == hex(base):
                choices.extend(int(a,16) for a in item.get('matches', []) if a != hex(base))
        for dest in choices:
            changed = rows.copy()
            changed[j] = dict(row, base=dest)
            attempted = place(va, code, changed)
            diff = [i for i,(x,y) in enumerate(zip(attempted,target,strict=True)) if x != y]
            check(diff and all(row['offset'] <= i < row['offset']+4 for i in diff), 'other candidate')
            redirects.append(dict(pc=row['pc'], rejected=hex(dest), differences=diff))
    return dict(lengths=[len(code)-1,len(code)+1], raw_flips=len(code), omissions=len(rows),
                shifted=len(rows), alternate_targets=redirects)


def rejected(obj, sec, sha, va):
    body = sec.data()
    check(len(body) != W[hex(va)]['end']-va, 'expected unequal extent')
    rel = [dict(offset=o, kind=k, addend=a, name=n) for o,k,a,n,_,_ in relocs(obj, sec)]
    return dict(va=hex(va), symbol=sec.name[6:], object_sha256=sha, size=len(body),
                raw=body.hex(), relocations=rel, comparison='extent-mismatch')


def edges(result):
    windows = {r['start']: r for r in result['records']}
    records = []
    for va, pc, pad in [(SELECT, 0x2a0c08e, 0x2a0c2ae), (READ, 0x2a1926c, 0x2a19527),
                        (READ, 0x2a1934e, 0x2a19539), (READ, 0x2a1936f, 0x2a19543)]:
        w = windows[va]
        site = only(s for s in w['frame']['sites'] if hex(pc) in s['calls'])
        check(site['pad'] == hex(pad) and site['action'] == 0, 'cleanup pad')
        full = bytes.fromhex(w['placed'])
        decoded = {i.address:i for i in MD.disasm(full,va)}
        path = []
        current = pad
        while current in decoded and len(path) < 40:
            ins = decoded[current]
            path.append([hex(current), ins.bytes.hex(), ins.mnemonic, ins.op_str])
            if ins.mnemonic == 'call' and ins.op_str == hex(imports['_Unwind_Resume']):
                break
            if ins.mnemonic == 'jmp':
                current = ins.operands[0].imm
            else:
                # Record fallthrough at conditional release gates. Also keep
                # the direct successor in the disassembly.
                current += ins.size
        check(path[-1][3] == hex(imports['_Unwind_Resume']), 'resume')
        expected = {0x2a0c08e: DROP, 0x2a1926c: READER, 0x2a1934e: TASK, 0x2a1936f: TASK}
        direct = [x[3] for x in path if x[2] == 'call' and x[3].startswith('0x')]
        check(direct == [hex(expected[pc]), hex(imports['_Unwind_Resume'])], 'cleanup edges')
        records.append(dict(call=hex(pc), fallthrough_path=path))
    return records


def run(folder):
    selected = extract(folder)
    result = dict(base=BASE, target_sha256=SHA, imports=imports, records=[])
    for va in KEYS:
        obj, sec, objhash = selected[va]
        code = sec.data()
        fr = frame(va, len(code))
        rows, data = resolve(obj, sec, va)
        placed = place(va, code, rows)
        target = raw(va, len(code))
        prior = W[hex(va)]['prior']
        p = prior['offset']
        before = (ROOT / prior['path']).read_bytes()[p:p+len(code)]
        check(digest(before) == prior['body_sha256'], 'historical candidate')
        diffs = [i for i,(x,y) in enumerate(zip(code,target,strict=True)) if x != y]
        prior_diff = [i for i,(x,y) in enumerate(zip(before,target,strict=True)) if x != y]
        residual = [i for i,(x,y) in enumerate(zip(placed,target,strict=True)) if x != y]
        print(f'{va:#x} / {len(code)} B: object {len(code)-len(diffs)}, prior {len(code)-len(prior_diff)}, '
              f'placed {len(code)-len(residual)}, fields {len(rows)}')
        check(not residual, f'{va:#x} still different {residual}')
        check(all(any(row['offset'] <= i < row['offset']+4 for row in rows)
                  for i in diffs + prior_diff), 'difference outside fields')
        unwind(obj, sec, va, placed, fr)
        checks = controls(va, code, rows, target, data)
        result['records'].append(dict(start=va, end=va+len(code), symbol=sec.name[6:],
               object_sha256=objhash, raw=code.hex(), placed=placed.hex(),
               raw_sha256=digest(code), placed_sha256=digest(placed), raw_differences=diffs,
               prior_differences=prior_diff, placed_differences=residual, relocations=rows, data=data,
               frame=fr, controls=checks))
    result['cleanup'] = edges(result)
    # Two tables of the same size can have identical release code. Require
    # both GOT referents to match after independent placement at the twin.
    twin = 0x3d545e0
    original = result['records'][-1]
    check(original['start'] == READER, 'reader order')
    twin_code = place(twin, bytes.fromhex(original['raw']), original['relocations'], READER)
    check(twin_code == raw(twin, len(twin_code)), 'table twin')
    result['twin_check_only'] = dict(start=hex(twin), body=twin_code.hex(),
                                     frame=frame(twin, len(twin_code)))
    print('same two GOT destinations at 0x3d545e0, redirecting the reader call fails')
    controls_run = [r['controls'] for r in result['records']]
    flips = sum(c['raw_flips'] for c in controls_run)
    omissions = sum(c['omissions'] for c in controls_run)
    redirects = sum(c['shifted'] for c in controls_run)
    lengths = sum(len(c['lengths']) for c in controls_run)
    choices = sum(len(c['alternate_targets']) for c in controls_run)
    lsda_count = sum(r['frame'].get('changed_lsda_bytes_rejected', 0) for r in result['records'])
    print(f'PASS {flips} raw flips, {omissions} omissions, {redirects} redirects by +1, {lengths} length changes')
    print(f"PASS {choices} alternate bindings, {lsda_count} LSDA bytes, {len(result['cleanup'])} cleanup paths")
    result['combined_selector'] = rejected(*selected[0], SELECT)
    check(result['combined_selector']['size'] == 915, 'integrated selector')
    calls = [r['name'] for r in result['combined_selector']['relocations'] if r['kind'] == 4]
    for address, n in [(READ,1), (DROP,2)]:
        check(calls.count(selected[address][1].name) == n, 'coupled edges')
    print('integrated selector 915 vs 894, direct reader and two drop references confirmed')
    return result


if __name__ == '__main__':
    if sys.argv[1] == '--control':
        ctrl = extract(Path(sys.argv[2]), control=True)
        res = rejected(*ctrl[DROP], DROP)
        arc = [r for r in res['relocations'] if '9drop_slow' in r['name']]
        check(res['size'] == 233 and [r['kind'] for r in arc] == [4, 4], 'local Arc control')
        print('local Arc control 233 vs 235, two PLT32 fields, rejected')
    else:
        res = run(Path(sys.argv[1]))
    Path(sys.argv[-1]).write_text(json.dumps(res, indent=2, sort_keys=True) + '\n')
