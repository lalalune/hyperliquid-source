"""#3929 pair B. Static Chain data and residual relocation checks, from repo root."""
import hashlib
import json
import mmap
import re
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs

if not __debug__:
    raise SystemExit("run without -O")
HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
M, J, MS, JS = 0x268fe60, 0x268fcc0, 0x1fa8df0, 0x1fafeb0
NAMES, RANGE, UNIT, IDENT, STR = 0x6437328, 0x6437368, 0x6427908, 0x6428e68, 0x64371c0
VIS = {0x2690cd0: 0x2690d3a, 0x26909a0: 0x2690ac3,
       0x2690d70: 0x2690ddd, 0x2690b40: 0x2690c63}
# Reviewed destinations. This is a conditional comparison, not a layout prediction.
plan = {
    M: [MS, 0x5f29ac] + [0x21d8eb0]*4 + [UNIT, 0x21df0a0]*4,
    J: [JS, 0x5f2998] + [0x21d8eb0]*4 + [UNIT, 0x21df140],
    MS: [0x2690cd0, 0x26909a0, 0x26909a0, 0x2690cd0, IDENT]
        + [RANGE, STR, 0x2d49fb0, 0x446a6b]*2,
    JS: [0x2690d70, 0x2690b40, 0x2690b40, 0x2690d70, IDENT]
        + [RANGE, STR, 0x64e0910]*2,
}


def digest(b):
    return hashlib.sha256(b).hexdigest()


def load(path):
    with open(path) as f:
        return json.load(f)


def sections(b, kind):
    if not (b[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', b, 16) == (kind, 62)):
        raise AssertionError()
    start, = struct.unpack_from('<Q', b, 40)
    size, count, idx = struct.unpack_from('<HHH', b, 58)
    rows = [struct.unpack_from('<IIQQQQIIQQ', b, start+i*size) for i in range(count)]
    names = rows[idx][4]
    return [(b[names+n:b.find(b'\0', names+n)].decode(), *r) for n, *r in rows]


def stable_labels(compiled):
    """Only the display labels carry checkout-dependent Rust disambiguators."""
    anon = set()
    for key in ('1','4'):
        obj = compiled[key]
        stem, suffix, index = obj['section'].rsplit('.', 2)
        if not (stem == '.data.rel.ro..Lanon' and re.fullmatch('[0-9a-f]{32}', suffix)):
            raise AssertionError()
        anon.add(suffix)
        obj['section'] = stem + '.<hash>.' + index
        for ref in obj['refs']:
            ref[0], count = re.subn(r'17h[0-9a-f]{16}E$', '17h<hash>E', ref[0])
            if not (count == 1):
                raise AssertionError()
    if not (len(anon) == 1):
        raise AssertionError()
    return compiled


def probe(path):
    """Read whole rustc input sections and their own section-symbol relocations."""
    b = Path(path).read_bytes()
    rows = sections(b, 1)

    def body(i):
        off, size = rows[i][4:6]
        return b[off:off+size]

    out = {}
    readers = {}
    for i, (name, _, _, _, _, size, link, owner, *_) in enumerate(rows):
        if not name.startswith('.rela.text.'):
            continue
        for offset, info, add in struct.iter_unpack('<QQq', body(i)):
            if info & 0xffffffff == 2 and add == -4:
                sym = struct.unpack_from('<IBBHQQ', body(link), (info >> 32)*24)
                readers.setdefault(sym[3], []).append([name[5:],offset])
    for i, (name, _, _, _, _, size, link, owner, *_) in enumerate(rows):
        if name == '.rodata.str1.1':
            template, = [x+b'\0' for x in body(i).split(b'\0') if b'invalid value' in x]
            out['template'] = template.hex()
        if not name.startswith('.rela.data.rel.ro.') or len(body(owner)) not in (16, 64):
            continue
        data, strings = body(owner), []
        for offset, info, add in struct.iter_unpack('<QQq', body(i)):
            sym = struct.unpack_from('<IBBHQQ', body(link), (info >> 32)*24)
            if not (info & 0xffffffff == 1 and sym[1] == 3 and add == sym[4] == 0):
                raise AssertionError()
            if not (offset == 16*len(strings) and rows[sym[3]][0].startswith('.rodata.')):
                raise AssertionError()
            text = body(sym[3])
            if not (struct.unpack_from('<QQ', data, offset) == (0, len(text))):
                raise AssertionError()
            strings.append(text.decode())
        if len(strings) == 4 or strings[0].startswith('variant index'):
            if not (owner in readers):
                raise AssertionError()
            out[str(len(strings))] = dict(section=rows[owner][0], raw=data.hex(), refs=readers[owner],
                                        rela=body(i).hex(), strings=strings)
    if not (out['4']['strings'] == ['Local', 'Sandbox', 'Testnet', 'Mainnet']):
        raise AssertionError()
    if not (out['1']['strings'] == ['variant index 0 <= i < 4']):
        raise AssertionError()
    return stable_labels(out)


def reject(label, check, *args):
    try:
        check(*args)
    except AssertionError:
        controls.append(label)
    else:
        raise ValueError("control passed: " + label)


def raw(base, n, section='.text'):
    _, _, _, va, off, length, *_ = sec[section]
    if not (va <= base <= va+length-n):
        raise AssertionError()
    return node[off+base-va:off+base-va+n]


def check_slots(base, data, records, expected, fields):
    if not (data == expected and len(records) == len(fields)):
        raise AssertionError()
    for (slot, info, dest), (offset, to) in zip(records, fields):
        if not ((slot, info, dest) == (base+offset, 8, to)):
            raise AssertionError()


def check_body(src, target, base, fields, dests):
    linked = bytearray(src)
    for field, dest in zip(fields, dests, strict=True):
        offset = field['offset']
        if not (field['width'] == 4 and field['addend'] == -4):
            raise AssertionError()
        struct.pack_into('<i', linked, offset, dest-4-(base+offset))
    if not (linked == target):
        raise AssertionError()


def table(va, count):
    return [va+d for d, in struct.iter_unpack('<i', raw(va, count*4, '.rodata'))]


def run():
    global node, sec, controls
    controls = []
    node = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
    if not (digest(node) == SHA):
        raise AssertionError()
    sec = {s[0]: s for s in sections(node, 3)}
    compiled = probe(sys.argv[1]) if len(sys.argv) == 2 else load(HERE/'records.json')['probe']
    out = dict(target=SHA, probe=compiled, windows={}, data={}, switches={}, controls=controls)
    # Two incoming edges, four residual windows and their four name readers.
    callers = {0x1ffce00: (444,J), 0x1ffdba0: (445,M)}
    rows = {}
    root = load('research/byte-windows.json')
    if not (root['targets']['node115']['sha256'] == SHA):
        raise AssertionError()
    paths = ['research/byte-windows/'+p+'.json' for p in
             ('fp-action-wire', 'fp-constants', 'dep-vendored-crates-01')]
    if not (set(paths) <= set(root['shards'])):
        raise AssertionError()
    for path in [None]+paths:
        for r in (load(path) if path else root)['windows']:
            if r['start'] in plan or r['start'] in VIS or r['start'] in callers:
                if not (r['start'] not in rows and r['target'] == 'node115'):
                    raise AssertionError()
                rows[r['start']] = r
    if not (set(rows) == plan.keys() | VIS.keys() | callers.keys()):
        raise AssertionError()
    if not (rows[M]['component'] == 'constants' and 'ethabi' in rows[J]['label']):
        raise AssertionError()
    wanted = set(rows) | {d for v in plan.values() for d in v if 0x1419300 <= d < 0x63f0a00}
    wanted.update([0x26a1760, 0x26a1ab0, 0x5c4f180, 0x5c54c30])
    fdes = {}
    with subprocess.Popen(['readelf','-wf',NODE], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' in line and (m := re.search(r'pc=([\da-f]+)\.\.([\da-f]+)', line)):
                a, z = (int(x, 16) for x in m.groups())
                if a in wanted:
                    if not (a not in fdes):
                        raise AssertionError()
                    fdes[a] = z
        if not (proc.wait() == 0):
            raise AssertionError()
    if not (set(fdes) == wanted):
        raise AssertionError()
    out['fde_ends'] = {hex(a):hex(z) for a,z in fdes.items()}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    for base, r in sorted(rows.items()):
        if not (r['end'] == fdes[base]):
            raise AssertionError()
        n = r['end']-base
        target = raw(base, n)
        s = r['source']
        with open(s['path'],'rb') as f:
            f.seek(s['offset'])
            src = f.read(n)
        if not (digest(target) == r['target_body_sha256'] and digest(src) == s['body_sha256']):
            raise AssertionError()
        decoded = list(md.disasm(target, base))
        if not (sum(i.size for i in decoded) == n):
            raise AssertionError()
        ins.update((i.address, i) for i in decoded)
        result = dict(id=r['id'], source_sha256=digest(src), target_sha256=digest(target),
                      raw_equal=sum(x == y for x,y in zip(src,target)), size=n)
        out['windows'][hex(base)] = result
        if base in VIS:
            site = VIS[base]
            i = ins[site]
            if not (src == target and i.mnemonic == 'lea' and site+i.size+i.disp == NAMES):
                raise AssertionError()
            if not (any(x.mnemonic == 'mov' and x.op_str.endswith(', 4')
                       for x in decoded if site < x.address <= site+12)):
                raise AssertionError()
            result['xref'] = [hex(site), raw(site,18).hex(), hex(NAMES)]
            continue
        ref = r['relocations']
        fields = load(ref['path'])
        for key in ref['pointer']:
            fields = fields[key]
        if base in callers:
            off, dest = callers[base]
            if not (dict(offset=off,width=4,kind=4,addend=-4) in fields):
                raise AssertionError()
            i = ins[base+off-1]
            if not (i.bytes[0] == 0xe8 and i.operands[0].imm == dest):
                raise AssertionError()
            result['incoming_only'] = [off,hex(i.address),i.bytes.hex(),hex(dest)]
            continue
        expected = plan[base]
        check_body(src, target, base, fields, expected)
        result.update(source=src.hex(), target=target.hex(), fields=[])
        for k, (field, dest) in enumerate(zip(fields, expected)):
            off = field['offset']
            op = {4:'call', 2:'lea', 9:'call'}[field['kind']]
            i, = [x for x in decoded if x.address+x.size == base+off+4]
            if not (i.mnemonic == op):
                raise AssertionError()
            if field['kind'] == 4:
                if not (i.bytes[0] == 0xe8 and i.operands[0].imm == dest):
                    raise AssertionError()
            else:
                if not ('rip' in i.op_str and i.address+i.size+i.disp == dest):
                    raise AssertionError()
            result['fields'].append([off, field['kind'], hex(dest), hex(i.address), i.bytes.hex()])
            shifted = expected.copy()
            shifted[k] += 8
            reject(f'{base:#x}+{off} dest+8', check_body, src, target, base, fields, shifted)
        reject(f'{base:#x} unmasked opcode', check_body,
               bytes([src[0]^1])+src[1:], target, base, fields, expected)
        if base == M:
            reject('same-shape BoleOperation seed', check_body, src, target, base,
                   fields, [0x1fb06e0]+expected[1:])
        mask = {x['offset']+j for x in fields for j in range(4)}
        if not (len(mask) == 4*len(fields)):
            raise AssertionError()
        result['outside_equal'] = n-len(mask)
        if not (all(target[i] == src[i] for i in range(n) if i not in mask)):
            raise AssertionError()

    # Verify each switch in tag order, including the error arm (tag 4).
    for base, jt, stack in [(J, 0x5f2998, 0x58), (M, 0x5f29ac, 0x78)]:
        arms = table(jt, 5)
        if not (len(set(arms)) == 5 and all(base <= x < fdes[base] and x in ins for x in arms)):
            raise AssertionError()
        writes = []
        for tag, addr in enumerate(arms[:4]):
            if not (raw(addr,5) == bytes([0x80,0x7c,0x24,stack,0x16])):
                raise AssertionError()
            edge = ins[addr+5]
            if not (edge.mnemonic == 'je'):
                raise AssertionError()
            store = edge.operands[0].imm
            if not (raw(store,4 if base == J else 5) == (b'\xc6\x43\x01' if base == J else b'\x66\xc7\x03\x09')+bytes([tag])):
                raise AssertionError()
            writes.append(hex(store))
        out['switches'][hex(jt)] = dict(arms=list(map(hex,arms)), stores=writes, raw=raw(jt,20,'.rodata').hex())
    for guard, fail, jt, seed in [(0x1fa8e3f,0x1fa9018,0x5d7c94,MS),
                                  (0x1fa8ea6,0x1fa8faf,0x5d7c84,MS),
                                  (0x1fafeef,0x1fb0084,0x5d8ad8,JS),
                                  (0x1faff56,0x1fb005f,0x5d8ac8,JS)]:
        if not (raw(guard,4) == b'\x48\x83\xf8\x03'):
            raise AssertionError()
        branch, lea = ins[guard+4], ins[guard+10]
        if not (branch.mnemonic == 'ja' and branch.operands[0].imm == fail):
            raise AssertionError()
        if not (lea.address+lea.size+lea.disp == jt):
            raise AssertionError()
        arms = table(jt, 4)
        for tag, addr in enumerate(arms):
            if not (addr in ins and seed <= addr < fdes[seed]):
                raise AssertionError()
            if not (ins[addr].operands[1].imm == (tag if seed == JS else tag*256+9)):
                raise AssertionError()
        out['switches'][hex(jt)] = dict(guard=hex(guard), above_three=hex(fail),
                                        arms=list(map(hex,arms)), raw=raw(jt,16,'.rodata').hex())
    # Distinct objects, even where the endpoints touch. Keep raw RELA bytes.
    specs = {
        NAMES: (bytes.fromhex(compiled['4']['raw']), [(16*i,0x5f3ef8+x) for i,x in enumerate([0,5,12,19])]),
        RANGE: (bytes.fromhex(compiled['1']['raw']), [(0,0x5f3f8d)]),
        UNIT: (struct.pack('<4Q',0,0,1,0), [(24,0x26a1760)]),
        IDENT: (struct.pack('<4Q',0,0,1,0), [(24,0x26a1ab0)]),
        STR: (struct.pack('<4Q',0,16,8,0), [(24,0x5c4f180)]),
        0x64e0910: (bytes(8), [(0,0x5c54c30)]),
    }
    off, n = sec['.rela.dyn'][4:6]
    relas = {a:[] for a in specs}
    for p in range(off, off+n, 24):
        entry = struct.unpack_from('<QQq', node, p)
        for a,(data,_) in specs.items():
            if entry[0]+8 > a and entry[0] < a+len(data):
                relas[a].append((p,entry))
    for a, (expected, fields) in specs.items():
        data = raw(a,len(expected),'.got' if a == 0x64e0910 else '.data.rel.ro')
        records = [r for p,r in relas[a]]
        check_slots(a,data,records,expected,fields)
        out['data'][hex(a)] = dict(raw=data.hex(), rela=[
            [hex(p), node[p:p+24].hex(), hex(slot), kind, hex(to)] for p,(slot,kind,to) in relas[a]])
        reject(f'{a:#x} missing relocation', check_slots, a,data,records[1:],expected,fields)
        slot,_,dest = records[0]
        reject(f'{a:#x} wrong kind', check_slots, a,data,[(slot,1,dest)]+records[1:],expected,fields)
    for key, base in [('4', NAMES), ('1', RANGE)]:
        for text, (_, (_, _, va)) in zip(compiled[key]['strings'], relas[base], strict=True):
            blob = raw(va,len(text),'.rodata')
            if not (blob == text.encode()):
                raise AssertionError()
            out['data'][hex(va)] = dict(raw=blob.hex(), text=text)
    for a, text in [(0x26a1760,b'unit'),(0x26a1ab0,b'variant identifier')]:
        code = raw(a,25)
        if not (code[11:14] == b'\x48\x8d\x35' and code[18:] == b'\xba'+struct.pack('<I',len(text))+b'\xff\xe0'):
            raise AssertionError()
        dest = a+18+struct.unpack_from('<i',code,14)[0]
        if not (raw(dest,len(text),'.rodata') == text):
            raise AssertionError()
        out['data'][hex(a)] = dict(raw=code.hex(), literal=hex(dest), text=text.decode())
    template = bytes.fromhex(compiled['template'])
    if not (len(template) == 31 and raw(0x446a6b,31,'.rodata') == template):
        raise AssertionError()
    out['data']['0x446a6b'] = dict(raw=template.hex())
    data, fields = specs[NAMES]
    slots = [r for p,r in relas[NAMES]]
    swapped = [(s,k,slots[3-i][2] if i in (1,2) else d) for i,(s,k,d) in enumerate(slots)]
    reject('swap equal-length Sandbox and Testnet', check_slots,NAMES,data,swapped,data,fields)
    data, fields = specs[RANGE]
    reject('range length 23', check_slots,RANGE,struct.pack('<QQ',0,23),
           [r for p,r in relas[RANGE]],data,fields)
    reject('identical range text in another pool', check_slots,RANGE,data,
           [(RANGE,8,0x5ed221)],data,fields)
    if not (raw(0x5ed221,24,'.rodata') == raw(0x5f3f8d,24,'.rodata')):
        raise AssertionError()
    # Recheck whether these intervals already have data-window credit, one shard at a time.
    spans = [(NAMES,64),(RANGE,16),(0x5f3ef8,26),(0x5f3f8d,24),(0x446a6b,31)]
    registry = load('research/data-windows.json')
    if not (registry['targets']['node115']['sha256'] == SHA):
        raise AssertionError()
    overlaps = []
    for path in [None] + registry['shards']:
        for w in (load(path) if path else registry)['data_windows']:
            if any(w['address'] < a+n and a < w['address']+w['size'] for a,n in spans):
                overlaps.append(w['id'])
    out['data_registry_overlaps'] = overlaps
    return out


with NODE.open('rb') as handle:
    record = run()
if len(sys.argv) == 2:
    print(json.dumps(record,sort_keys=True,indent=1))
else:
    if not (record == load(HERE/'records.json')):
        raise AssertionError()
    for base in plan:
        w = record['windows'][hex(base)]
        print(f"{base:#x}: {w['raw_equal']}/{w['size']} raw, {w['outside_equal']} outside fields,"
              f" {len(w['fields'])} fields checked, {w['size']}/{w['size']} conditional")
    print(f"{len(record['fde_ends'])} FDEs, 5 compiler slices, 3 vtables, 1 GOT, 6 switches,"
          f" {len(controls)} rejected controls")
