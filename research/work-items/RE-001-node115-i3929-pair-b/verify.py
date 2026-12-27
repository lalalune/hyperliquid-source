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

EXPECTED_VALIDATION_LOG_EXACT = ['RE-001-node115-i3929-pair-b | Linux x86-64 node #115 | static replay', '$ git rev-parse HEAD', '847db11145576bce72a6d590773ac9ff9b2f2e98', 'Linux x86_64', 'Python 3.14.10', 'capstone 5.0.7', 'rustc 1.95.0 (59807616e 2026-04-14)', 'binary: rustc', 'commit-hash: 59807616e1fa2540724bfbac14d7976d7e4a3860', 'commit-date: 2026-04-14', 'host: x86_64-unknown-linux-gnu', 'release: 1.95.0', 'LLVM version: 22.1.2', 'cargo 1.95.0 (f2d3ce0bd 2026-03-21)', 'GNU readelf (GNU Binutils) 2.47', '$ sha256sum artifacts/node/115/hl-node src/global-constants/{Cargo.toml,Cargo.lock,src/chain.rs}', 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  artifacts/node/115/hl-node', '2463c41685ad25727a0250b16369da946c43b06e71fa9cbe381497958d7ce7e6  src/global-constants/Cargo.toml', 'd9fae0bdd16faf076be035c2ad8c1e54f37e91eebb6cc8e9fd0b1489803e4575  src/global-constants/Cargo.lock', 'f79153ad094a65327f31a2313bea2116dc182d3888ecd527a0815add8a500c8b  src/global-constants/src/chain.rs', 'p=research/work-items/RE-001-node115-i3929-pair-b', 'w=work/i3929-pair-b', '$ bash "$p/build.sh"  # retained stdout from two isolated builds', '726b1f4d7f6154b53ebcf071fab90849cb7321b0cc279355c538edf7634504f8  work/i3929-pair-b/a/probe.o', '726b1f4d7f6154b53ebcf071fab90849cb7321b0cc279355c538edf7634504f8  work/i3929-pair-b/b/probe.o', '$ cmp "$w/a/probe.o" "$w/b/probe.o"', 'objects identical', '$ python3 -B "$p/verify.py" "$w/a/probe.o" > "$w/a.json"', '$ cmp "$p/records.json" "$w/a.json"', '50b2e961210aeb6790d72beaca82cbc62572131ff23fddd6a6eda207ce38a798  work/i3929-pair-b/a.json', '$ python3 -B "$p/verify.py" "$w/b/probe.o" > "$w/b.json"', '$ cmp "$p/records.json" "$w/b.json"', '50b2e961210aeb6790d72beaca82cbc62572131ff23fddd6a6eda207ce38a798  work/i3929-pair-b/b.json', '$ python3 -B "$p/verify.py"', '0x268fe60: 587/643 raw, 587 outside fields, 14 fields checked, 643/643 conditional', '0x268fcc0: 374/406 raw, 374 outside fields, 8 fields checked, 406/406 conditional', '0x1fa8df0: 697/742 raw, 690 outside fields, 13 fields checked, 742/742 conditional', '0x1fafeb0: 551/591 raw, 547 outside fields, 11 fields checked, 591/591 conditional', '18 FDEs, 5 compiler slices, 3 vtables, 1 GOT, 6 switches, 66 rejected controls', 'PASS. No node execution, no registry update.', '', 'Independent replay of both objects in an isolated root', 'Only the Rust display labels varied outside the initial checkout.', 'initial checkout', "1 .data.rel.ro..Lanon.fa1024dea8a57585ef9816d3e28bb5d9.16 [['.text._ZN11chain_probe6decode17h730a5c16017e53ffE', 2290], ['.text._ZN11chain_probe6decode17h730a5c16017e53ffE', 2408]]", "4 .data.rel.ro..Lanon.fa1024dea8a57585ef9816d3e28bb5d9.14 [['.text.unlikely._ZN10serde_core2de5Error15unknown_variant17h0234dacbe3412c09E', 17]]", 'independent checkout', "1 .data.rel.ro..Lanon.a8e494f90aac2783848044e38f7f4c5e.16 [['.text._ZN11chain_probe6decode17h1e27887d64771cb2E', 2290], ['.text._ZN11chain_probe6decode17h1e27887d64771cb2E', 2408]]", "4 .data.rel.ro..Lanon.a8e494f90aac2783848044e38f7f4c5e.14 [['.text.unlikely._ZN10serde_core2de5Error15unknown_variant17h3d58733e2b2d8f81E', 17]]", 'Initial and independent records agree after replacing display hashes.', '$ sha256sum work/i3929-pair-b/{a,b}/probe.o', '05646f5b34918c2bb0109087771ced30ab651295f55736fa43e8c696220d936a  work/i3929-pair-b/a/probe.o', '05646f5b34918c2bb0109087771ced30ab651295f55736fa43e8c696220d936a  work/i3929-pair-b/b/probe.o', '$ python3 -B "$p/verify.py" "$w/a/probe.o" > "$w/a.normalized.json"', '$ python3 -B "$p/verify.py" "$w/b/probe.o" > "$w/b.normalized.json"', '$ cmp "$w/a.normalized.json" "$w/b.normalized.json"', '80a0962198768b87e3c01c1e73c2f6d4662f4e08a082170e26b3d893d2bbe973  work/i3929-pair-b/a.normalized.json', '80a0962198768b87e3c01c1e73c2f6d4662f4e08a082170e26b3d893d2bbe973  work/i3929-pair-b/b.normalized.json']

def validation_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_VALIDATION_LOG_EXACT else 'validation.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if validation_log_exact_mismatch(open(_exact_dir / 'validation.log').read().splitlines()):
    raise AssertionError('validation.log exact mismatch')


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
    assert b[:6] == b'\x7fELF\x02\x01' and struct.unpack_from('<HH', b, 16) == (kind, 62)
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
        assert stem == '.data.rel.ro..Lanon' and re.fullmatch('[0-9a-f]{32}', suffix)
        anon.add(suffix)
        obj['section'] = stem + '.<hash>.' + index
        for ref in obj['refs']:
            ref[0], count = re.subn(r'17h[0-9a-f]{16}E$', '17h<hash>E', ref[0])
            assert count == 1
    assert len(anon) == 1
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
            assert info & 0xffffffff == 1 and sym[1] == 3 and add == sym[4] == 0
            assert offset == 16*len(strings) and rows[sym[3]][0].startswith('.rodata.')
            text = body(sym[3])
            assert struct.unpack_from('<QQ', data, offset) == (0, len(text))
            strings.append(text.decode())
        if len(strings) == 4 or strings[0].startswith('variant index'):
            assert owner in readers
            out[str(len(strings))] = dict(section=rows[owner][0], raw=data.hex(), refs=readers[owner],
                                        rela=body(i).hex(), strings=strings)
    assert out['4']['strings'] == ['Local', 'Sandbox', 'Testnet', 'Mainnet']
    assert out['1']['strings'] == ['variant index 0 <= i < 4']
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
    assert va <= base <= va+length-n
    return node[off+base-va:off+base-va+n]


def check_slots(base, data, records, expected, fields):
    assert data == expected and len(records) == len(fields)
    for (slot, info, dest), (offset, to) in zip(records, fields):
        assert (slot, info, dest) == (base+offset, 8, to)


def check_body(src, target, base, fields, dests):
    linked = bytearray(src)
    for field, dest in zip(fields, dests, strict=True):
        offset = field['offset']
        assert field['width'] == 4 and field['addend'] == -4
        struct.pack_into('<i', linked, offset, dest-4-(base+offset))
    assert linked == target


def table(va, count):
    return [va+d for d, in struct.iter_unpack('<i', raw(va, count*4, '.rodata'))]


def run():
    global node, sec, controls
    controls = []
    node = mmap.mmap(handle.fileno(), 0, access=mmap.ACCESS_READ)
    assert digest(node) == SHA
    sec = {s[0]: s for s in sections(node, 3)}
    compiled = probe(sys.argv[1]) if len(sys.argv) == 2 else load(HERE/'records.json')['probe']
    out = dict(target=SHA, probe=compiled, windows={}, data={}, switches={}, controls=controls)
    # Two incoming edges, four residual windows and their four name readers.
    callers = {0x1ffce00: (444,J), 0x1ffdba0: (445,M)}
    rows = {}
    root = load('research/byte-windows.json')
    assert root['targets']['node115']['sha256'] == SHA
    paths = ['research/byte-windows/'+p+'.json' for p in
             ('fp-action-wire', 'fp-constants', 'dep-vendored-crates-01')]
    assert set(paths) <= set(root['shards'])
    for path in [None]+paths:
        for r in (load(path) if path else root)['windows']:
            if r['start'] in plan or r['start'] in VIS or r['start'] in callers:
                assert r['start'] not in rows and r['target'] == 'node115'
                rows[r['start']] = r
    assert set(rows) == plan.keys() | VIS.keys() | callers.keys()
    assert rows[M]['component'] == 'constants' and 'ethabi' in rows[J]['label']
    wanted = set(rows) | {d for v in plan.values() for d in v if 0x1419300 <= d < 0x63f0a00}
    wanted.update([0x26a1760, 0x26a1ab0, 0x5c4f180, 0x5c54c30])
    fdes = {}
    with subprocess.Popen(['readelf','-wf',NODE], stdout=subprocess.PIPE, text=True) as proc:
        for line in proc.stdout:
            if ' FDE ' in line and (m := re.search(r'pc=([\da-f]+)\.\.([\da-f]+)', line)):
                a, z = (int(x, 16) for x in m.groups())
                if a in wanted:
                    assert a not in fdes
                    fdes[a] = z
        assert proc.wait() == 0
    assert set(fdes) == wanted
    out['fde_ends'] = {hex(a):hex(z) for a,z in fdes.items()}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {}
    for base, r in sorted(rows.items()):
        assert r['end'] == fdes[base]
        n = r['end']-base
        target = raw(base, n)
        s = r['source']
        with open(s['path'],'rb') as f:
            f.seek(s['offset'])
            src = f.read(n)
        assert digest(target) == r['target_body_sha256'] and digest(src) == s['body_sha256']
        decoded = list(md.disasm(target, base))
        assert sum(i.size for i in decoded) == n
        ins.update((i.address, i) for i in decoded)
        result = dict(id=r['id'], source_sha256=digest(src), target_sha256=digest(target),
                      raw_equal=sum(x == y for x,y in zip(src,target)), size=n)
        out['windows'][hex(base)] = result
        if base in VIS:
            site = VIS[base]
            i = ins[site]
            assert src == target and i.mnemonic == 'lea' and site+i.size+i.disp == NAMES
            assert any(x.mnemonic == 'mov' and x.op_str.endswith(', 4')
                       for x in decoded if site < x.address <= site+12)
            result['xref'] = [hex(site), raw(site,18).hex(), hex(NAMES)]
            continue
        ref = r['relocations']
        fields = load(ref['path'])
        for key in ref['pointer']:
            fields = fields[key]
        if base in callers:
            off, dest = callers[base]
            assert dict(offset=off,width=4,kind=4,addend=-4) in fields
            i = ins[base+off-1]
            assert i.bytes[0] == 0xe8 and i.operands[0].imm == dest
            result['incoming_only'] = [off,hex(i.address),i.bytes.hex(),hex(dest)]
            continue
        expected = plan[base]
        check_body(src, target, base, fields, expected)
        result.update(source=src.hex(), target=target.hex(), fields=[])
        for k, (field, dest) in enumerate(zip(fields, expected)):
            off = field['offset']
            op = {4:'call', 2:'lea', 9:'call'}[field['kind']]
            i, = [x for x in decoded if x.address+x.size == base+off+4]
            assert i.mnemonic == op
            if field['kind'] == 4:
                assert i.bytes[0] == 0xe8 and i.operands[0].imm == dest
            else:
                assert 'rip' in i.op_str and i.address+i.size+i.disp == dest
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
        assert len(mask) == 4*len(fields)
        result['outside_equal'] = n-len(mask)
        assert all(target[i] == src[i] for i in range(n) if i not in mask)

    # Verify each switch in tag order, including the error arm (tag 4).
    for base, jt, stack in [(J, 0x5f2998, 0x58), (M, 0x5f29ac, 0x78)]:
        arms = table(jt, 5)
        assert len(set(arms)) == 5 and all(base <= x < fdes[base] and x in ins for x in arms)
        writes = []
        for tag, addr in enumerate(arms[:4]):
            assert raw(addr,5) == bytes([0x80,0x7c,0x24,stack,0x16])
            edge = ins[addr+5]
            assert edge.mnemonic == 'je'
            store = edge.operands[0].imm
            assert raw(store,4 if base == J else 5) == (b'\xc6\x43\x01' if base == J else b'\x66\xc7\x03\x09')+bytes([tag])
            writes.append(hex(store))
        out['switches'][hex(jt)] = dict(arms=list(map(hex,arms)), stores=writes, raw=raw(jt,20,'.rodata').hex())
    for guard, fail, jt, seed in [(0x1fa8e3f,0x1fa9018,0x5d7c94,MS),
                                  (0x1fa8ea6,0x1fa8faf,0x5d7c84,MS),
                                  (0x1fafeef,0x1fb0084,0x5d8ad8,JS),
                                  (0x1faff56,0x1fb005f,0x5d8ac8,JS)]:
        assert raw(guard,4) == b'\x48\x83\xf8\x03'
        branch, lea = ins[guard+4], ins[guard+10]
        assert branch.mnemonic == 'ja' and branch.operands[0].imm == fail
        assert lea.address+lea.size+lea.disp == jt
        arms = table(jt, 4)
        for tag, addr in enumerate(arms):
            assert addr in ins and seed <= addr < fdes[seed]
            assert ins[addr].operands[1].imm == (tag if seed == JS else tag*256+9)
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
            assert blob == text.encode()
            out['data'][hex(va)] = dict(raw=blob.hex(), text=text)
    for a, text in [(0x26a1760,b'unit'),(0x26a1ab0,b'variant identifier')]:
        code = raw(a,25)
        assert code[11:14] == b'\x48\x8d\x35' and code[18:] == b'\xba'+struct.pack('<I',len(text))+b'\xff\xe0'
        dest = a+18+struct.unpack_from('<i',code,14)[0]
        assert raw(dest,len(text),'.rodata') == text
        out['data'][hex(a)] = dict(raw=code.hex(), literal=hex(dest), text=text.decode())
    template = bytes.fromhex(compiled['template'])
    assert len(template) == 31 and raw(0x446a6b,31,'.rodata') == template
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
    assert raw(0x5ed221,24,'.rodata') == raw(0x5f3f8d,24,'.rodata')
    # Recheck whether these intervals already have data-window credit, one shard at a time.
    spans = [(NAMES,64),(RANGE,16),(0x5f3ef8,26),(0x5f3f8d,24),(0x446a6b,31)]
    registry = load('research/data-windows.json')
    assert registry['targets']['node115']['sha256'] == SHA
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
    assert record == load(HERE/'records.json')
    for base in plan:
        w = record['windows'][hex(base)]
        print(f"{base:#x}: {w['raw_equal']}/{w['size']} raw, {w['outside_equal']} outside fields,"
              f" {len(w['fields'])} fields checked, {w['size']}/{w['size']} conditional")
    print(f"{len(record['fde_ends'])} FDEs, 5 compiler slices, 3 vtables, 1 GOT, 6 switches,"
          f" {len(controls)} rejected controls")
