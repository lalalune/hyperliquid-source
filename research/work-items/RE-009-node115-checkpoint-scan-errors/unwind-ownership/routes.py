"""RE-009 static checkpoint call-site ownership. Run from repository root."""
import hashlib
import json
from pathlib import Path
import sys
import capstone as cs

sys.path.insert(0, 'tools')
from bole_rate115 import load_image, SHA256
from foundation_lsda_call_site import parse_cie, parse_fde, decode_lsda

def check(ok, what):
    if not ok:
        raise ValueError(what)

def section(image, name):
    s = image.named[name]
    return image.blob[s['offset']:s['offset'] + s['size']], s['address']

def body(image, base):
    _, end = image.exact_fde(base)
    start = image.offset(base)
    return image.blob[start:start + end - base]

def analyze(image, base, offset):
    eh, va = section(image, '.eh_frame')
    gcc, ga = section(image, '.gcc_except_table')
    cie = offset + 4 - int.from_bytes(eh[offset+4:offset+8], 'little')
    check(cie == 0x39672c, 'CIE')
    record, _ = parse_fde(eh, offset+8, parse_cie(eh, cie+8, va), va)
    check((record['entry'], record['end']) == image.exact_fde(base), 'bounds')
    ptr = record['lsda']['value']
    table = decode_lsda(gcc, ptr, ga)
    print(hex(base), hex(record['end']), hex(ptr), table['header']['header_bytes_hex'],
          table['call_site_table_bytes_hex'])
    check(table['header']['lpstart_encoding'] == 255, 'LPStart')
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = body(image, base)
    ins = {i.address:i for i in md.disasm(code, base)}
    check(sum(i.size for i in ins.values()) == len(code), 'decode')
    routes = {}
    for s in table['call_sites']:
        lo = base + s['start_offset']
        hi = lo + s['byte_length']
        pad = int(s['landing_pad'], 16)
        check(lo in ins and (hi in ins or hi == record['end']), 'range')
        check(not pad or base+pad in ins, 'pad')
        calls = [i for a,i in ins.items() if lo <= a < hi and i.mnemonic == 'call']
        print('%x..%x -> %x action=%d' % (lo, hi, base+pad if pad else 0, s['action']),
              ' '.join('%x'%i.address for i in calls))
        for i in calls:
            check(i.address not in routes, 'overlap')
            routes[i.address] = (base+pad if pad else 0, s['action'])
    return routes, ins

def traces(ins, pc, stop, seen=()):
    check(pc not in seen and len(seen) < 80, 'unexpected cleanup cycle')
    i = ins[pc]
    seen += (pc,)
    if pc in stop:
        return {(pc,)}
    out = set()
    if i.mnemonic.startswith('j'):
        out |= traces(ins, i.operands[0].imm, stop, seen)
    if i.mnemonic != 'jmp':
        out |= traces(ins, pc+i.size, stop, seen)
    return {(pc,)+t for t in out} if i.mnemonic == 'call' else out

def match_source(image, bases):
    windows = json.loads(Path('research/byte-windows.json').read_text())['windows']
    for base in bases:
        w, = [w for w in windows if w['start'] == base]
        s = w['source']
        code = body(image, base)
        check(s['encoding'] == 'binary' and s['length'] == len(code), 'extent')
        with open(s['path'], 'rb') as f:
            f.seek(s['offset'])
            built = f.read(len(code))
        check(hashlib.sha256(built).hexdigest() == s['body_sha256'] and code == built, 'linked')
        print(w['id'], s['body_sha256'], len(code), 'raw equal')

def run():
    image = load_image()
    print('RE-009 Linux x86-64 node #115', SHA256, 'Capstone', cs.__version__, sys.version.split()[0])
    match_source(image, [0x44ddae0, 0x44e2d50, 0x392f780])
    r, i = analyze(image, 0x4468c20, 0x5fdde0)
    s, j = analyze(image, 0x4468e30, 0x5fde30)
    r.update(s)
    i.update(j)
    slots = image.relative()
    for a in [0x4468dbc,0x4468dff,0x44692a6,0x4469308,0x4469389,0x446993e,
              0x4469966,0x44699ac,0x44699ba,0x4468e20]:
        x = i[a]
        slot = a+x.size+x.operands[0].mem.disp
        print('%x via %x -> %x' % (a,slot,slots[slot]))
    for a,x in i.items():
        if 0x4468e0d <= a < 0x4468e26 or a >= 0x4469911:
            print('%x %s %s %s'%(a,x.bytes.hex(),x.mnemonic,x.op_str))
    def verify(routes):
        for a,d in [(0x4469971,0x44ddae0),(0x446997e,0x44e2d50),(0x4469990,0x392f780),
                    (0x44699b5,0x63f0a50),(0x4468e1b,0x63f0a50)]:
            check(i[a].mnemonic == 'call' and i[a].operands[0].imm == d, 'cleanup destination')
        check(routes[0x4468dbc] == (0,0), 'entry')
        check(routes[0x4468dff] == (0x4468e0d,0), 'error')
        check(traces(i,0x4468e0d,{0x4468e1b}) == {(0x4468e16,0x4468e1b)}, 'error drop')
        check(routes[0x4468e16] == (0x4468e20,1) and routes[0x4469990] == (0x44699ba,1), 'nested')
        for call,pad in [(0x44692a6,0x446992c),(0x4469308,0x4469923),(0x4469389,0x4469911),
                         (0x44693be,0x446994f),(0x4469535,0x446992a),(0x44696e3,0x4469925),
                         (0x4468ff1,0x4469985),(0x4468eae,0x4469948)]:
            check(routes[call] == (pad,0), 'ownership phase')
            expected = {(0x44699b5,),(0x44699ac,0x44699b5)}
            def prepend(site, optional=False):
                return ({(site,)+t for t in expected} | (expected if optional else set()))
            if pad != 0x4469948:
                expected = prepend(0x4469990)
                if pad != 0x4469985:
                    expected = prepend(0x446997e)
                    if pad != 0x4469925:
                        expected = prepend(0x4469971)
                        expected = prepend(0x4469966, True)
                        if pad in (0x446992c,0x4469923,0x4469911):
                            expected = prepend(0x446993e, True)
            check(traces(i,pad,{0x44699b5}) == expected, 'cleanup order')
    verify(r)
    for site in (0x4468dbc,0x4468dff,0x4468e16,0x4469990,0x44692a6,0x4469308,0x4469389,
                 0x44693be,0x4469535,0x44696e3,0x4468ff1,0x4468eae):
        try:
            verify({**r, site:(0x446994f if r[site][0] != 0x446994f else 0,0)})
        except ValueError:
            print(hex(site),'wrong ownership rejected')
        else:
            raise ValueError('mutation survived')
    print('PASS')

if __name__ == '__main__':
    run()
