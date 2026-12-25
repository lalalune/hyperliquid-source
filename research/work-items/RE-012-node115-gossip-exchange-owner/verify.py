"""Owner check for three gossip RPC exchange windows of node 115 registered under transport.
Run from the repository root: python3 research/work-items/RE-012-node115-gossip-exchange-owner/verify.py
Needs artifacts/node/115/hl-node (git lfs pull). For each target FDE it prints every direct call or jump site and
every data word that points at it, with the registry window and component holding the site, then every
panic Location (file, line, column) and short .rodata string the body references by rip-relative address.
Verdict node-runtime: the body holds a node/src Location, or (drop glue without Locations) every registered
caller is node-runtime; in both cases no registered caller may be transport.
"""
import glob, json, struct, sys
from elftools.elf.elffile import ELFFile
B = 'artifacts/node/115/hl-node'
TARGETS = [0x2b69d20, 0x5a6a640, 0x2c8a330]
data = open(B, 'rb').read()
e = ELFFile(open(B, 'rb'))
secs = [(s['sh_addr'], s['sh_addr'] + s['sh_size'], s['sh_offset'], s.name) for s in e.iter_sections() if s['sh_addr']]
def sec(va):
    for a, b, o, n in secs:
        if a <= va < b:
            return n, o + va - a
    return None, None
rel = {}
for s in e.iter_sections():
    if s['sh_type'] == 'SHT_RELA':
        for r in s.iter_relocations():
            rel[r['r_offset']] = r['r_addend']
text = e.get_section_by_name('.text')
T0, Toff, TN = text['sh_addr'], text['sh_offset'], text['sh_size']
tb = data[Toff:Toff + TN]
wins = []
for f in sorted(glob.glob('research/byte-windows/*.json')):
    for w in json.load(open(f))['windows']:
        if w.get('target') == 'node115':
            wins.append((w['start'], w['end'], w['id'], w['component'], f.split('/')[-1]))
def holder(va):
    for s, n, i, c, f in wins:
        if s <= va < n:
            return (i, c)
    return ('unregistered', '-')
def rstr(va, n):
    nm, off = sec(va)
    if nm is None:
        return None
    b = data[off:off + n]
    return b.decode('utf-8', 'replace')
bad = 0
for T in TARGETS:
    own = [w for w in wins if w[0] == T][0]
    S, E = own[0], own[1]
    print('== window %s %#x..%#x %d B component %s (%s)' % (own[2], S, E, E - S, own[3], own[4]))
    sites = []
    for op in (b'\xe8', b'\xe9'):
        i = tb.find(op)
        while i != -1 and i + 5 <= TN:
            if T0 + i + 5 + struct.unpack('<i', tb[i + 1:i + 5])[0] == T:
                sites.append((T0 + i, 'call' if op == b'\xe8' else 'jmp'))
            i = tb.find(op, i + 1)
    for k, v in rel.items():
        if v == T:
            sites.append((k, 'slot'))
    comps = set()
    for a, kind in sorted(sites):
        h = holder(a) if kind != 'slot' else ('data slot %s' % sec(a)[0], '-')
        print('  site', hex(a), kind, h[0], h[1])
        if h[1] != '-':
            comps.add(h[1])
    print('  registered site components:', ','.join(sorted(comps)) or 'none')
    body = tb[S - T0:E - T0]
    files = {}
    strs = []
    for i in range(len(body) - 7):
        if body[i] in (0x48, 0x4c) and body[i + 1] == 0x8d and (body[i + 2] & 0xc7) == 5:
            va = S + i + 7 + struct.unpack('<i', body[i + 3:i + 7])[0]
            nm, off = sec(va)
            if nm == '.data.rel.ro' and va in rel:
                ln = struct.unpack('<Q', data[off + 8:off + 16])[0]
                line, col = struct.unpack('<II', data[off + 16:off + 24])
                if 0 < ln < 200:
                    s = rstr(rel[va], ln)
                    if s and s.endswith('.rs'):
                        files.setdefault(s, set()).add('%d:%d' % (line, col))
            elif nm == '.rodata':
                s = rstr(va, 48)
                p = s.split('\x00')[0]
                if len(p) >= 12 and all(32 <= ord(c) < 127 for c in p[:12]) and ('gossip' in p or 'rpc' in p):
                    strs.append(p[:48])
    for fn in sorted(files):
        print('  location', fn, ' '.join(sorted(files[fn])))
    for s in sorted(set(strs)):
        print('  string', repr(s))
    node_loc = [f for f in files if f.startswith('node/src/')]
    verdict = 'node-runtime' if (node_loc or comps == {'node-runtime'}) and 'transport' not in comps else 'UNPROVEN'
    print('  node/src Locations:', len(node_loc), 'verdict:', verdict)
    bad += verdict != 'node-runtime'
sys.exit(1 if bad else 0)
