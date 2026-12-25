"""Owner check for the gossip RPC exchange future drop 0x5a41000 in node 115.
Run from the repository root: python3 research/work-items/RE-012-node115-exchange-drop-owner/verify.py
Needs artifacts/node/115/hl-node (git lfs pull). Prints every direct call or jump site, the registry window that holds it
and that window's component, and checks the model that rebuilt the drop defines the future in node code.
"""
import glob, json, struct, sys
from elftools.elf.elffile import ELFFile
B = 'artifacts/node/115/hl-node'
T = 0x5a41000
data = open(B, 'rb').read()
e = ELFFile(open(B, 'rb'))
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
            return '%s %s %s' % (i, c, f)
    return 'unregistered'
calls = []
for op in (b'\xe8', b'\xe9'):
    i = tb.find(op)
    while i != -1 and i + 5 <= TN:
        if T0 + i + 5 + struct.unpack('<i', tb[i + 1:i + 5])[0] == T:
            calls.append(T0 + i)
        i = tb.find(op, i + 1)
calls.sort()
own = [w for w in wins if w[0] == T]
print('window', own[0][2], 'component', own[0][3], own[0][4])
for c in calls:
    print('caller', hex(c), 'call' if tb[c - T0] == 0xe8 else 'jmp', holder(c))
comps = sorted(set(holder(c).split(' ')[1] for c in calls if holder(c) != 'unregistered'))
print('direct callers', len(calls), 'registered caller components', ','.join(comps))
src = open('research/work-items/RE-012-i3911-exchange-future-drops/user/src/gossip_rpc_client.rs').read()
lib = open('research/work-items/RE-012-i3911-exchange-future-drops/user/src/lib.rs').read()
ok = 'pub fn exchange' in src and 'pub mod gossip_rpc_client' in lib
print('model defines exchange in user crate gossip_rpc_client.rs:', ok)
inv = open('research/work-items/RE-012-node115-transport-function-inventory/reassigned.tsv').read()
ok2 = '0x5a6a640' in inv and 'node-runtime' in inv.split('0x5a6a640', 1)[1].split('\n', 1)[0]
print('exchange poll 0x5a6a640 reviewed as node-runtime:', ok2)
bad = 'transport' in comps
print('verdict:', 'node-runtime' if ok and ok2 and not bad else 'UNPROVEN')
sys.exit(0 if ok and ok2 and not bad else 1)
