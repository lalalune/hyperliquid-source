"""Check for duplicate #115 FDEs using only the linked object's relocation offsets."""
from insert import HERE, ROOT, Image, VACANT, DROP_A, DROP_B, PAIR, digest, json, require, v
from byte_progress import compare

data = (ROOT/'artifacts/node/115/hl-node').read_bytes()
require(digest(data) == v.SHA, 'node')
node = Image(data, True)
records = json.loads((HERE/'records.json').read_text())['records']
print('RE-010 #3917 #115', v.SHA)
for r in records:
    t = r['node']['start']
    if t not in (VACANT, PAIR, DROP_A, DROP_B):
        continue
    y, fields = bytes.fromhex(r['source']), r['relocations']
    peers = []
    for a, frame in sorted(node.frames.items()):
        if a+len(y) != frame['end']:
            continue
        x = node.read(a, len(y))
        # No call-target constraint in this layout scan.
        if compare(y, x, fields)['relocation_qualified']:
            peers.append(a)
    require(t in peers, 'self')
    if t == VACANT:
        require(peers == [t], 'insertion twin')
    if t == PAIR:
        require(0x4531700 in peers, 'pair representative')
    if t in (DROP_A, DROP_B):
        require(DROP_A in peers and DROP_B in peers, 'drop pair')
    print(hex(t), len(peers), 'layout peers including self', *map(hex, peers))
