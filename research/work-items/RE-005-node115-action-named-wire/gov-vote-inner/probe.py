"""GovVote, with the resolved hex helper and direct nonce writer."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path('research/work-items/RE-005-node115-action-named-wire/gov-propose-inner')))
from probe import r, replay


def votes():
    for k,nonce in enumerate([127,128,65535,65536,2**32,2**64-1]):
        st = bytearray(r.sa_ST_SIZE)
        st[0] = k
        st[32:64] = bytes(32) if not k else bytes(i*k%256 for i in range(32))
        r.put(st,64,8,nonce)
        st[72:74] = bytes([k%4,k%3])
        yield b'govVote',st,b'',()


replay(0x24119f0,[r.sa_TOHEX],votes,
       [(0x2411c37,0x48,0),(0x2411cea,0x20,0),(0x2411cfe,0x74,8)])
image = r.Image(Path('artifacts/node/115/hl-node').read_bytes())
assert image.word(r.sa_TOHEX_GOT)==r.sa_TOHEX
print('got',hex(r.sa_TOHEX_GOT),hex(r.sa_TOHEX))
for va,n in [(0x2411c08,28),(0x2411c33,11),(0x2411ce7,24)]:
    print('bytes',hex(va),image.code(va,n).hex())
