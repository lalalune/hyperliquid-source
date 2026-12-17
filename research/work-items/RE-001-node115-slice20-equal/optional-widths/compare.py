"""Compare all nine instructions of the tag 46 SIMD predicate, without masks."""
from pathlib import Path
import subprocess
import sys

import capstone

obj, raw = sys.argv[1:]
subprocess.run(['objcopy', '--dump-section', '.text.tag46='+raw, obj], check=True)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
node = Path('artifacts/node/115/hl-node').read_bytes()
start = 0x53792d3
target = list(md.disasm(node[start-4096:0x5379300-4096], start))
source = list(md.disasm(Path(raw).read_bytes(), 0, count=9))
if len(target) != 9 or [i.mnemonic for i in source] != [i.mnemonic for i in target]:
    raise ValueError('unexpected SIMD predicate')
pairs = list(zip(target, source))
for a, b in pairs:
    print(hex(a.address), a.bytes.hex(), hex(b.address), b.bytes.hex(), a.bytes == b.bytes)
equal = [i for i, (a, b) in enumerate(pairs) if a.bytes == b.bytes]
if equal != [2, 5, 6, 7, 8]:
    raise ValueError(equal)
print('complete instruction matches', len(equal), 'of 9, bytes in those instructions',
      sum(len(target[i].bytes) for i in equal), 'target extent', sum(i.size for i in target),
      'source extent', sum(i.size for i in source))
