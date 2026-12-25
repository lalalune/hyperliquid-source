"""Key strings and direct calls of 0x22e0850, the out-of-line result writer of 0x260b360 (observation only)."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
import capstone, rebuild as r
image = r.Image((r.ROOT / 'artifacts/node/115/hl-node').read_bytes())
start = 0x22e0850; body = image.body(start)
insns = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(body, start))
for i, x in enumerate(insns):
    if x.mnemonic == 'lea' and 'rip' in x.op_str:
        n = next((int(y.op_str.split(',')[1], 0) for y in insns[i + 1:i + 3] if y.mnemonic == 'mov' and y.op_str.split(',')[0] in ('ecx', 'edx')), None)
        d = x.op_str.split('rip')[1].strip(' ]').replace(' ', ''); a = x.address + x.size + int(d, 0) if d else None
        if n and a: print(hex(x.address), image.at(a, n))
    if x.mnemonic == 'call' and x.op_str.startswith('0x'): print(hex(x.address), 'call', x.op_str)
