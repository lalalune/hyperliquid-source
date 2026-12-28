"""Export detached inputs after the existing offline instruction probes."""
import sys
from pathlib import Path
import hashlib
import capstone

sys.path.insert(0, 'research/work-items/RE-010-node115-action-delay-seconds')
import probes as p

image = p.model.load_image(expected=p.TARGET)
print(p.TARGET, sys.version.split()[0], capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for start in (0x36c3030, 0x3becda0):
    _, end = image.exact_fde(start)
    offset = image.offset(start)
    body = image.blob[offset:offset+end-start]
    print(hex(start), hex(end), hashlib.sha256(body).hexdigest())
    for i in md.disasm(body, start):
        if start == 0x36c3030 or 0x3bece51 <= i.address <= 0x3becf75:
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+" "+i.op_str).rstrip())
probe = p.Probe(image)
lines = []
for args in p.cases():
    index, depth = args[:2]
    _, tag, bits = probe.run(*args)
    get = probe.rig.m.memory.bytes_at
    leaf = get(p.ACT+depth*256, 96)
    rows = get(p.ROWS, len(args[-1])*(80 if index == 2 else 56)) if index in (2,14) else b''
    repeat = 1
    if len(args[-1]) > 2:
        repeat = len(args[-1])
        first = rows[:len(rows)//repeat]
        assert rows == first*repeat
        rows = first
    lines.append(f'{depth} {get(p.CFG,56).hex()} {leaf.hex()} {repeat} {rows.hex() or "-"} {tag} {bits}')
assert len(lines) == 331
Path(__file__).with_name('inputs.txt').write_text('\n'.join(lines)+'\n', encoding="utf-8")
print('target cases',len(lines))
