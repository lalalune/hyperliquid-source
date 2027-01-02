"""Check the caller consequence of omitting ScheduleCancel's visitor suffix."""
from contextlib import redirect_stdout
from hashlib import sha256
from pathlib import Path
import io
import json
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
with redirect_stdout(io.StringIO()) as log:
    import links as target
if not (log.getvalue() == Path(target.__file__).with_name('links.log').read_text()):
    raise AssertionError()
print('node115', sha256(target.data).hexdigest(), 'visitor replay OK')
base = Path('research/work-items/RE-002-node115-deps-wave-content')
index = (base/'census.json').read_bytes()
if not (sha256(index).hexdigest() == '6f304ac2343c3f878864cfd2a1da288ee860a12007f606cf445715cbfe71f947'):
    raise AssertionError()
records = {r['start']: r for r in json.loads(index)['records']}
text = target.secs['.text']
va = text['address']
buf = target.read('.text', va, text['size'])
for start, visitor, fmt in [(0x2024570, 0x2888ab0, 0x2e31fb0),
                            (0x3a7d0d0, 0x445c3e0, 0x46f32c0)]:
    r = records[start]
    size = r['end'] - start
    if not (size == 1836 and target.fde[start]['end'] == r['end']):
        raise AssertionError()
    raw = target.read('.text', start, size)
    off = r['source_offset']
    src = (base/'bodies.bin').read_bytes()[off:off+size]
    print(r['id'], hex(target.fde[start]['fde']), r['build'], off)
    for body, key in [(raw, 'target_body_sha256'), (src, 'source_body_sha256')]:
        if not (sha256(body).hexdigest() == r[key]):
            raise AssertionError()
        print(key, r[key])
    masks = r['relocations']
    result = target.compare(src, raw, masks)
    if not (result['relocation_qualified'] and result['raw_equal_bytes'] == 1614):
        raise AssertionError()
    if not (result['equal_non_relocation_bytes'] == 1588):
        raise AssertionError()
    print('raw 1614/1836; equal outside masks 1588/1588; mask offsets (4 bytes each)',
          [m['offset'] for m in masks])
    if not (all(m['width'] == 4 for m in masks)):
        raise AssertionError()
    hits = []
    pos = -1
    while (pos := buf.find(b'\xe8', pos+1, len(buf)-4)) != -1:
        if va+pos+5+struct.unpack_from('<i', buf, pos+1)[0] == visitor:
            hits.append(va+pos)
    anchor = start+0x4e6
    if not (hits == [anchor, anchor+155]):
        raise AssertionError()
    code = {i.address-anchor:i for i in target.md.disasm(raw, start)}
    if not (sum(i.size for i in code.values()) == size):
        raise AssertionError()
    for k,i in code.items():
        if -6 <= k <= 184:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    def edge(k, op, dst):
        i = code[k]
        if not (i.mnemonic == op and i.operands[0].imm == dst):
            raise AssertionError()
        if not (dst in target.fde or dst-anchor in code):
            raise AssertionError()
    for k in (0,155):
        edge(k,'call',visitor)
        if not (any(m['offset']==anchor+k+1-start and m['kind']==4 for m in masks)):
            raise AssertionError()
    edge(5,'jmp',anchor+18)
    edge(21,'jmp',anchor+65)
    edge(70,'call',code[70].operands[0].imm)
    if not (code[70].operands[0].imm in target.fde):
        raise AssertionError()
    edge(166,'je',anchor+75)
    edge(184,'jmp',anchor+75)
    for k, b in [(18,'4989c7'), (160,'4989c7'), (163,'4d85e4'), (75,'4d85ff'),
                 (96,'48c744244004000000')]:
        if not (code[k].bytes.hex() == b):
            raise AssertionError()
    edge(78,'jne',anchor-292)
    for k, lit in [(84,b'time'), (122,b'\x11duplicate field \x60\xc0\x01\x60\0')]:
        addr = target.rip(code[k], 'rax' if k==84 else 'rdi')
        if not (target.read('.rodata',addr,len(lit)) == lit):
            raise AssertionError()
        print(hex(addr),lit)
    edge(134,'call',fmt)
    edge(142,'jmp',anchor-292)
    if not (code[139].bytes.hex() == '4989c7'):
        raise AssertionError()
    for k in (1,79):
        bad = bytearray(raw)
        bad[anchor-start+k] ^= 1
        ok = target.compare(src,bad,masks)['relocation_qualified']
        if not (ok == (k==1)):
            raise AssertionError()
        if ok:
            call = next(target.md.disasm(bytes(bad[anchor-start:]),anchor))
            if not (call.operands[0].imm != visitor and call.operands[0].imm not in target.fde):
                raise AssertionError()
            print('redirect',hex(call.operands[0].imm),'masked pass, FDE failure')
        else:
            print('inverted result branch rejected')
