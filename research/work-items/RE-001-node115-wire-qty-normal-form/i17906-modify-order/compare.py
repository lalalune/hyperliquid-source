"""Compare two Order paths reached by ModifyAction, statically."""
from hashlib import sha256
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'i17906-writer-growth'))
from growth import Image, cs, unpack_from

if not __debug__:
    raise RuntimeError('assertions required')
im = Image('node')
archive = Path('research/work-items/RE-010-alt-action-serializers')
blob = (archive / 'bodies.bin').read_bytes()
meta = (archive / 'comparison.json').read_bytes()
print('archive', sha256(blob).hexdigest(), sha256(meta).hexdigest())
records = {r['start']: r for r in json.loads(meta)['records']}


def body(va):
    f = im.index[va]
    delta, n = unpack_from('<iI', im.get('.eh_frame', f+8, 8))
    if not (f+8+delta == va):
        raise AssertionError()
    b = im.get('.text', va, n)
    print('fde', hex(va), hex(f), n, sha256(b).hexdigest())
    return b


def rust(va, b):
    r = records[va]
    p = r['source_offset']
    if not (r['end'] == va+len(b)):
        raise AssertionError()
    obj = blob[p:p+len(b)]
    if not (sha256(obj).hexdigest() == r['source_body_sha256']):
        raise AssertionError()
    fields = {}
    mask = set()
    for x, ref in zip(r['relocations'], r['refers'], strict=True):
        off = x['offset']
        if not (x['width'] == 4 and x['addend'] == -4 and 0 <= off <= len(b)-4):
            raise AssertionError()
        fields[off] = x['kind'], ref
        mask.update(range(off, off+4))
    if not (len(mask) == len(r['refers'])*4):
        raise AssertionError()
    diff = {i for i, v in enumerate(obj) if v != b[i]}
    if not (diff <= mask):
        raise AssertionError()
    print('rust', r['symbol'], p, r['source_body_sha256'], 'raw', len(b)-len(diff),
          'fixed', len(b)-len(mask), 'fields', *fields)
    return fields


def decode(b, va):
    code = list(cs.disasm(b, va))
    if not (sum(i.size for i in code) == len(b)):
        raise AssertionError()
    return code


def direct(i):
    if not (i.bytes[0] == 0xe8):
        raise AssertionError()
    return i.operands[0].imm


def rip(i):
    if not ('rip' in i.op_str):
        raise AssertionError()
    return i.address + i.size + i.disp


def compare(a, b, left, right, fields):
    x, y = decode(left, a), decode(right, b)
    if not (len(x) == 171 and len(y) == 173):
        raise AssertionError()
    print('target', right.hex())
    # The end call consumes a separate copy of the 16-byte Compound.
    if not ([i.mnemonic+' '+i.op_str for i in y[143:146]] == [
        'movups xmm0, xmmword ptr [rsp + 8]', 'movaps xmmword ptr [rsp + 0x20], xmm0',
        'lea rdi, [rsp + 0x20]']):
        raise AssertionError()
    yi = y[:143]+y[145:]
    branches = 0
    seen = []
    for k, (s, t) in enumerate(zip(x, yi, strict=True)):
        prefix = (k, hex(s.address), hex(t.address), s.bytes.hex(), t.bytes.hex())
        if s.mnemonic.startswith('j'):
            if not (s.mnemonic == t.mnemonic):
                raise AssertionError()
            idx = [z.address for z in x].index(s.operands[0].imm)
            if not (t.operands[0].imm == y[idx+(2 if idx > 143 else 0)].address):
                raise AssertionError()
            print(*prefix, 'branch', s.mnemonic, idx)
            branches += 1
        elif s.mnemonic == 'call' or 'rip' in s.op_str:
            indirect = 'rip' in s.op_str
            offset = s.address-a+s.size-4
            kind, ref = fields[offset]
            if not (kind == (2 if s.mnemonic == 'lea' else 9 if indirect else 4)):
                raise AssertionError()
            if not (s.bytes[:-4] == t.bytes[:-4]):
                raise AssertionError()
            resolve = rip if indirect else direct
            u, v = resolve(s), resolve(t)
            if ref[0] == 'bytes':
                if not (im.get('.rodata', u, 1) == im.get('.rodata', v, 1) == bytes.fromhex(ref[1])):
                    raise AssertionError()
            elif kind == 9 or ref[1] == '_Unwind_Resume' or (ref[1] or '').endswith('decimal'):
                if not (u == v):
                    raise AssertionError()
            seen.append(offset)
            print(*prefix, 'reference', hex(u), hex(v), ref)
        elif s.op_str == 'rdi, rsp':
            if not (s.mnemonic == 'mov' and t.mnemonic == 'lea'):
                raise AssertionError()
            if not (t.op_str == ('rdi, [rsp + 0x20]' if k == 143 else 'rdi, [rsp + 8]')):
                raise AssertionError()
            print(*prefix, 'compound', t.op_str)
        elif '[rsp' in s.op_str:
            old = s.disp
            new = old+8 if old < 16 else old+48 if old < 104 else old-96
            def slot(d):
                return '[rsp]' if d == 0 else '[rsp + '+(str(d) if d < 10 else hex(d))+']'
            if not (s.mnemonic == t.mnemonic and slot(old) in s.op_str):
                raise AssertionError()
            if not (s.op_str.replace(slot(old), slot(new)) == t.op_str):
                raise AssertionError()
            print(*prefix, 'stack', s.op_str, t.op_str)
        else:
            if not (s.bytes == t.bytes):
                raise AssertionError(prefix)
    if not (seen == list(fields)):
        raise AssertionError()
    print('branches', branches, 'references', len(seen))


if __name__ == '__main__':
    a, b = 0x3be3290, 0x2893980
    parent = 0x291df40
    original = body(parent)
    refs = rust(parent, original)
    if not ('ModifyAction$GT$9serialize' in records[parent]['symbol']):
        raise AssertionError()
    if not (refs[239] == (4, ['symbol', records[a]['symbol']])):
        raise AssertionError()
    for va, dest in [(parent, b), (0x3c26000, a)]:
        raw = original if va == parent else body(va)
        if not (len(raw) == 660):
            raise AssertionError()
        code = {i.address-va: i for i in decode(raw, va)}
        if not (direct(code[238]) == dest):
            raise AssertionError()
        name = rip(code[155])
        if not (im.get('.rodata', name, 5) == b'order'):
            raise AssertionError()
        print('order', hex(name), hex(va+238), code[238].bytes.hex(), hex(dest))
    left, right = body(a), body(b)
    if not ((len(left), len(right)) == (715, 761)):
        raise AssertionError()
    fields = rust(a, left)
    compare(a, b, left, right, fields)
    from contextlib import redirect_stdout
    from io import StringIO
    ops = decode(right, b)
    for label, i in [('price slot', ops[14]), ('size call', ops[18]),
                     ('price key', ops[101]), ('end copy', ops[144]),
                     ('conditional', next(i for i in ops if i.mnemonic == 'je'))]:
        bad = bytearray(right)
        pos = i.address-b+i.size-1
        if label in ('price key', 'size call', 'conditional'):
            pos = i.address-b+(i.disp_offset or i.imm_offset)
        bad[pos] ^= 1
        try:
            with redirect_stdout(StringIO()):
                compare(a, b, left, bytes(bad), fields)
        except AssertionError:
            print('rejected', label, hex(b+pos), hex(right[pos]), hex(bad[pos]))
        else:
            raise RuntimeError(label)
