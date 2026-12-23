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
    assert f+8+delta == va
    b = im.get('.text', va, n)
    print('fde', hex(va), hex(f), n, sha256(b).hexdigest())
    return b


def rust(va, b):
    r = records[va]
    p = r['source_offset']
    assert r['end'] == va+len(b)
    obj = blob[p:p+len(b)]
    assert sha256(obj).hexdigest() == r['source_body_sha256']
    fields = {}
    mask = set()
    for x, ref in zip(r['relocations'], r['refers'], strict=True):
        off = x['offset']
        assert x['width'] == 4 and x['addend'] == -4 and 0 <= off <= len(b)-4
        fields[off] = x['kind'], ref
        mask.update(range(off, off+4))
    assert len(mask) == len(r['refers'])*4
    diff = {i for i, v in enumerate(obj) if v != b[i]}
    assert diff <= mask
    print('rust', r['symbol'], p, r['source_body_sha256'], 'raw', len(b)-len(diff),
          'fixed', len(b)-len(mask), 'fields', *fields)
    return fields


def decode(b, va):
    code = list(cs.disasm(b, va))
    assert sum(i.size for i in code) == len(b)
    return code


def direct(i):
    assert i.bytes[0] == 0xe8
    return i.operands[0].imm


def rip(i):
    assert 'rip' in i.op_str
    return i.address + i.size + i.disp


def compare(a, b, left, right, fields):
    x, y = decode(left, a), decode(right, b)
    assert len(x) == 171 and len(y) == 173
    print('target', right.hex())
    # The end call consumes a separate copy of the 16-byte Compound.
    assert [i.mnemonic+' '+i.op_str for i in y[143:146]] == [
        'movups xmm0, xmmword ptr [rsp + 8]', 'movaps xmmword ptr [rsp + 0x20], xmm0',
        'lea rdi, [rsp + 0x20]']
    yi = y[:143]+y[145:]
    branches = 0
    seen = []
    for k, (s, t) in enumerate(zip(x, yi, strict=True)):
        prefix = (k, hex(s.address), hex(t.address), s.bytes.hex(), t.bytes.hex())
        if s.mnemonic.startswith('j'):
            assert s.mnemonic == t.mnemonic
            idx = [z.address for z in x].index(s.operands[0].imm)
            assert t.operands[0].imm == y[idx+(2 if idx > 143 else 0)].address
            print(*prefix, 'branch', s.mnemonic, idx)
            branches += 1
        elif s.mnemonic == 'call' or 'rip' in s.op_str:
            indirect = 'rip' in s.op_str
            offset = s.address-a+s.size-4
            kind, ref = fields[offset]
            assert kind == (2 if s.mnemonic == 'lea' else 9 if indirect else 4)
            assert s.bytes[:-4] == t.bytes[:-4]
            resolve = rip if indirect else direct
            u, v = resolve(s), resolve(t)
            if ref[0] == 'bytes':
                assert im.get('.rodata', u, 1) == im.get('.rodata', v, 1) == bytes.fromhex(ref[1])
            elif kind == 9 or ref[1] == '_Unwind_Resume' or (ref[1] or '').endswith('decimal'):
                assert u == v
            seen.append(offset)
            print(*prefix, 'reference', hex(u), hex(v), ref)
        elif s.op_str == 'rdi, rsp':
            assert s.mnemonic == 'mov' and t.mnemonic == 'lea'
            assert t.op_str == ('rdi, [rsp + 0x20]' if k == 143 else 'rdi, [rsp + 8]')
            print(*prefix, 'compound', t.op_str)
        elif '[rsp' in s.op_str:
            old = s.disp
            new = old+8 if old < 16 else old+48 if old < 104 else old-96
            def slot(d):
                return '[rsp]' if d == 0 else '[rsp + '+(str(d) if d < 10 else hex(d))+']'
            assert s.mnemonic == t.mnemonic and slot(old) in s.op_str
            assert s.op_str.replace(slot(old), slot(new)) == t.op_str
            print(*prefix, 'stack', s.op_str, t.op_str)
        else:
            assert s.bytes == t.bytes, prefix
    assert seen == list(fields)
    print('branches', branches, 'references', len(seen))


if __name__ == '__main__':
    a, b = 0x3be3290, 0x2893980
    parent = 0x291df40
    original = body(parent)
    refs = rust(parent, original)
    assert 'ModifyAction$GT$9serialize' in records[parent]['symbol']
    assert refs[239] == (4, ['symbol', records[a]['symbol']])
    for va, dest in [(parent, b), (0x3c26000, a)]:
        raw = original if va == parent else body(va)
        assert len(raw) == 660
        code = {i.address-va: i for i in decode(raw, va)}
        assert direct(code[238]) == dest
        name = rip(code[155])
        assert im.get('.rodata', name, 5) == b'order'
        print('order', hex(name), hex(va+238), code[238].bytes.hex(), hex(dest))
    left, right = body(a), body(b)
    assert (len(left), len(right)) == (715, 761)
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
