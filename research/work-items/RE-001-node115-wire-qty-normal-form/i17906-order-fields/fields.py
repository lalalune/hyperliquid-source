"""Resolve two same-shape serde_json writers at the unmatched Order site."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'i17906-modify-order'))
from compare import body, decode, direct, rip, rust, im, records, blob


def at(va, raw):
    return {i.address: i for i in decode(raw, va)}


def field(va, raw, key, entry, source):
    if not (len(raw) == 55):
        raise AssertionError()
    fixed = set(range(55)) - {j for p in (11, 21, 46) for j in range(p, p+4)}
    if not (all(raw[j] == source[j] for j in fixed)):
        raise AssertionError()
    code = at(va, raw)
    name = rip(code[va+8])
    if not (im.get('.rodata', name, 1) == key):
        raise AssertionError()
    jump = code[va+20]
    if not (jump.mnemonic == 'jmp' and jump.operands[0].imm == entry):
        raise AssertionError()
    slot = rip(code[va+44])
    if not (slot == 0x64e0b08 and im.rel[slot] == (8, 0x5c54800)):
        raise AssertionError()
    return name, sum(x == y for x, y in zip(raw, source, strict=True))


order = at(0x2893980, body(0x2893980))
if not (order[0x2893bd7].mnemonic == 'je'):
    raise AssertionError()
if not (order[0x2893bd7].operands[0].imm == 0x2893bf7):
    raise AssertionError()
for site, va, key, entry, model in [
        (0x2893bc3, 0x293ad50, b't', 0x2598f40, 0x293aea0),
        (0x2893be6, 0x293bc40, b'c', 0x2595e40, 0x3d2cf00)]:
    if not (direct(order[site]) == va):
        raise AssertionError()
    r = records[model]
    refs = rust(model, body(model))
    if not (refs == {11: (2, ['bytes', key.hex()]),
                    21: (4, ['symbol', '_ZN10serde_core3ser12SerializeMap15serialize_entry']),
                    46: (9, ['symbol', '_ZN10serde_json5error5Error6syntax'])}):
        raise AssertionError()
    p = r['source_offset']
    source = blob[p:p+55]
    raw = body(va)
    name, count = field(va, raw, key, entry, source)
    print('site', hex(site), order[site].bytes.hex(), 'key', hex(name), key,
          'entry', hex(entry), 'error GOT 0x64e0b08 -> 0x5c54800',
          'raw', count, 'fixed 43', raw.hex())
    for off in (3, 11, 21, 46):
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            field(va, bytes(bad), key, entry, source)
        except AssertionError:
            print('rejected', hex(va+off), hex(bad[off]))
        else:
            raise RuntimeError(off)

t = body(0x2598f40)
ops = decode(t, 0x2598f40)
if not (t[14:17].hex() == '4889cd'):
    raise AssertionError()
if not (t[79:85].hex() == '807d09027536'):
    raise AssertionError()
print('type', t.hex())
for text, length, helper in [(b'limit', 'ecx, 5', 0x2506770),
                             (b'trigger', 'edx, 7', 0x25bf330),
                             (b'tif', 'edx, 3', 0x26077c0)]:
    k, = [j for j, i in enumerate(ops) if i.mnemonic == 'lea' and 'rip -' in i.op_str
          and im.get('.rodata', rip(i), len(text)) == text]
    call = next(j for j in ops[k+1:k+6] if j.mnemonic == 'call')
    if not (direct(call) == helper):
        raise AssertionError()
    if not (any(j.mnemonic == 'mov' and j.op_str == length and j.address < call.address
               for j in ops[k+1:k+6])):
        raise AssertionError()
    print('literal', hex(ops[k].address), hex(rip(ops[k])), text, length, hex(call.address), hex(helper))

c = body(0x2595e40)
refs = rust(0x2595e40, c)
if not (c[9:12].hex() == '4989ce' and c[74:83].hex() == '41803e00743549ffc6'):
    raise AssertionError()
if not (c[105:121].hex() == 'be22000000b9100000004c89f24989d8'):
    raise AssertionError()
if not (refs[122] == (4, ['symbol', records[0x2630fd0]['symbol']])):
    raise AssertionError()
if not (records[0x2630fd0]['symbol'].endswith('3hex13serialize_raw')):
    raise AssertionError()
if not (direct(at(0x2595e40, c)[0x2595eb9]) == 0x2630fd0):
    raise AssertionError()
print('optional', c.hex())
serializer = body(0x2630fd0)
hex_refs = rust(0x2630fd0, serializer)
if not (hex_refs[18][0] == 9 and hex_refs[18][1][1].endswith('3hex10to_hex_raw')):
    raise AssertionError()
if not (serializer[8:16].hex() == '4885c974534531c0'):
    raise AssertionError()
slot = rip(at(0x2630fd0, serializer)[0x2630fe0])
leaf = im.resolve(slot)
if not (leaf == 0x2eabb50):
    raise AssertionError()
print('serializer', serializer.hex())
raw_hex = body(leaf)
hits = [i for i in decode(raw_hex, leaf) if 'rip -' in i.op_str and rip(i) == 0x455d40]
if not (len(hits) == 2):
    raise AssertionError()
digits = im.get('.rodata', 0x455d40, 16)
if not (digits == b'0123456789abcdef'):
    raise AssertionError()
for i in hits:
    print('digits', hex(i.address), i.bytes.hex(), hex(rip(i)), digits)

# Trace the split 17-byte optional field, including its final payload byte.
for va, expected in [
        (0x2893994, '4989fe'),
        (0x2893a03, '410f10060f29442470'),
        (0x2893a0c, '410fb6463488842496000000'),
        (0x2893a18, '410f1046240f11842486000000'),
        (0x2893a33, '0fb6ac2486000000'),
        (0x2893bb9, '488d742470488d7c2408'),
        (0x2893bd4, '4084ed741e'),
        (0x2893bd9, '488db42486000000488d7c2408')]:
    data = im.get('.text', va, len(expected)//2)
    if not (data.hex() == expected):
        raise AssertionError()
    for i in decode(data, va):
        if not (i.address in order):
            raise AssertionError()
        print('layout', hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
if not (raw_hex[18:23] == bytes.fromhex('66c7073078')):
    raise AssertionError()
if not (raw_hex[52:57] == bytes.fromhex('4584d87514')):
    raise AssertionError()
print('prefix and skip condition', raw_hex[:57].hex())
