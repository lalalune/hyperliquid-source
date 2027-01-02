"""Place the handler reached from bridge message conversion cleanup."""
import struct
import sys
from pathlib import Path

import capstone
import base as b

t, entry = b.t, b.entry
ro = b.section('.rodata')
start = b.sections['.rodata']['address']
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
ins = list(md.disasm(t.body(entry), entry))
assert sum(i.size for i in ins) == 1439
pcs = {i.address for i in ins}


def literal(data):
    assert ro.count(data) == 1
    va = start + ro.index(data)
    assert t.at(va, len(data)) == ('.rodata', data)
    print('unique data', hex(va), data.hex())
    return va


def dispatch(obj, rels):
    name = '.rodata.rust_eh_personality'
    raw = b.objects(obj)[1][name]
    assert raw == bytes(148)
    rows = list(b.refs(obj, name))
    assert [x[0] for x in rows] == list(range(0, 148, 4))
    bases = sorted(r['addend']+4 for r in rels if r['symbol'] == name)
    assert bases == [0, 24, 76, 128]
    # In the first entry S+A-P, S and A are known. Search aligned P.
    first = entry + rows[0][2]
    candidates = [start+4*i for i,(delta,) in enumerate(struct.iter_unpack('<i', ro[:len(ro)//4*4]))
                  if start+4*i+delta == first]
    print('first row candidates', list(map(hex, candidates)))
    def place(table):
        return b''.join(struct.pack('<i', entry+add-table-off) for off,_,add,_,_ in rows)
    va, = [p for p in candidates if t.at(p, 148) == ('.rodata', place(p))]
    data = place(va)
    print(name, hex(va), raw.hex(), 'placed', data.hex(), 'target', t.at(va,148)[1].hex(),
          'raw equal', data.count(0))
    for off, kind, add, symbol, sec in rows:
        assert kind == 2 and sec == '.text.rust_eh_personality' and symbol == ''
        group = max(g for g in bases if g <= off)
        pc = va + group + struct.unpack_from('<i', data, off)[0]
        assert pc in pcs
        print('PC32 row', off, 'addend', add, 'group', group, 'destination', hex(pc))
        bad = bytearray(data)
        bad[off] ^= 1
        assert bad != t.at(va,148)[1]
    assert place(va+4) != data
    return name, va


def place(va, body, rels, bindings):
    target = t.body(va)
    assert len(body) == len(target)
    placed = bytearray(body)
    print('FDE', hex(va), hex(t.fde[va]), 'raw', body.hex(), 'target', target.hex())
    for r in rels:
        key, off, add = r['symbol'], r['offset'], r['addend']
        dest = bindings[key]
        assert r['kind'] == (2 if key.startswith('.') else 9)
        assert r['width'] == 4 and body[off:off+4] == bytes(4)
        value = dest + add - va - off
        print('RELA', off, r['kind'], key, hex(dest), add, value)
        struct.pack_into('<i', placed, off, value)
        assert struct.pack('<i', value+8) != target[off:off+4]
    assert placed == target
    print('placed', placed.hex(), 'raw equal', sum(x == y for x,y in zip(body,target)),
          'placed equal', len(placed), 'wrong bindings rejected', len(rels))
    return bytes(placed)


def core(root, symbol):
    (raw, rels), = [(code,r) for o in sorted(Path(root,'release/deps').glob('bridge_hashes_probe.core-*.rcgu.o'))
                    for n,code,r in b.v.functions(o) if n == symbol]
    va, = [p for p,q in t.fde.items() if q-p == len(raw) and b.v.equal(t,p,raw,rels)]
    got, = [p for p,a in b.relative.items() if a == va and t.at(p,8) == ('.got', bytes(8))]
    print('unique FDE outside fields', symbol, hex(va), raw.hex(), t.body(va).hex(), rels,
          'RELATIVE', struct.pack('<QQq',got,8,va).hex())
    return got, va, raw, rels


def providers(bindings):
    # Two LEAs converge at the indirect call through slot five.
    code = {i.address: i for i in ins}
    call = code[0x5cad896]
    assert call.bytes == b'\xff\x50\x28'
    jump = code[0x5cad86f]
    assert jump.mnemonic == 'jmp' and int(jump.op_str, 16) == call.address
    for pc, following in [(0x5cad868, jump.address), (0x5cad88f, call.address)]:
        lea = code[pc]
        assert lea.bytes[:3] == b'\x48\x8d\x05' and pc+lea.size == following
        table = t.operand(pc+3)
        assert table in bindings.values()
        callback = b.relative[table+40]
        print('provider', hex(pc), lea.bytes.hex(), jump.bytes.hex() if following == jump.address else 'fallthrough',
              hex(call.address), call.bytes.hex(), hex(table+40), hex(callback))
        assert b.relative[table+32] == callback
    assert t.operand(0x5cad86b) != t.operand(0x5cad892)


def check(root):
    bindings = {**b.imports, **b.check(root)}
    providers(bindings)
    obj, body, rels = b.build(root)['rust_eh_personality']
    assert len(rels) == 13
    name, address = dispatch(obj, rels)
    bindings[name] = address
    switch = '.rodata..Lswitch.table.rust_eh_personality'
    values = b.objects(obj)[1][switch]
    assert len(values) == 20
    bindings[switch] = literal(values)
    panic = rels[-1]['symbol']
    assert panic.endswith('19panic_cannot_unwind')
    slot, va, raw, (message, call) = core(root, panic)
    assert call['symbol'].endswith('14panic_nounwind')
    nested, _, _, _ = core(root, call['symbol'])
    placed = place(va, raw, (message,call),
                   {message['symbol']: literal(message['const']), call['symbol']: nested})
    bindings[panic] = slot
    return placed, place(entry, body, rels, bindings)


a, c = map(check, sys.argv[1:])
assert a == c
print('two builds identical, no masks, 1459/1459 placed code, 168/168 dispatch data')
