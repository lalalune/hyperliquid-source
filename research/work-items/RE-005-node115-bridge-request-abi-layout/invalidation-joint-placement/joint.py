"""Same-build caller, fold and cleanup comparison using sibling MIT replays."""
from pathlib import Path
import runpy
import struct
import sys
import capstone as cs

family = Path(__file__).resolve().parent.parent
# These replays check both sets of objects, including table and frame placement.
drops = runpy.run_path(str(family / 'invalidation-drop-placement/place.py'))
t, v = drops['t'], drops['v']
caller, fold, vector = 0x3da7c40, 0x3d3a240, drops['VECTOR']
runpy.run_path(str(family / 'invalidation-caller-frame/frame.py'))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def schedule(data, first):
    ins = list(md.disasm(data, fold))
    assert sum(i.size for i in ins) == 287
    start, end = fold+96, fold+117
    block = [i for i in ins if start <= i.address < end]
    assert len(block) == 5 and block[0].address == start
    assert block[-1].address+block[-1].size == end
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            if i.operands[0].type != cs.CS_OP_IMM:
                assert i.address == fold+202 and i.bytes[:2] == b"\xff\x25"
                assert i.address+i.size+i.disp == drops["bindings"]["_rjem_sdallocx"]
                print("tail free", hex(i.address), i.bytes.hex(), hex(i.address+i.size+i.disp))
                continue
            assert not start < i.operands[0].imm < end
    add = block.pop(0 if first else -1)
    assert (add.mnemonic, add.op_str) == ('add', 'r15, 0x20')
    reads, writes = map(set, add.regs_access())
    print('advance', hex(add.address), add.bytes.hex(), add.op_str,
          [add.reg_name(r) for r in sorted(writes)])
    for i in block:
        assert i.mnemonic in ('movaps', 'movups')
        r, w = map(set, i.regs_access())
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str,
              'reads', sorted(r), 'writes', sorted(w))
        assert not (writes & (r | w) or reads & w)
    return bytes(add.bytes), [bytes(i.bytes) for i in block]


def check(root):
    vec = drops['functions'](root)[vector]
    built = [x for o in Path(root, 'release/deps').glob('bridge_hashes_probe.bridge*.rcgu.o')
             for x in v.functions(o)]
    call, = [x for x in built if x[0] == 'message_tokens']
    child, = [x for x in built if x[0] == call[2][2]['symbol']]
    assert '4fold' in child[0] and vec[1] == call[2][3]['symbol']
    bindings = dict(drops['bindings'])
    bindings.update({child[0]: fold, vec[1]: vector})
    slot, = [a for a,k,d in struct.iter_unpack('<QQq', drops['section']('.rela.dyn'))
             if k == 8 and d == 0x141e264 and t.at(a,8)[0] == '.got']
    bindings['_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error'] = slot
    print('handle_error', hex(slot), 'RELATIVE 0x141e264')
    results = []
    for va, (name, body, rels) in [(caller, call), (fold, child)]:
        target = t.body(va)
        print('extent', hex(va), hex(t.fde[va]), name)
        placed = bytearray(body)
        for r in rels:
            off, sym = r['offset'], r['symbol']
            assert r['kind'] == (4 if sym in (vec[1], child[0], '_Unwind_Resume') else 9)
            assert r['width'] == 4 and r['addend'] == -4 and body[off:off+4] == bytes(4)
            value = bindings[sym]+r['addend']-va-off
            struct.pack_into('<i', placed, off, value)
            print('RELA', off, sym, hex(bindings[sym]), value)
            assert placed[off:off+4] == target[off:off+4]
            assert value+1 != struct.unpack_from('<i', target, off)[0]
        def mismatches(data):
            return [i for i,(a,b) in enumerate(zip(data,target,strict=True)) if a != b]
        print('raw', len(body)-len(mismatches(body)), mismatches(body))
        print('placed', placed.hex(), len(body)-len(mismatches(placed)), mismatches(placed))
        if va == caller:
            assert placed == target and len(rels) == 8
        else:
            assert len(rels) == 5 and len(mismatches(placed)) == 19
            assert placed[:96] == target[:96] and placed[117:] == target[117:]
            assert schedule(bytes(placed), True) == schedule(target, False)
            # Change only the increment, preserving register independence.
            bad = placed.copy()
            bad[99] ^= 1
            try:
                schedule(bytes(bad), True)
            except AssertionError:
                print('wrong stride rejected')
            else:
                raise AssertionError('wrong stride accepted')
        results.append(bytes(placed))
    return results


a,b = map(check, sys.argv[1:])
assert a == b
print('two builds, four functions, 1144/1163 placed, 19 differences, no masks')
