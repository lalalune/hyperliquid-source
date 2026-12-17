"""Static field ownership for duration tuples."""
from hashlib import sha256
import platform
import re
import struct
import sys
import capstone as cs

sys.path.insert(0, "tools")
from re015_spot_mark_callers_115 import TARGET, TARGET_SHA256, sections, eh_frame_records

data = TARGET.read_bytes()
assert sha256(data).hexdigest() == TARGET_SHA256
print("RE-015 #115", TARGET_SHA256, platform.python_version(), platform.machine(), cs.__version__)
secs = sections(data)
text, = [s for s in secs if s["name"] == ".text"]
rela, = [s for s in secs if s["name"] == ".rela.dyn"]
_, frames = eh_frame_records(data, secs)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
assert __debug__
code = data[text["offset"]:text["offset"]+text["size"]]
bounds = {f["start"]: f["end"] for f in frames}


def decode(start):
    end = bounds[start]
    offset = start-text["address"]
    raw = code[offset:offset+end-start]
    ins = list(md.disasm(raw, start))
    assert sum(i.size for i in ins) == end-start
    print("FDE", hex(start), hex(end), hex(offset+text["offset"]), sha256(raw).hexdigest())
    return ins


def label(addr, name):
    section, = [s for s in secs if s['name'] == '.rodata' and
                s['address'] <= addr <= s['address']+s['size']-len(name)]
    off = addr-section['address']+section['offset']
    raw = data[off:off+len(name)]
    print(hex(addr), hex(off), raw.hex(), raw)
    assert raw == name


def transfers(ins, target):
    return [i for i in ins if i.bytes[0] in (0xe8, 0xe9) and i.operands[0].imm == target]


def validate(ins, dst, sites):
    edges = transfers(ins, dst)
    assert [i.address-ins[0].address for i in edges] == sites
    assert all(i.mnemonic == "call" for i in edges)


def main():
    label(0x459efc, b"pxdg")
    label(0x45a06c, b"mpcg")
    label(0x5f1772, b"ktmutlroc")
    # tuple, iterator, mpcg field, pxdg parent, optional adapter
    routes = [
        (0x2288020, 0x22096a0, 0x2e49310, 0x25d5e70, None),
        (0x2288020, 0x2265670, 0x2e48b30, 0x25d63c0, 0x2a80bc0),
        (0x41be5b0, 0x4135360, 0x391a550, 0x366ff50, 0x433db50),
        (0x41be5b0, 0x4190f90, 0x391ad00, 0x366fbf0, 0x433da60),
        (0x5319a20, 0x528bbf0, 0x520bba0, 0x50bbd70, 0x5a02110),
        (0x5319a20, 0x5299f70, 0x520d3d0, 0x50bba10, 0x5a02020),
    ]
    expected = {}
    for index, (pair, loop, field, parent, adapter) in enumerate(routes):
        stream = index % 2
        chain = [(loop, pair, [0x25e if index == 5 else 0x24e] if stream else [0x17b, 0x215]),
                 (field, loop, [0x119 if stream else 0x118]),
                 (parent, adapter or loop, [[0x439, 0x2f1, 0x34a, 0x2f7, 0x34a, 0x2f7][index]])]
        if adapter:
            chain.append((adapter, loop, [0xdb]))
        for start, dst, sites in chain:
            ins = decode(start)
            validate(ins, dst, sites)
            expected.setdefault(dst, []).extend(start+s for s in sites)
            mutated = list(ins)
            edge = transfers(ins, dst)[0]
            raw = bytearray(edge.bytes)
            raw[1] ^= 1
            mutated[ins.index(edge)], = md.disasm(raw, edge.address)
            try:
                validate(mutated, dst, sites)
            except AssertionError:
                print("rejected flipped rel32", hex(edge.address), raw.hex())
            else:
                raise ValueError("destination check failed")
            rip = {i.address+i.size+i.disp for i in ins if 'rip' in i.op_str}
            ops = [(i.mnemonic, i.op_str) for i in ins]
            if start == parent:
                assert 0x459efc in rip
                pos = ops.index(('mov', 'r13, qword ptr [rsi + 0x90]'))
                assert ops[pos+1:pos+4] == [('cmp', 'r13, 1'), ('mov', 'edx, 4'), ('sbb', 'edx, 0')]
                skip = ins[ops.index(('test', 'r13, r13'))+1]
                assert skip.mnemonic == 'je' and skip.operands[0].imm > start+sites[0]
                assert any('0x78' in i.op_str and 'r15' in i.op_str for i in ins)
            if start == field:
                if stream:
                    assert 0x45a06c in rip
                else:
                    assert any(i.bytes.endswith(b'mpcg') for i in ins)
            for i in ins:
                if start == loop and not (i.mnemonic == 'call' or '0x30]' in i.op_str or
                                          any(-28 <= i.address-start-s <= 5 for s in sites)):
                    continue
                print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    found = {dst: [] for dst in expected}
    for m in re.finditer(b'[\xe8\xe9]', code[:-4]):
        site = text['address']+m.start()
        dst = site+5+struct.unpack_from('<i', code, m.start()+1)[0]
        if dst in found:
            found[dst].append(site)
    assert found == {dst: sorted(sites) for dst, sites in expected.items()}
    print("PASS", sum(map(len, found.values())), "direct transfers to", len(found), "entries")


if __name__ == "__main__":
    main()
