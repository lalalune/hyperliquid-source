"""Place both complete bridge drop bodies from one Rust build."""
from pathlib import Path
import struct
import sys
import hashlib
import capstone

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'invalidation-token-dispatch'))
from dispatch import TOKEN, VECTOR, functions, dispatch, v

t = v.Target()
print(v.TARGET_SHA, capstone.__version__)
# Same ELF binding method as sibling invalidation-fold-relocations.
sections = {s["name"]: s for s in t.secs}


def section(name):
    s = sections[name]
    return t.data[s["offset"]:s["offset"] + s["size"]]


# Entry identities from the independent batch-8 conversion packet.
entries = {"_rjem_malloc": 0x6355830, "_rjem_sdallocx": 0x635de30,
           "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup": 0x1680cab}
got = sections[".got"]["address"]
slots = [(add, addr) for addr, kind, add in struct.iter_unpack("<QQq", section(".rela.dyn"))
         if kind == 8 and got <= addr < got + sections[".got"]["size"] and add in entries.values()]
bindings = {}
for name, addr in entries.items():
    bindings[name], = [slot for entry, slot in slots if entry == addr]
    print(name, hex(bindings[name]), "RELATIVE", hex(addr))

# Identify the stub via its JUMP_SLOT symbol, independently of the fold call.
dyn = section(".dynsym")
strings = section(".dynstr")
for slot, info, add in struct.iter_unpack("<QQq", section(".rela.plt")):
    off, = struct.unpack_from("<I", dyn, (info >> 32) * 24)
    if info & 0xffffffff == 7 and strings[off:].split(b"\0", 1)[0] == b"_Unwind_Resume":
        plt = sections[".plt"]["address"]
        stub, = [pc for pc in range(plt, plt + sections[".plt"]["size"], 16)
                 if t.at(pc, 2)[1] == b"\xff\x25" and t.operand(pc+2) == slot]
        bindings["_Unwind_Resume"] = stub
        print("_Unwind_Resume", hex(stub), t.at(stub, 6)[1].hex(), "JUMP_SLOT", hex(slot))


def compare(root):
    built = functions(root)
    table, _ = dispatch(t, built)
    token = built[TOKEN][1]
    dest = {**bindings, token: TOKEN, '.rodata.'+token: table}
    result = []
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for va in [TOKEN, VECTOR]:
        _, name, raw, rels = built[va]
        target = t.body(va)
        print(name, hex(va), hex(t.fde[va]), 'raw', raw.hex(), 'target', target.hex())
        diff = [i for i,(x,y) in enumerate(zip(raw, target, strict=True)) if x != y]
        print('raw equal', len(raw)-len(diff), 'of', len(raw), 'differences', diff)
        assert len(rels) == (7 if va == TOKEN else 6)
        placed = bytearray(raw)
        for r in rels:
            off, sym = r['offset'], r['symbol']
            expected = 2 if sym.startswith('.rodata.') else 4 if sym in (token, '_Unwind_Resume') else 9
            assert r['kind'] == expected and r['width'] == 4 and r['addend'] == -4
            assert raw[off:off+4] == bytes(4)
            value = dest[sym]+r['addend']-va-off
            print('RELA', off, expected, sym, r['addend'], hex(dest[sym]), value)
            struct.pack_into('<i', placed, off, value)
        assert placed == target
        print('placed', placed.hex(), hashlib.sha256(placed).hexdigest())
        calls = []
        for i in md.disasm(placed, va):
            if i.mnemonic == 'call' and i.bytes[0] == 232:
                addr = i.address+5+struct.unpack('<i',i.bytes[1:])[0]
                if addr == TOKEN:
                    calls.append(i.address)
                    print('token call', hex(i.address), i.bytes.hex(), hex(addr))
        assert len(calls) == (6 if va == TOKEN else 2)
        for r in rels:
            off = r['offset']
            wrong = placed.copy()
            alternate = bindings['_rjem_malloc'] if r['kind'] == 9 else VECTOR
            struct.pack_into('<i', wrong, off, alternate-4-va-off)
            assert wrong != target
        wrong = placed.copy()
        wrong[calls[0]-va] ^= 1
        assert wrong != target
        print('wrong destinations rejected', len(rels), 'changed call opcode rejected')
        result.append((raw, bytes(placed)))
    return result


site = 0x3da7d24
assert 0x3da7c40 <= site < t.fde[0x3da7c40]-4
assert t.at(site,1)[1] == b'\xe8' and t.operand(site+1) == VECTOR
print('caller', hex(site), t.at(site,5)[1].hex(), hex(VECTOR))
a, b = map(compare, sys.argv[1:])
assert a == b
print('two builds identical, placed 593/593, no masks')
