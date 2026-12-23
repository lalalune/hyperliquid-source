"""Static decoder path replay and both reader failure joins, RE-001 #18083."""
import capstone
import contextlib
import io
import runpy
from pathlib import Path

# Recheck the common status constructor, report route and model identity.
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(Path(__file__).with_name("short.py")))
c = prior["c"]
route = prior["route"]
rip = prior["rip"]
prior["seen"].clear()
with contextlib.redirect_stdout(io.StringIO()) as log:
    blob, decoder, _ = prior["load"]({0x61bd4f0: 0x61bd53b}, set())
print(log.getvalue(), end="")
print("model", prior["digest"])
c.update(decoder)


def decode(data):
    # Walk the actual branches using input sign, cursor, and unsigned shift.
    pc = 0x61bd4f0
    pos = shift = acc = 0
    out = None
    for _ in range(100):
        i = c[pc]
        pc += i.size
        if i.mnemonic == "movzx":
            byte = data[pos]
        elif i.mnemonic == "add":
            if i.op_str.startswith("rax,"):
                pos += i.operands[1].imm
            else:
                shift += i.operands[1].imm
        elif i.mnemonic == "and":
            byte &= i.operands[1].imm
        elif i.mnemonic == "shl":
            byte = (byte << shift) & 0xffffffff
        elif i.mnemonic == "or":
            acc |= byte
        elif i.mnemonic == "mov" and i.op_str == "dword ptr [rdx], edi":
            out = acc
        elif i.mnemonic == "ret":
            if i.address == 0x61bd53a:
                assert c[0x61bd538].op_str == "eax, eax" and out is None
                return pos, None
            assert out is not None
            return pos, out
        elif i.mnemonic.startswith("j"):
            taken = {"jmp": True, "jae": pos >= 5,
                     "ja": shift > c[0x61bd513].operands[1].imm,
                     "jns": not (data[pos-1] & 128),
                     "js": bool(data[pos-1] & 128)}
            if taken[i.mnemonic]:
                pc = i.operands[0].imm
    raise AssertionError("decoder did not return")


def verify():
    for last in range(256):
        # Sixth byte is a terminator outside both reader bounds.
        result = decode(bytes([0x88, 128, 128, 128, last, 0]))
        assert result == (5, None if last >= 128 else 8 + ((last & 15) << 28))
    for site in (0x5f076c0, 0x5f07726):
        assert c[site].op_str == "0x61bd4f0"
    assert c[0x5f076bc].op_str == "rsi, [rsi + 5]"
    assert c[0x5f076f2].op_str.endswith("+ 5]")
    for gate in (0x5f076cf, 0x5f07731):
        assert c[gate].mnemonic == "je"
    assert route(0x5f07670, 0x5f07746, {0x5f076b1, 0x5f0785b}) == [0x5f07726]
    assert route(0x5f07670, 0x5f076de, set()) == [0x5f076c0]
    for site, taken, addr, msg in [
        (0x5f076c0, {0x5f076cf}, 0x5f07a05, b"Unable to parse internal key length"),
        (0x5f07726, {0x5f076b1, 0x5f0785b, 0x5f07731}, 0x5f07a35,
         b"Unable to parse internal key value"),
    ]:
        assert route(0x5f07670, 0x5f07847, taken) == [site, 0x5f078a2]
        assert addr in prior["seen"]
        start = rip(c[addr])
        size = c[addr+12].operands[1].imm
        detail = blob[start:start+size]
        assert size == len(msg) and detail == msg
        print(hex(site), hex(start), size, detail.hex(), detail)
        for width in (1, 2, 4, 8):
            model = prior["StepFill"](width=width, inner_advance=lambda: None,
                                      inner_valid=lambda: True, report=lambda: None,
                                      reader=lambda: (prior["args"][1], 0, detail))
            assert model.run() == (False, None) and model.reported == [msg]
            assert model.events == ["inner_advance", "inner_valid", "reader", "report"]
            print(width, model.events)


verify()
for a in sorted(prior["seen"]):
    i = c[a]
    print(f"{a:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())
print("256 final bytes: 128 terminal, 128 null; 2 reader failures x 4 widths")

md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
for a, index in [(0x5f076cf, 1), (0x5f07731, 1), (0x61bd527, 0)]:
    original = c[a]
    altered = bytearray(original.bytes)
    altered[index] ^= 1
    c[a], = md.disasm(altered, a)
    try:
        verify()
    except AssertionError:
        print("rejected", hex(a), altered.hex(), c[a].mnemonic)
    else:
        raise AssertionError(hex(a))
    finally:
        c[a] = original
