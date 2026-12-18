"""RE-010 #3914. Bound observed linked layouts of the approval probes."""
import hashlib

import capstone


# Instruction starts, relative to the rebuilt function. Body hashes cover
# the complete linked builds, including all displacements.
LAYOUTS = {
    0x3be8990: (
        "735a13502d82f871e4cfb85f5d5b775841c405b47bd4f44384ef17c253555569",
        "3e4a339907422b87188f81aa230cf6266ee92e434b3674b2977e233684dceaf1",
        (0x6f, 0xb7, 0x12c, 0x18e, 0x1c9, 0x22d, 0x28a, 0x2fc, 0x3bd, 0x42b)),
    0x3be7200: (
        "1c91d0b00d950ea87fd90468cb7fe0695f947b389b172798e8b5f15596ca3667",
        "f0ea422caf88a180c392e9c82342b71b3af353b20e3fff545de8d44707dc1e47",
        (0x5e, 0xf3, 0x183, 0x59e, 0x659)),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_calls(start, archived, linked):
    """Run after comparing both fresh builds and resolving their calls."""
    original, second, sites = LAYOUTS[start]
    # A second checkout resolves the same named-approval calls at a
    # different set of addresses. The call at 0x183 stays put there.
    if start == 0x3be7200 and digest(linked) == "17328313f6b814c77867654ea74ab4c813cf8bd7b544e8fe323dacade79c117c":
        second = digest(linked)
        sites = (0x5e, 0xf3, 0x59e, 0x659)
    if digest(archived) != original or len(archived) != len(linked):
        raise ValueError("approval archive or extent changed")
    engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    engine.detail = True
    before, after = {}, {}
    changed = []
    end = 0
    for insn in engine.disasm(archived, 0):
        pos = insn.address
        end = pos + insn.size
        old, new = archived[pos:end], linked[pos:end]
        if old != new and pos not in sites:
            raise ValueError(f"unexpected instruction change at {pos:#x}")
        if insn.mnemonic != "call":
            continue
        if old[:1] == b"\xe8" and insn.imm_size == 4:
            offset = insn.imm_offset
        elif old[:2] == b"\xff\x15" and insn.disp_size == 4:
            offset = insn.disp_offset
        elif old == new:
            continue
        else:
            raise ValueError("unrecognized call")
        if offset + 4 != insn.size or old[:offset] != new[:offset]:
            raise ValueError("call opcode changed")
        a = end + int.from_bytes(old[offset:], "little", signed=True)
        b = end + int.from_bytes(new[offset:], "little", signed=True)
        if before.setdefault(a, b) != b or after.setdefault(b, a) != a:
            raise ValueError("split or merged call destinations")
        if a != b:
            changed.append((pos, old.hex(), new.hex(), a, b))
    if end != len(archived) or tuple(c[0] for c in changed) != sites:
        raise ValueError("unexpected approval call sites")
    if digest(linked) != second:
        raise ValueError("unseen linked body")
    return changed
