"""Static #115 tag-2 evidence. Run from the repository root."""
import hashlib
import struct
from pathlib import Path

import capstone

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
prior = Path("research/work-items/RE-012-i11360-rpc-peers-status-long-certs-w1/vectors.tsv")
binary = Path("artifacts/node/115/hl-node")
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True


def require(ok, label):
    if not ok:
        raise ValueError(label)


def read(off, size):
    elf.seek(off)
    return elf.read(size)


def body(start, size):
    # #115 .eh_frame_hdr data-relative sdata4 pairs, zR PC-relative sdata4.
    lo, hi = 0, 135313
    while lo < hi:
        mid = (lo + hi) // 2
        delta, ptr = struct.unpack("<ii", read(header + 12 + 8 * mid, 8))
        if header + delta == start:
            break
        if header + delta < start:
            lo = mid + 1
        else:
            hi = mid
    fde = header + ptr
    back, rel, length = struct.unpack("<IiI", read(fde + 4, 12))
    require(header + delta == start and fde + 4 - back == 0xca6ed8
            and fde + 8 + rel == start and length == size, "FDE")
    raw = read(start - 0x1000, size)
    print(f"{start:#x} FDE={fde:#x} size={size} sha256={hashlib.sha256(raw).hexdigest()}")
    code = {i.address: i for i in md.disasm(raw, start)}
    require(sum(i.size for i in code.values()) == size, "decode")
    return code


def show(code, *ranges):
    for a, i in code.items():
        if not ranges or any(l <= a < r for l, r in ranges):
            print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def rip(i):
    require("rip" in i.op_str, "RIP")
    return i.address + i.size + i.disp


def table(code, addr, expected):
    base = rip(code[addr])
    offsets = struct.unpack("<4i", read(base, 16))
    targets = tuple(base + off for off in offsets)
    print(hex(base), offsets, [hex(t) for t in targets])
    require(targets == expected, "jump table")
    return targets[-1]


def route(code, arm, slot, expected, found):
    # mov rbx,rdi / mov esi,expected / mov edx,found / indirect call
    a, b, call = code[arm + 3], code[arm + 8], code[arm + 13]
    require(a.op_str == f"esi, {expected}" and b.operands[1].imm == found
            and b.op_str.startswith("edx,") and call.mnemonic == "call"
            and rip(call) == slot and slots[slot] == (8, 0x5822700), "error route")


def check():
    slow = body(0x58225c0, 316)
    cold = body(0x5822700, 14)
    show(cold)
    show(slow, (0x58225c0, 0x58225e9), (0x5822605, 0x5822627), (0x58226cc, 0x58226fc))
    fe = table(slow, 0x5822616, (0x5822627, 0x5822641, 0x5822634, 0x58226cc))
    route(slow, fe, 0x64e7f78, 3, 4)
    route(slow, slow[0x5822610].operands[0].imm, 0x64e7f78, 3, 12)
    for outer, size, call, end, err, status, scalar, slot in [
        (0x2e466b0, 761, 0x2e46771, 0x2e467b2, 0x2e4697b, 0x2ce1730, 0x2cd7ac0, 0x64e6c40),
        (0x5aac7c0, 1122, 0x5aac886, 0x5aac8c7, 0x5aaca8c, 0x5aabd20, 0x5821250, 0x64e7f78),
    ]:
        r = body(outer, size)
        s = body(status, 602)
        u = body(scalar, 229)
        show(r, (outer, end), (err, err + 0x1d), (outer + size - 30, outer + size))
        show(s)
        show(u, (scalar, scalar + 0x66), (scalar + 0xa1, scalar + 229))
        require(r[call].mnemonic == "call" and r[call].operands[0].imm == status
                and r[call + 49].operands[0].imm == err, "response forwarding")
        calls = [(i.address - status, i.operands[0].imm) for i in s.values() if i.mnemonic == "call"]
        require(calls == [(o, scalar) for o in (25, 56, 88, 120, 275)], "field calls")
        require(u[scalar + 45].op_str == "rax, 8" and u[scalar + 49].mnemonic == "jbe"
                and u[scalar + 49].operands[0].imm == scalar + 161, "threshold")
        require(rip(u[scalar + 170]) == 0x64e6c38 and slots[0x64e6c38] == (8, 0x58225c0), "slow")
        fe = table(u, scalar + 86, tuple(scalar + o for o in (102, 126, 114, 181)))
        route(u, fe, slot, 2, 4)
        route(u, u[scalar + 84].operands[0].imm, slot, 2, 12)
        for index, offset in enumerate((0x13e, 0x166, 0x18f, 0x18f, 0x202)):
            branch = s[status + (37, 69, 101, 133, 288)[index]]
            require(branch.mnemonic == "jne" and branch.operands[0].imm == status + offset,
                    "field error edge")
        # Apply the observed field propagation described in README to the Rust log.
        rows = Path(__file__).with_name("rust.log").read_text(encoding="utf-8").splitlines()[1:-1]
        require(len(rows) == 20, "case count")
        outer_tag = r[0x2e46997 if call == 0x2e46771 else 0x5aacc0b].operands[1].imm
        charge = u[scalar + 20].operands[1].imm
        limit_tag = u[scalar + 33].operands[1].imm
        inner_charge = s[status + 187].disp
        for n, row in enumerate(rows):
            field, case = divmod(n, 4)
            marker, left = 254 + case // 2, 8 + case % 2
            short = left <= u[scalar + 45].operands[1].imm
            path = slow if short else u
            arm = ((0x58226cc if short else fe) if marker == 254 else
                   path[0x5822610 if short else scalar + 84].operands[0].imm)
            err = [cold[0x5822703].operands[1].imm, path[arm+3].operands[1].imm,
                   path[arm+8].operands[1].imm]
            total = 5 + (field+1)*charge + (inner_charge if field == 4 else 0)
            unread = left + (slow[0x58225d1].disp if short else 0)
            want = (f"field={field+1} marker={marker} remaining={left} Failure {{ result: {outer_tag}, "
                    f"error: {err}, charged: {total}, left: {unread} }} limit-1 tag={limit_tag} left={left}")
            require(row == want, f"{row} != {want}")
        print(f"{outer:#x}: 20 Rust rows agree including limit controls")
        original = slots[slot]
        slots[slot] = slots[0x64e6c38]
        try:
            route(u, fe, slot, 2, 4)
        except ValueError as exc:
            require(str(exc) == "error route", "unexpected failure")
            print(f"rejected slot {slot:#x} redirected to slow reader")
        else:
            raise ValueError("accepted corrupted binding")
        finally:
            slots[slot] = original


print("RE-012-i11360", SHA, "Capstone", capstone.__version__)
vectors = prior.read_bytes()
require(hashlib.sha256(vectors).hexdigest() == "1436adab167408dca675d3817e2dde367c53de63d3c4c0af7445108b3b33c4f6", "baseline")
for row in vectors.decode().splitlines():
    if row.startswith("status-"):
        print(row)
with binary.open("rb") as elf:
    require(hashlib.file_digest(elf, "sha256").hexdigest() == SHA, "target")
    header = 0xb9ea40
    require(struct.unpack("<4BIi", read(header, 12)) == (1, 27, 3, 59, 0x108494, 135313), "header")
    require(read(0xca6ee0, 9) == b"\x01zR\0\x01x\x10\x01\x1b", "CIE")
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", read(0x6be8, 0x163cc8))
             if a in (0x64e6c38, 0x64e6c40, 0x64e7f78)}
    for addr, (kind, value) in slots.items():
        print(f"RELA {addr:#x} type={kind} addend={value:#x}")
    check()
