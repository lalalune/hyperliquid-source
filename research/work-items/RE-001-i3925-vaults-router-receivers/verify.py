"""Follow action 6 and 42 routes, and trace distribution to its vault receiver."""
from pathlib import Path
import csv
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115 as x

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# Address of the router LEA, action 6, action 42, distribution body, vault map offset.
COPIES = [
    (0x2bdbb1f, 0x285c7e0, 0x283cf80, 0x2bddac0, 0xa18),
    (0x55f9a1b, 0x5342e30, 0x5330160, 0x54a6000, 0xa18),
    (0x55faaeb, 0x5343700, 0x53300a0, 0x54a53c0, 0x1588),
]
MEMCMP = 0x64dfb50
QUANTITY = 0x64e5078
DISTRIBUTE = 0x64e7888
LIMIT = 10_000_000


def require(ok, why):
    if not ok:
        raise ValueError(why)


class Handoff(Exception):
    """Stop at the first instruction of the distribution callee."""


def compare(machine):
    n = machine.regs[x.RDX]
    require(n == 20, "unexpected key length")
    a, b = (machine.memory.bytes_at(machine.regs[reg], n) for reg in (x.RDI, x.RSI))
    machine.regs[x.RAX] = ((a > b) - (a < b)) % (1 << 64)


def stop(machine):
    raise Handoff


def probe(image, rel, va, offset, tree, case, amount, patches=None):
    m = x.Machine(image, patches)
    out = x.HEAP_BASE + 0x100
    sender, request, state = out+256, out+288, out+0x400
    buf, house = state+0x5000, state+0x6000
    q = m.memory
    q.reset(0x10000)
    q.statics[MEMCMP] = x.MARK_BASE + 5
    m.slots[x.MARK_BASE+5] = compare
    for slot in (QUANTITY, DISTRIBUTE):
        q.statics[slot] = rel[slot]
    m.slots[rel[DISTRIBUTE]] = stop
    m.slots[rel[QUANTITY]] = lambda machine: machine.regs.__setitem__(x.RAX, LIMIT)
    m.calls[0x44e0810] = lambda machine: None
    m.real = frozenset((0x24cd450, 0x57f8ff0))

    def words(at, *values):
        for i, value in enumerate(values):
            q.write(at + 8*i, 8, value)

    words(state + offset - 0x258, 1, house, 1)
    if tree:
        words(state + offset, 1 << 63, buf, 0, 3)
        q.write(buf + 0x8ce, 2, 3)
    else:
        words(state + offset, 5, buf, 4, 3)
    for i in range(3):
        key = buf + 0x7f0 + i*20 if tree else buf + ((i+4) % 5)*0xd0
        entry = buf + 8 + i*0xb8 if tree else key + 24
        address = bytes([i+1])*20
        q.put_bytes(key, address)
        q.put_bytes(entry+0x8c, address)
        q.put_bytes(entry+0xa0, bytes([10+i])*20)
        q.write(entry+0xb4, 1, int(case == "closed" or i != 1))
        q.write(entry+0xb5, 1, 0)
        if i == 1:
            selected = entry
    q.put_bytes(sender, bytes([11])*19 + bytes([12 if case == "other" else 11]))
    q.put_bytes(request, bytes([2])*19 + bytes([3 if case == "miss" else 2]))
    try:
        m.run(va, {x.RDI: out, x.RSI: state, x.RDX: sender, x.RCX: request, x.R8: amount})
        return q.read(out, 2)
    except Handoff:
        require(m.regs[x.RSI] == selected, "wrong receiver")
        require((m.regs[x.RDX], m.regs[x.RCX]) == (int(amount != 0), amount), "amount")
        context = [q.read(m.regs[x.R8] + 8*i, 8) for i in range(3)]
        require(context == [house, state+0x80, state+0x670], "context")
        return "vault"


def check_routes(image, lea, sub, wrapper, distribution):
    def read(va, n):
        at = image.offset(va)
        return image.blob[at:at+n]

    code = read(lea, 16)
    require(code[:3] == bytes.fromhex("488d05") and code[7:] == bytes.fromhex("48630c884801c1ffe1"),
            "relative switch")
    table = lea + 7 + struct.unpack_from("<i", code, 3)[0]
    entries = struct.unpack("<92i", read(table, 368))
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    for index, expected in ((6, sub), (42, wrapper)):
        arm = table + entries[index]
        require(image.fde(arm) == image.fde(lea), "arm outside router")
        for ins in md.disasm(read(arm, 40), arm):
            if ins.group(CS_GRP_CALL):
                require(ins.address == arm + 35 and ins.operands[0].imm == expected, "arm target")
                break
            require(not (ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_RET)), "arm branches")
        else:
            raise ValueError("no call")
    require(image.exact_fde(wrapper)[1] - wrapper == 180, "wrapper extent")
    pc = wrapper + 58
    require(read(pc, 1) == b"\xe8" and pc + 5 + struct.unpack("<i", read(pc+1, 4))[0] == distribution,
            "distribution destination")
    return table


EXPECTED_OFFLINE_LOG_EXACT = ['a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301', '0x60a360  6 -> 0x285c7e0  42 -> 0x283cf80 -> 0x2bddac0  map +0xa18', '0x927b08  6 -> 0x5342e30  42 -> 0x5330160 -> 0x54a6000  map +0xa18', '0x927c78  6 -> 0x5343700  42 -> 0x53300a0 -> 0x54a53c0  map +0x1588', '36 prefixes agree, 6 shifted closed-flag controls detected']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def verify():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    image = x.load_image(expected=SHA)
    rel = image.relative()
    require(rel[DISTRIBUTE] == 0x44a97b0 and rel[QUANTITY] == 0x446bdd0, "slot destinations")
    inventory = HERE.parent / "RE-010-node115-action-dispatch-binary-inventory/inventory.tsv"
    with inventory.open() as stream:
        rows = {int(r["start"], 16): r for r in csv.DictReader(stream, delimiter="\t", quoting=csv.QUOTE_NONE)}
    cases = [("miss", 0, 7), ("closed", 0, 8), ("other", 0, 17), ("ok", LIMIT+1, 18),
             ("ok", 0, "vault"), ("ok", LIMIT, "vault")]
    print(SHA)
    for lea, sub, wrapper, va, offset in COPIES:
        table = check_routes(image, lea, sub, wrapper, va)
        for dest in (sub, wrapper, va):
            row = rows[dest]
            require(image.exact_fde(dest)[1] == int(row["end"], 16), "FDE")
            if dest == va:
                require(row["decision"] == "not dispatch" and row["rule"] == "R7", "prior decision")
            else:
                require((row["decision"], row["rule"], row["strength"]) ==
                        ("action-dispatch", "D2", "strong"), "router decision")
        for tree in (False, True):
            for case, amount, expected in cases:
                require(probe(image, rel, va, offset, tree, case, amount) == expected, (va, tree, case))
            # Read the next flag at +0xb5 instead of the closed flag at +0xb4.
            start, end = image.exact_fde(va)
            code = image.blob[image.offset(start):image.offset(start)+end-start]
            pattern = bytes.fromhex("80bdb400000000")
            require(code.count(pattern) == 1, "closed check")
            altered = {va+code.index(pattern)+2: 0xb5}
            require(probe(image, rel, va, offset, tree, "closed", 0, altered) == "vault", "missed mutation")
        print(f"{table:#x}  6 -> {sub:#x}  42 -> {wrapper:#x} -> {va:#x}  map +{offset:#x}")
    print("36 prefixes agree, 6 shifted closed-flag controls detected")


if __name__ == "__main__":
    verify()
