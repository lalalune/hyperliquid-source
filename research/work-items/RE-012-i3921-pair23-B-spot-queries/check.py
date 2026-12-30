"""Static Linux #115 spot-state call graph and branch audit. Run from repository root."""
import hashlib
import itertools
import json
import mmap
import struct
from functools import cache
from pathlib import Path

import capstone

HERE = Path(__file__).resolve().parent
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SPOT = 0x296A390
SERVICE = 0x29738E0
WRITER = 0x2F0EB30
# Candidate dispatch and query chains from the dispatcher-map and query-map
# packets. Verify both vtables and every direct edge from the artifact itself.
CHAINS = {
    1: ("webData2", 0x6442F70, 0x6442CC0, 0x29BAD40, 0x2A56420, 0x2B7D0A0),
    8: ("spotClearinghouseState", 0x6442E90, 0x6442740, 0x29BD320, 0x2A3AF70),
    18: ("subAccounts", 0x64434B0, 0x6442900, 0x29C2890, 0x2A4B590,
         0x297ACC0, 0x234E4A0, 0x2CFA630),
    19: ("subAccounts2", 0x6443370, 0x6442C00, 0x29BC9B0, 0x2A35DE0,
         0x236BE20, 0x2CFA800),
}
if not __debug__:
    raise ValueError("run without -O")
with open("artifacts/node/115/hl-node", "rb") as stream:
    image = mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ)
if hashlib.sha256(image).hexdigest() != SHA:
    raise ValueError("wrong node digest")
# File offsets and ELF VAs for this one digest only. The table gives
# (virtual address, file offset, byte length) for the used sections.
RO = (0x430400, 0x430400, 0x76E640)
TEXT = (0x1419300, 0x1418300, 0x4FD7700)
RELRO = (0x63F3C20, 0x63F1C20, 0xEB628)
HDR = 0xB9EA40
assert image[HDR:HDR+4] == bytes.fromhex("011b033b")
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
assert capstone.__version__ == "5.0.7"


def read(section, va, size):
    start, offset, span = section
    i = va - start
    assert 0 <= i <= span - size, hex(va)
    return image[offset+i:offset+i+size]


def word(at):
    return struct.unpack("<Q", read(RELRO, at, 8))[0]


def jump(base, index):
    return base + struct.unpack("<i", read(RO, base + 4*index, 4))[0]


# R_X86_64_RELATIVE. No call-target masking or linked-byte substitution.
rel = {}
for pos in range(0x6BE8, 0x6BE8 + 0x163CC8, 24):
    slot, kind, dest = struct.unpack_from("<QQq", image, pos)
    if kind == 8:
        rel[slot] = dest


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


@cache
def code(start):
    # Locate .eh_frame via its search table, then check the FDE itself.
    lo, hi = 0, struct.unpack_from("<I", image, HDR+8)[0]
    while lo < hi:
        k = (lo + hi) // 2
        pc, target = struct.unpack_from("<ii", image, HDR + 12 + k*8)
        if pc + HDR == start:
            break
        if pc + HDR < start:
            lo = k + 1
        else:
            hi = k
    else:
        raise ValueError(f"no FDE for {start:#x}")
    fde = HDR + target
    _, back, delta, length = struct.unpack_from("<IIiI", image, fde)
    # Both CIE records specify pcrel|sdata4 for the code location.
    assert fde + 4 - back in (0xCA6ED8, 0x103D604)
    assert fde + 8 + delta == start
    raw = read(TEXT, start, length)
    ins = {}
    end = start
    for va, n, op, args in MD.disasm_lite(raw, start):
        assert va == end
        end += n
        ins[va] = (read(TEXT, va, n), f"{op} {args}".strip())
    assert end == start + length
    print(f"FDE {fde:#x}  {start:#x}..{end:#x}  {length} B  sha256 {digest(raw)}")
    return ins


def show(start, *sites):
    for va in sites:
        raw, asm = code(start)[va]
        print(f"  {va:#x} {raw.hex():<24} {asm}")


def span(start, lo, hi):
    show(start, *(a for a in code(start) if lo <= a <= hi))


def rip(start, site):
    raw, asm = code(start)[site]
    assert asm.startswith("lea ") and "[rip " in asm
    return site + len(raw) + struct.unpack("<i", raw[-4:])[0]


def table_ref(start, table, begin):
    ins = code(start)
    refs = [a for a, (_, s) in ins.items() if a >= begin and
            s.startswith("lea rax, [rip ") and rip(start, a) == table]
    assert len(refs) == 1
    site = refs[0]
    offset = {SERVICE: "0xd8", 0x29800F0: "0x50"}.get(start, "8")
    assert ins[site + 7][1] == f"mov qword ptr [rbx + {offset}], rax"
    if start == SERVICE:
        jump_site = site + 17
        assert ins[jump_site][1].startswith("jmp 0x")
        resume = int(ins[jump_site][1].split()[1], 16)
        call = resume + len(ins[resume][0])
        assert ins[call][1] == "call qword ptr [rax + 0x18]"
        span(start, begin, jump_site)
        show(start, resume, call)
    show(start, site, site+7)
    print(f"  slot {table+24:#x} RELATIVE -> {rel[table+24]:#x}, "
          f"size {word(table+8)}, alignment {word(table+16)}")
    return rel[table+24]


def bound_chains():
    print("Request names, request jump entries, outer and inner slots, then direct edges")
    observed = {}
    for arm, (name, outer, inner, *chain) in CHAINS.items():
        string = 0x643A9E0 + 16*arm
        assert read(RO, rel[string], word(string+8)).decode() == name
        entry = jump(0x600060, arm)
        print(f"arm {arm} {name} slot {string:#x} -> {rel[string]:#x}, entry {entry:#x}")
        o = table_ref(SERVICE, outer, entry)
        assert any(entry <= a < entry + 100 and s.startswith("lea rax, [rip ")
                   and rip(SERVICE, a) == outer for a, (_, s) in code(SERVICE).items())
        i = table_ref(o, inner, o)
        calls = [a for a, (_, s) in code(o).items() if s == "call qword ptr [rax + 0x18]"]
        assert len(calls) == 1
        show(o, *calls)
        path = [i] + chain + [SPOT]
        for caller, callee in itertools.pairwise(path):
            sites = [a for a, (_, s) in code(caller).items()
                     if s in (f"call {callee:#x}", f"jmp {callee:#x}")]
            assert sites, (hex(caller), hex(callee))
            show(caller, *sites)
            if caller != i:
                observed.setdefault(callee, set()).update(sites)
            if callee == SPOT:
                for site in sites:
                    span(caller, site-22, site-1)
    return observed


def reverse_edges(observed):
    # Search each possible E8/E9 byte in .text. Every hit must be on an
    # instruction boundary in the independently decoded forward chains.
    base, offset, n = TEXT
    hits = {a: set() for a in observed}
    for opcode in (b"\xe8", b"\xe9"):
        pos = offset
        while (pos := image.find(opcode, pos, offset+n-4)) != -1:
            va = base + pos - offset
            target = va + 5 + struct.unpack_from("<i", image, pos+1)[0]
            if target in hits:
                hits[target].add(va)
            pos += 1
    for target, sites in sorted(hits.items()):
        print("All .text E8/E9 candidates for", hex(target), *map(hex, sorted(sites)))
        assert sites == observed[target], hex(target)
    assert len(hits[SPOT]) == 5
    assert not hits.keys() & set(rel.values())
    print("No RELATIVE addend equals a closure, intermediate callee or reader entry")


def request_and_response():
    assert rip(SERVICE, 0x2973988) == 0x600060
    assert rip(0x273BF30, 0x273BF5F) == 0x5F45D0
    assert rip(0x2F00C30, 0x2F00C52) == 0x642598
    assert jump(0x5F45D0, 8) == 0x273DBA0
    assert jump(0x642598, 9) == 0x2F00FC9
    print("Spot flag from request +8 through the two futures and timed query")
    span(0x273BF30, 0x273BF3D, 0x273BF6D)
    span(0x273BF30, 0x273DC13, 0x273DC79)
    span(SERVICE, 0x2973927, 0x2973996)
    span(SERVICE, 0x29764D8, 0x2976525)
    span(0x297C770, 0x297C77A, 0x297C7C9)
    span(0x2982930, 0x2982966, 0x29829D5)
    span(0x2979500, 0x297951C, 0x2979582)
    show(0x29BD320, 0x29BD336, 0x29BD33A, 0x29BD397, 0x29BD40D,
         0x29BD4C3, 0x29BD539, 0x29BD971, 0x29BDB3B)
    span(0x2A3AF70, 0x2A3AF86, 0x2A3AF99)
    print("Ready tag, dispatch, 168-byte payload and writer")
    span(SERVICE, 0x297414B, 0x297416B)
    show(SERVICE, 0x2974EAE, 0x2974F45, 0x2974F7E, 0x2974F84,
         0x2975D9D, 0x2975DC8, 0x2975BF2, 0x2975C0C, 0x2975C0F)
    span(0x2F00C30, 0x2F00C3F, 0x2F00C60)
    span(0x2F00C30, 0x2F00FC9, 0x2F00FEF)
    show(0x2EFE550, 0x2EFE5A1)
    span(WRITER, 0x2F0EB41, 0x2F0EB5E)
    span(WRITER, 0x2F0EB8D, 0x2F0EBA1)
    span(WRITER, 0x2F0EC0D, 0x2F0ECC5)
    for fn, site, field in [
        (0x273BF30, 0x273DC1A, "spotClearinghouseState"),
        (0x273BF30, 0x273DC41, "user"),
        (0x273BF30, 0x273DC62, "ignorePortfolioMargin"),
        (WRITER, 0x2F0EB92, "portfolioMarginEnabled"),
        (WRITER, 0x2F0EC1C, "portfolioMarginRatio"),
        (WRITER, 0x2F0EC55, "tokenToPortfolioBorrowRatio"),
        (WRITER, 0x2F0EC85, "tokenToPortfolioSupplyRatio"),
        (WRITER, 0x2F0ECB3, "tokenToAvailableAfterMaintenance"),
    ]:
        addr = rip(fn, site)
        assert read(RO, addr, len(field)).decode() == field
        print(f"  {site:#x} -> {addr:#x}  {field}")


def branch_audit():
    # The comparison and data flow below are confined to the lookup result,
    # the two flags, the bypass path and the selected writer fields.
    show(SPOT, 0x296A3A1, 0x296A3A3, 0x296A3A6, 0x296A3A9, 0x296A3BB,
         0x296A3C7, 0x296A4C6, 0x296A4FD)
    span(SPOT, 0x296A502, 0x296A561)
    span(SPOT, 0x296A674, 0x296A6D2)
    show(SPOT, 0x296A6FA, 0x296A722, 0x296A991, 0x296A9F2)
    for site, expected in {
        0x296A6AE: "movabs rax, 0x8000000000000000",
        0x296A6B8: "lea r15, [rax + 1]",
        0x296A6BC: "mov qword ptr [rsp + 0x120], 0",
        0x296A6C8: "mov rbp, r15", 0x296A6CB: "mov r13, r15",
        0x296A6D2: "mov qword ptr [rsp + 0x130], r13",
        0x296A6FA: "mov qword ptr [rsp + 0x2c0], rbp",
        0x296A722: "mov qword ptr [rsp + 0x300], r15",
        0x296AA28: "movups xmmword ptr [rbx + 0x40], xmm0",
        0x296AA40: "movups xmmword ptr [rbx + 0x60], xmm0",
        0x296AA54: "movups xmmword ptr [rbx + 0x80], xmm0",
        0x296AA7B: "mov rax, qword ptr [rsp + 0x120]",
        0x296AA83: "mov qword ptr [rbx], rax",
    }.items():
        assert code(SPOT)[site][1] == expected, hex(site)
    span(SPOT, 0x296A9F7, 0x296AA8F)
    show(SPOT, 0x296B671, 0x296B675, 0x296C65B, 0x296C65F, 0x296C95F, 0x296C967)
    print("Mode and flag truth table on input classes 0..4, both state flags and ECX=0/1")
    ins = code(SPOT)
    assert ins[0x296A3A1][1] == "mov ebp, ecx"
    assert ins[0x296A502][1] == "movzx eax, byte ptr [rax + 0x3c]"
    assert ins[0x296A9F7][1] == "cmp byte ptr [rsp + 0xc], 4"
    assert ins[0x296AA62][1] == "sete byte ptr [rbx + 0xa0]"
    assert not any(not s.startswith("mov") for a, (_, s) in ins.items()
                   if 0x296A9F7 < a < 0x296AA62)
    # Only direct references to the mode slots, excluding incidental stack
    # addressing through pointers (no general alias analysis).
    assert [a for a, (_, s) in ins.items() if "[rsp + 0xc]" in s] == [
        0x296A506, 0x296A53D, 0x296A685, 0x296A9F7, 0x296B671, 0x296C65B, 0x296C967]
    assert [a for a, (_, s) in ins.items() if "[rsp + 0x260]" in s] == [
        0x296B675, 0x296C65F, 0x296C95F]
    print("class +7b8 +7b9 ignore effective call_2c64870 r9d enabled_on_bypass")
    count = 0
    for row in itertools.product(range(5), (0, 1), (0, 1), (0, 1)):
        effective, arg = route(ins, *row)
        cls, b8, b9, ignore = row
        expected = 1 if (b8 if cls == 4 else b9) else cls
        call = not ignore and expected >= 3
        assert effective == expected
        assert arg == (int(expected == 4) if call else None)
        count += call
        print(*row, effective, int(call), arg if call else "-", "-" if call else int(effective == 4))
    assert count == 4
    print("40/40 cases, 36 bypass, 4 reach call, including two with r9d=1")


def route(ins, cls, b8, b9, ignore):
    """Evaluate only the decoded comparisons up to a branch exit. No helper execution."""
    def constant(site, prefix):
        _, text = ins[site]
        assert text.startswith(prefix + ", "), text
        return int(text.split(", ")[1], 0)

    expected = {
        0x296A506: "mov dword ptr [rsp + 0xc], eax",
        0x296A51D: "jne 0x296a674", 0x296A52C: "jne 0x296a683",
        0x296A67D: "je 0x296a532", 0x296A685: "mov dword ptr [rsp + 0xc], eax",
        0x296A532: "test bpl, bpl", 0x296A535: "jne 0x296a68c",
        0x296A53B: "xor ebp, ebp", 0x296A542: "jb 0x296a68c",
        0x296A548: "je 0x296a54d", 0x296A54D: "movzx r9d, bpl",
        0x296A561: "call 0x2c64870",
    }
    for a, text in expected.items():
        assert ins[a][1] == text, (hex(a), ins[a][1])
    if cls == constant(0x296A50A, "cmp eax"):
        force = b8 != constant(0x296A523, "cmp byte ptr [r12 + 0x7b8]")
    else:
        force = b9 != constant(0x296A674, "cmp byte ptr [r12 + 0x7b9]")
    if force:
        return constant(0x296A683, "mov al"), None
    threshold = constant(0x296A53D, "cmp dword ptr [rsp + 0xc]")
    if ignore or cls < threshold:
        return cls, None
    return cls, 0 if cls == threshold else constant(0x296A54A, "mov bpl")


def controls():
    # Mutate instruction bytes in private Python values, disassemble again,
    # then apply the same structural checks and classification.
    ins = code(SPOT)
    cases = list(itertools.product(range(5), (0, 1), (0, 1), (0, 1)))
    baseline = [route(ins, *case) for case in cases]
    for site, offset in [(0x296A50A, -1), (0x296A523, 4), (0x296A674, 4),
                         (0x296A535, 1), (0x296A53D, -1), (0x296A542, 1),
                         (0x296A54A, -1), (0x296A561, 1), (0x296A683, -1)]:
        raw = bytearray(ins[site][0])
        raw[offset] ^= 1
        [(a, n, op, args)] = MD.disasm_lite(bytes(raw), site)
        assert a == site and n == len(raw)
        trial = {**ins, site: (raw, f"{op} {args}")}
        try:
            changed = [route(trial, *case) for case in cases]
        except AssertionError:
            outcome = "anchor rejected"
        else:
            changed_count = sum(x != y for x, y in zip(baseline, changed))
            assert changed_count
            outcome = f"different decisions {changed_count}/40"
        print(f"control {site:#x} {raw.hex()}  {op} {args}  {outcome}")


def decoder():
    main, visitor = 0x273EBC0, 0x1FBECA0
    print("Spot request object visitor")
    assert rip(main, 0x273EC46) == 0x5F46AC
    assert jump(0x5F46AC, 8) == 0x273F176
    assert code(main)[0x273F17E][1] == "call 0x1fbeca0"
    span(main, 0x273EC46, 0x273EC54)
    span(main, 0x273F176, 0x273F183)
    for lo, hi in [(0x1FBEE4A, 0x1FBEE79), (0x1FBEFB0, 0x1FBEFD2),
                   (0x1FBF093, 0x1FBF1D3), (0x1FBF3BD, 0x1FBF3FA),
                   (0x1FBF919, 0x1FBF9A7)]:
        span(visitor, lo, hi)
    ins = code(visitor)
    key = bytes(int(s.split(", ")[1], 0) for a, (_, s) in ins.items()
                if 0x1FBF0C8 <= a <= 0x1FBF149 and s.startswith("cmp byte ptr [rsi"))
    assert key == b"ignorePortfolioMargin"
    assert read(RO, rip(visitor, 0x1FBF91E), 21) == key
    assert read(RO, rip(visitor, 0x1FBF966), 18) == b"\x11duplicate field `"
    assert ins[0x1FBEE76][1] == "mov r14b, 2"
    assert ins[0x1FBF3DA][1] == "and r14b, 1"
    assert ins[0x1FBF3FA][1] == "mov byte ptr [rbp + 8], r14b"
    assert ins[0x1FBF1BB][1] == "test al, al"
    assert ins[0x1FBF1BD][1] == "jne 0x1fbf981"
    assert ins[0x1FBF9A2][1] == "call 0x21df140"
    expected = rel[rip(visitor, 0x1FBF991) + 24]
    assert expected == 0x26A16A0
    span(expected, expected, expected + 24)
    literal = rip(expected, 0x26A16AB)
    assert read(RO, literal, 9) == b"a boolean"
    print(f"  {key.decode()} expected a boolean at {literal:#x}")
    span(0x2E45A40, 0x2E45E40, 0x2E45E6B)
    span(0x2F07400, 0x2F07426, 0x2F07449)
    assert code(0x2F07400)[0x2F07444][0].hex() == "66bda601"
    raw = read(TEXT, 0x14651BB, 12)
    assert raw[:3].hex() == "488d35" and raw[7:] == bytes.fromhex("ba38000000")
    msg = 0x14651C2 + struct.unpack_from("<i", raw, 3)[0]
    failure = read(RO, msg, 56).decode()
    print(f"  0x14651bb {raw.hex()} -> {msg:#x} {failure}")
    assert failure == "Failed to deserialize the JSON body into the target type"
    lines = (HERE / "decoder.tsv").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 9
    for line in lines:
        name, status, body = line.split("\t")
        target = ("200", '{"balances":[]}') if name in {"missing", "false", "true"} else ("422", failure)
        print("MATCH" if (status, body) == target else "MISMATCH", line)


def compare():
    print("Snapshot handler probe, synthetic precomputed replies")
    lines = (HERE / "responses.tsv").read_text(encoding="utf-8").splitlines()
    assert len(lines) == 8
    for (enabled, rich, ignore), line in zip(itertools.product((False, True), repeat=3), lines):
        *columns, body = line.split("\t")
        assert columns == [str(x).lower() for x in (enabled, rich, ignore)]
        if not ignore:
            print("control only (calculation inputs absent):", line)
            continue
        # Empty balances and escrow are fixture preconditions. With ignore set,
        # the flag can stay true, the ratio and three maps are always absent.
        expected = '{"portfolioMarginEnabled":true,"balances":[]}' if enabled else '{"balances":[]}'
        print("MISMATCH" if body != expected else "MATCH", line)
        if body != expected:
            print("  expected", expected)
            assert set(json.loads(body)) - set(json.loads(expected)) == {
                "portfolioMarginRatio", "tokenToPortfolioBorrowRatio",
                "tokenToPortfolioSupplyRatio", "tokenToAvailableAfterMaintenance",
            }


if __name__ == "__main__":
    print("RE-012-i3921-pair23-B-spot-queries", SHA)
    print((HERE / "source.sha256").read_text(encoding="utf-8").strip())
    decoder()
    reverse_edges(bound_chains())
    request_and_response()
    branch_audit()
    controls()
    compare()
