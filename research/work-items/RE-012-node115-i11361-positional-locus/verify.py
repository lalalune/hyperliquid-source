# SPDX-License-Identifier: MIT
"""Selected #115 MessagePack Locus array edges and value transfers. Read only."""
from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json
import sys

import capstone as cs

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections
from fde_extents import parse_cie

if not __debug__:
    raise SystemExit("run without -O")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NODE = "artifacts/node/115/hl-node"
record, = (f for f in json.loads((ROOT / "provenance/artifacts.json").read_text())["files"]
           if f["path"] == NODE)
elf = (ROOT / NODE).read_bytes()
assert len(elf) == record["size"] and sha256(elf).hexdigest() == record["sha256"] == DIGEST
assert elf[:6] == b"\x7fELF\x02\x01" and elf[18:20] == b"\x3e\0"
print("python3 -B research/work-items/RE-012-node115-i11361-positional-locus/verify.py")
print("Linux x86-64 node #115", DIGEST, "bytes", len(elf))
sec = {s["name"]: s for s in sections(elf)}
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
code = {}
used = set()


def read(name, va, n):
    s = sec[name]
    delta = va - s["address"]
    assert s["type"] != 8 and 0 <= delta <= delta+n <= s["size"]
    off = s["offset"] + delta
    return elf[off:off+n]


def word(at):
    return unpack_from("<i", elf, at)[0]


# As in status-context, look up just the selected PC-relative records.
hdr = sec[".eh_frame_hdr"]["offset"]
frame = sec[".eh_frame"]["offset"]
assert hdr == sec[".eh_frame_hdr"]["address"] and frame == sec[".eh_frame"]["address"]
assert elf[hdr:hdr+4] == bytes.fromhex("011b033b") and hdr+4+word(hdr+4) == frame


def fde(entry, decode=True):
    i = bisect_left(range(word(hdr+8)), entry, key=lambda n: hdr+word(hdr+12+8*n))
    row = hdr+12+8*i
    assert hdr+word(row) == entry, hex(entry)
    f = hdr+word(row+4)
    c = f+4-word(f+4)
    assert frame <= c < c+4+word(c) <= f < f+16 <= f+4+word(f) <= frame+sec[".eh_frame"]["size"]
    assert word(c+4) == 0 and parse_cie(elf, c, c+8, c+4+word(c), 0, 0)["fde_encoding"] == 0x1b
    assert f+8+word(f+8) == entry and word(f+12) > 0
    end = entry+word(f+12)
    raw = read(".text", entry, end-entry)
    print(f"FDE {f:#x} CIE {c:#x} [{entry:#x},{end:#x})", sha256(raw).hexdigest())
    if decode:
        last = entry
        for a, size, op, args in md.disasm_lite(raw, entry):
            assert a == last and a not in code
            code[a] = (op, args, raw[a-entry:a-entry+size])
            last += size
        assert last == end


def at(a):
    used.add(a)
    return " ".join(code[a][:2]).rstrip()


def ins(a):
    return next(md.disasm(code[a][2], a))


def pin(a, expected):
    assert at(a) == expected, (hex(a), at(a), expected)


def series(a, *items):
    for item in items:
        pin(a, item)
        a += len(code[a][2])
    return a


def rip(a, va, op="lea"):
    i = ins(a)
    assert code[a][0] == op and "[rip " in at(a) and a+i.size+i.disp == va, hex(a)


def route(start, end, taken=()):
    """Static basic-block walk. Calls return normally. Only listed Jcc edges are taken."""
    a, path, pending = start, [], set(taken)
    while True:
        assert a in code and a not in path, hex(a)
        path.append(a)
        op, args, raw = code[a]
        if a == end:
            assert not pending, pending
            return path
        assert op not in ("ret", "ud2", "int3")
        if op == "jmp" or a in pending:
            assert op.startswith("j") and args.startswith("0x")
            pending.discard(a)
            a = int(args, 16)
        else:
            a += len(raw)


def table(site, base, n, target):
    rip(site, base)
    cell = base+4*n
    raw = read(".rodata", cell, 4)
    assert base+int.from_bytes(raw, "little", signed=True) == target and target in code
    print(f"table {base:#x}[{n}] @{cell:#x} {raw.hex()} -> {target:#x}")


def literal(a, value):
    assert read(".rodata", a, len(value)) == value
    print(f"rodata {a:#x}", repr(value))


def relocation(off, slot, info, target):
    s = sec[".rela.dyn"]
    assert 0 <= off-s["offset"] <= s["size"]-24 and (off-s["offset"]) % 24 == 0
    assert unpack_from("<QQq", elf, off) == (slot, info, target)
    print(f"rela file+{off:#x} slot={slot:#x} info={info:#x} addend={target:#x}")


COPY = 0x64df508
names = "ctx cls scl ftr ust chn pdl uaR blp qus ctr uac vlt hcm pmu msc".split()
children = [
    (0x332c6ad, 0x30d1c60), (0x332dbbb, 0x2f4d3e0), (0x332dc2e, 0x31b5450),
    (0x332e3c8, 0x3393070), (0x332e710, 0x30afe30), (0x332f373, 0x2f35c20),
    (0x332f3ab, 0x3040cb0), (0x332f403, 0x32da770), (0x333060e, 0x3042a30),
    (0x33306ed, 0x3043560), (0x3330782, 0x30426a0), (0x3330cb6, 0x30417f0),
    (0x3330f38, 0x31b4c30), (0x3330fee, 0x3041dd0), (0x3331030, 0x3044cd0),
    (0x3331073, 0x3042550),
]
# index -> remaining-count load, exhaustion block, payload call, callee (negative = GOT)
wrappers = {
    6:  (0x3040cb8, 0x3040cfe, 0x3040d50, -0x64e2590),
    8:  (0x3042a3d, 0x3042a99, 0x3042a53, 0x3309630),
    9:  (0x3043568, 0x30435bd, 0x304357e, 0x325ec80),
    10: (0x30426ae, 0x3042726, 0x30426c4, 0x32a1740),
    11: (0x3041804, 0x3041850, 0x304181a, 0x3292600),
    13: (0x3041dd8, 0x3041e09, 0x3041dea, 0x2f3afc0),
    14: (0x3044cd8, 0x3044d1e, 0x3044d71, -0x64dfeb0),
    15: (0x3042564, 0x30425b0, 0x304257a, 0x328f250),
}
for entry in [0x332c430, 0x2fd7260, 0x32caf70, 0x348e980, 0x38db960, 0x3d4f3c0,
              0x2f6ca60, 0x3183e50, 0x4682470, 0x2f7fe90, 0x3046740]:
    fde(entry)
for k, (_, entry) in enumerate(children):
    fde(entry, k in wrappers or k in (0, 5))
for entry in [0x16815e0, 0x2f6fa30, 0x3482410, 0x14b7aa0, *(v[-1] for v in wrappers.values() if v[-1] > 0)]:
    fde(entry, False)

for args in [(0x1639b0, COPY, (7 << 32) | 6, 0),
             (0x8f9e8, 0x6464530, 8, 0x794eba), (0x8ddf8, 0x6462690, 8, 0x793562),
             (0x13d6d0, 0x64e2580, 8, 0x348e980), (0x8dcf0, 0x64625d8, 8, 0x38db960),
             (0x13d700, 0x64e2590, 8, 0x3482410), (0x1366e0, 0x64dfeb0, 8, 0x14b7aa0),
             (0x136140, 0x64dfca8, 8, 0x16815e0)]:
    relocation(*args)
sym = sec[".dynsym"]["offset"]+7*24
string = sec[".dynstr"]["offset"]+word(sym)
assert elf[string:string+7] == b"memcpy\0" and elf[sym+6:sym+8] == b"\0\0"
print("dynsym[7] undefined memcpy")
for slot, va, value in [(0x6464530, 0x794eba, b"struct Locus with 16 elements"),
                        (0x6462690, 0x793562, b"struct Context with 13 elements")]:
    assert int.from_bytes(read(".data.rel.ro", slot+8, 8), "little") == len(value)
    literal(va, value)
literal(0x794e8a, "".join(names).encode())
literal(0x44a7ff, b"\x0finvalid length \xc0\x0b, expected \xc0\0")
literal(0x795a57, b"locus")
literal(0x94518c, b"u64")
literal(0x459f78, b"Time")
literal(0x793533, b"height")
literal(0x459e8c, b"time")
table(0x332c500, 0x73d2cc, 0xdc, 0x332d98c)
table(0x332c500, 0x73d2cc, 0xdd, 0x332d938)
table(0x332c7d9, 0x73da1c, 0, 0x332c7e9)
table(0x332c7d9, 0x73da1c, 5, 0x332d17f)
table(0x30d218a, 0x68ac4c, 2, 0x30d23a6)
table(0x30d218a, 0x68ac4c, 5, 0x30d24f5)
table(0x348e995, 0x78f3d0, 0xcf-0xc0, 0x348eba0)
table(0x3183ed1, 0x6beed8, 0xa0, 0x31840aa)
table(0x2fd7444, 0x655820, 0, 0x2fd78c1)
table(0x32cb020, 0x720c44, 0xdc, 0x32cb3b7)
for n, branch in enumerate([0x2f35d17, 0x2f35de7, 0x2f35dd3, 0x2f35ddd]):
    table(0x2f35d07, 0x644ea8, n, branch)
    series(branch, f"mov word ptr [rbx], {9+(n<<8):#x}" if n else "mov word ptr [rbx], 9",
           "jmp 0x2f35d52")


def count_path():
    # Fresh marker. Fixarray takes the low nibble. dc and dd use different
    # big-endian widths and enter the same depth guard with r12d = count.
    used.update(route(0x332c430, 0x332c47d))
    used.update(route(0x332c47d, 0x332c50e, [0x332c4b4, 0x332c4d7, 0x332c4e4]))
    series(0x332c47d, "mov r15, rsi", "mov rbx, rdi", "movzx eax, byte ptr [rsi + 0x20]")
    series(0x332c490, "cmp al, 1", "jne 0x332c4fd")
    series(0x332c4a4, "movzx eax, byte ptr [rsi]", "inc rsi")
    series(0x332c4d1, "cmp al, 0xdf", "ja 0x332c515", "cmp al, 0x90", "jae 0x332c4e2")
    series(0x332c4e2, "cmp al, 0xa0", "jae 0x332c4ef", "and al, 0xf", "mov esi, eax",
           "jmp 0x332c66f")
    pin(0x332c66f, "movzx r12d, sil")
    series(0x332c4f5, "cmp al, 0xc0", "jb 0x332d92f", "movzx edi, al")
    series(0x332c507, "movsxd r8, dword ptr [rcx + rdi*4]", "add r8, rcx", "jmp r8")
    for entry in (0x332d98c, 0x332d938):
        used.update(route(entry, 0x332c673))
    series(0x332d994, "cmp rcx, 2", "jb 0x332d9cc", "add rcx, -2",
           "movzx edx, word ptr [rax]", "rol dx, 8", "add rax, 2")
    series(0x332d9b1, "movzx r12d, dx", "jmp 0x332c673")
    series(0x332d940, "cmp rcx, 4", "jb 0x332d9cc", "add rcx, -4",
           "mov r12d, dword ptr [rax]", "add rax, 4", "bswap r12d")
    used.update(route(0x332d9cc, 0x332f754))
    series(0x332d9db, "mov byte ptr [rbx + 8], 1", "jmp 0x332c4be")
    pin(0x332c4c9, "jmp 0x332f754")
    series(0x332c673, "movzx eax, word ptr [r15 + 0x22]", "test ax, ax", "je 0x3331240",
           "dec ax", "mov word ptr [r15 + 0x22], ax", "je 0x332de1e",
           "mov qword ptr [rsp + 0xe8], r15", "test r12d, r12d", "je 0x332e205")
    series(0x332de1e, "mov byte ptr [rbx + 8], 8", "jmp 0x332f754")
    series(0x332db8d, "cmp r12d, 1", "je 0x332e571", "lea r14d, [r12 - 2]",
           "mov dword ptr [rsp + 0xf0], r14d")
    series(0x332dc0e, "test r14d, r14d", "je 0x332e0e2")
    pin(0x332dc1c, "mov qword ptr [rsp + 0x58], r12")
    series(0x332e193, "mov rax, qword ptr [rsp + 0x58]", "cmp eax, 3", "jne 0x332e3ad")
    series(0x332e3ad, "add eax, -4", "mov dword ptr [rsp + 0x18], eax",
           "mov dword ptr [rsp + 0xf0], eax")
    series(0x332e6f8, "cmp dword ptr [rsp + 0x18], 0", "je 0x332ee6e")
    pin(0x332e74a, "mov rdi, qword ptr [rsp + 0x58]")
    series(0x332f307, "cmp edi, 5", "jne 0x332f35e")
    series(0x332f35e, "lea eax, [rdi - 6]", "mov dword ptr [rsp + 0xf0], eax")
    for site, empty in [(0x332f3d7, 0x332fc5f), (0x3330f0c, 0x33310f0)]:
        series(site, "mov eax, dword ptr [rsp + 0xf0]", "test eax, eax", f"je {empty:#x}",
               "dec eax", "mov dword ptr [rsp + 0xf0], eax", "mov rsi, qword ptr [rsp + 0xe8]")
    pin(0x332fc79, "jmp 0x33305f6")
    for k, (load, empty, call, dest) in wrappers.items():
        series(load, "mov eax, dword ptr [rsi + 8]", "test eax, eax", f"je {empty:#x}",
               "dec eax", "mov dword ptr [rsi + 8], eax", "mov rsi, qword ptr [rsi]")
        used.update(route(children[k][1], load))
        if dest < 0:
            rip(call, -dest, "call")
        else:
            used.update(route(load, call))
            pin(call, f"call {dest:#x}")

    # Decremented count, index 14 presence word and the two distinct index 15 sentinels.
    series(0x3044d1e, "mov qword ptr [rbx + 8], 0", "mov byte ptr [rbx], 9")
    series(0x3044d80, "cmp cl, 9", "jne 0x3044d9a", "mov qword ptr [rbx + 8], 1",
           "mov qword ptr [rbx + 0x10], rax", "mov byte ptr [rbx], 9")
    series(0x3331035, "movzx eax, byte ptr [rsp + 0x600]", "cmp al, 9", "jne 0x3331170",
           "cmp dword ptr [rsp + 0x608], 1", "jne 0x3331997")
    pin(0x304255a, "movabs r14, 0x8000000000000001")
    series(0x3042573, "lea rdi, [rsp + 0x28]", "xor edx, edx", "call 0x328f250",
           "mov rax, qword ptr [rsp + 0x28]")
    series(0x3042597, "cmp rax, r14", "jne 0x30425bb")
    series(0x30425ad, "inc r14", "mov qword ptr [rbx], r14")
    pin(0x30425de, "mov qword ptr [rbx], rax")
    used.update(route(0x3044d68, 0x3044d99))
    used.update(route(0x304257f, 0x30425e8, [0x304259a]))
    used.update(route(0x304259c, 0x30425ba))
    series(0x3330ccb, "movabs rcx, 0x8000000000000000", "lea rdx, [rcx + 1]")
    pin(0x3330d09, "mov qword ptr [rsp + 0x178], rdx")
    series(0x3331078, "mov rdx, qword ptr [rsp + 0x600]", "mov r13, qword ptr [rsp + 0x608]",
           "movabs rax, 0x8000000000000000", "add rax, 2")
    series(0x33310c6, "mov qword ptr [rsp + 0x170], rdx", "cmp rdx, rax", "jne 0x333124d")
    series(0x333129e, "mov rax, qword ptr [rsp + 0x178]", "cmp qword ptr [rsp + 0x170], rax",
           "jne 0x3331323")
    pin(0x333130f, "jmp 0x3331340")
    series(0x333168f, "mov eax, dword ptr [rsp + 0xf0]", "test eax, eax", "je 0x33316f6")
    series(0x3331711, "movzx eax, word ptr [r15 + 0x22]", "cmp ax, -1", "je 0x33319e8",
           "inc eax", "mov word ptr [r15 + 0x22], ax")

    # Selected normal (present and successful) arms of the other children.
    take = {0x332c6de, 0x332dc5f, 0x332e19b, 0x332e402, 0x332e74f, 0x332f30a,
            0x332f43a, 0x332fc59, 0x3330649, 0x3330724, 0x33307c8, 0x3330d14,
            0x3330f7d, 0x33310d1, 0x33312ae, 0x3331698}
    full = route(0x332c673, 0x332f76f, take)
    used.update(full)
    assert [a for a in full if code[a][0] == "call" and code[a][1].startswith("0x")] == [
        a for a, _ in children]
    for k, (site, target) in enumerate(children):
        pin(site, f"call {target:#x}")
        before = [at(a) for a in full[full.index(site)-5:full.index(site)]]
        assert "lea rdi, [rsp + 0x600]" in before, k
        reader = ("lea rsi, [rsp + 0xe8]" if k in wrappers else
                  "mov rsi, qword ptr [rsp + 0xe8]" if k in (7, 12) else "mov rsi, r15")
        assert reader in before, k
    assert [a for a in full if code[a][1].startswith("dword ptr [rsp + 0xf0],")] == [
        0x332db9c, 0x332e3b4, 0x332f361, 0x332f3e8, 0x3330f1d]
    # Verify exhausted-wrapper representations against the corresponding caller tests.
    pin(0x3040cfe, "mov word ptr [rbx], 0x209")
    series(0x332f3b8, "movzx ecx, byte ptr [rsp + 0x601]", "mov byte ptr [rsp + 0xf], cl",
           "cmp al, 9", "jne 0x332f994", "cmp byte ptr [rsp + 0xf], 2", "je 0x333178f")
    pin(0x3042a99, "mov qword ptr [rbx], 2")
    pin(0x3330613, "mov r12, qword ptr [rsp + 0x600]")
    series(0x3330645, "cmp r12, 3", "jne 0x333066b")
    series(0x3330686, "cmp r12d, 2", "je 0x33317c6")
    series(0x30435bd, "xorps xmm0, xmm0", "movups xmmword ptr [rbx], xmm0")
    pin(0x33306f2, "mov r13, qword ptr [rsp + 0x608]")
    series(0x333071c, "cmp dword ptr [rsp + 0x600], 1", "jne 0x3330746")
    series(0x3330746, "cmp r13, 1", "jne 0x3331830")
    series(0x3042726, "mov dword ptr [rbx + 0x10], 0", "mov qword ptr [rbx], 0")
    pin(0x3330797, "mov ebp, dword ptr [rsp + 0x610]")
    series(0x33307c0, "cmp dword ptr [rsp + 0x600], 1", "jne 0x3330c83")
    series(0x3330c9e, "test ebp, ebp", "je 0x333189a")
    pin(0x30417fa, "movabs r14, 0x8000000000000000")
    pin(0x3041850, "mov qword ptr [rbx], r14")
    pin(0x3330cbb, "mov rax, qword ptr [rsp + 0x600]")
    series(0x3330d11, "cmp rax, rdx", "jne 0x3330e79")
    series(0x3330e99, "movabs rcx, 0x8000000000000000", "cmp rax, rcx", "je 0x3331904")
    pin(0x3041e09, "mov word ptr [rbx], 0x309")
    series(0x3330ff3, "movzx eax, byte ptr [rsp + 0x600]", "movzx ecx, byte ptr [rsp + 0x601]",
           "mov dword ptr [rsp + 0x88], ecx", "cmp al, 9", "jne 0x333115e",
           "cmp byte ptr [rsp + 0x88], 3", "je 0x3331975")

    # For shorter prefixes, retain the normal decisions up to the first
    # exhaustion. At 3 and 5 equality falls through. At 7 the uaR default
    # skips its payload and rejoins the (still empty) blp wrapper.
    exits = [0x332c69a, 0x332db91, 0x332dc11, 0x332e19b, 0x332e6fd, 0x332f30a,
             0x332f3d1, 0x333068a, 0x333068a, 0x333074a, 0x3330ca0, 0x3330ea6,
             0x3330f15, 0x333101a, 0x333104d]
    results = []
    for n in range(17):
        if n < 15:
            guard = exits[n]
            choices = take.intersection(full[:full.index(guard)])
            if n not in (3, 5):
                choices.add(guard)
            if n == 7:
                choices.difference_update((0x332f43a, 0x332fc59))
                choices.add(0x332f3e0)
            path = route(0x332c673, 0x332f76f, choices)
            formatter, = [a for a in path if code[a][0:2] == ("call", "0x2f7fe90")]
            j = path.index(formatter)
            rip(path[j-4], 0x6464530)
            missing = 8 if n == 7 else n
            pin(path[j-1], ("xor esi, esi" if not n else "mov esi, " +
                            (str(missing) if missing < 10 else hex(missing))))
            assert 0x332f754 in path and 0x332e02a not in path
            result = f"invalid_length({missing}) call={formatter:#x} result=2"
        else:
            path = full if n == 16 else route(0x332c673, 0x332f76f, take-{0x33312ae})
            assert (0x3331323 if n == 16 else 0x33312b0) in path
            assert 0x333170b in path and 0x332e02a in path and 0x332f754 not in path
            result = "success msc=" + ("present" if n == 16 else "default")
            locus_copy(path)
        used.update(path)
        # Count only payloads. A wrapper reached with an empty descriptor
        # returns its sentinel without invoking the inner decoder.
        left = n + ins(0x332f35e).disp if n >= 6 else None
        payloads = []
        for k, (site, _) in enumerate(children):
            if site not in path:
                continue
            if k >= 6:
                assert left is not None
                if k in wrappers and left == 0:
                    continue
                assert left > 0 and (k in wrappers or k in (7, 12))
                left -= 1
            payloads.append(k)
        assert payloads == list(range(n)) and left in (0, None), n
        results.append(f"n={n:2} payloads={len(payloads):2} {result}")
    for error in (0x332c6e4, 0x332f650, 0x33310d7):
        path = route(error, 0x332f76f)
        assert 0x332f754 in path and 0x332e02a not in path
        used.update(path)
    rip(0x2f7fed3, 0x44a7ff)
    pin(0x2f7fedf, "call 0x3046740")
    used.update(route(0x2f7fe90, 0x2f7feec))
    used.update(route(0x3046740, 0x30467cb))
    pin(0x304674e, "mov rbx, rdi")
    pin(0x30467bd, "mov byte ptr [rbx], 6")
    pin(0x332f754, "mov qword ptr [rbx], 2")
    pin(0x332f76f, "ret")
    return results


def context():
    # Same child and types as the keyed reader, with a different result scratch area.
    series(0x332c7e9, "cmp qword ptr [rsp + 0x88], 2", "jne 0x3330098",
           "lea rdi, [rsp + 0xc70]", "mov rsi, r15", "xor edx, edx", "call 0x30d1c60")
    rip(0x3330098, 0x794e8a)
    pin(0x33300a7, "mov qword ptr [rsp + 0x2f8], 3")
    series(0x332c6a0, "lea rdi, [rsp + 0x600]", "mov rsi, r15", "xor edx, edx",
           "call 0x30d1c60", "mov rcx, qword ptr [rsp + 0x600]")
    series(0x332c6da, "cmp rcx, 2", "jne 0x332db13")
    used.update(route(0x30d3811, 0x30d382e))
    used.update(route(0x30d2bdb, 0x30d2bfb))
    used.update(route(0x30d3d44, 0x30d3c59))
    pin(0x332c6fe, "jmp 0x332f726")
    pin(0x30d1c71, "mov rbx, rdi")
    rip(0x30d3376, 0x6462690)
    pin(0x30d3c3e, "mov qword ptr [rbx], 2")
    pin(0x30d23af, "je 0x30d3aa4")
    rip(0x30d3aa4, 0x793533)
    pin(0x30d3ab0, "mov qword ptr [rsp + 0x38], 6")
    pin(0x30d23f9, "jmp 0x30d2bdb")
    rip(0x30d2be9, 0x64e2580, "call")
    series(0x30d2bef, "movzx eax, byte ptr [rsp + 0x50]", "mov rcx, qword ptr [rsp + 0x58]",
           "cmp al, 9", "jne 0x30d3226", "mov qword ptr [rsp + 0x198], rcx")
    series(0x30d31b2, "mov rax, qword ptr [rsp + 0x198]", "mov qword ptr [rbx + 0x28], rax")
    # Unsigned scalar expected type, uint64 marker and eight-byte success payload.
    rip(0x348ec49, 0x64625c0)
    rip(0x38db96b, 0x94518c)
    pin(0x38db972, "mov edx, 3")
    series(0x348e989, "lea eax, [r8 - 0xc0]", "cmp eax, 0x20", "ja 0x348e9e0")
    series(0x348eba8, "cmp rcx, 8", "jae 0x348ebd4")
    series(0x348ebd4, "add rcx, -8", "mov rdx, qword ptr [rax]", "add rax, 8", "bswap rdx",
           "mov qword ptr [rsi + 0x10], rax", "mov qword ptr [rsi + 0x18], rcx",
           "mov qword ptr [rdi + 8], rdx", "mov byte ptr [rdi], 9")
    pin(0x30d24fd, "jne 0x30d3a05")
    rip(0x30d3a05, 0x459e8c)
    pin(0x30d3a11, "mov qword ptr [rsp + 0x38], 4")
    series(0x30d250b, "call 0x3d4f3c0", "movzx eax, byte ptr [rsp + 0x50]", "cmp al, 9",
           "jne 0x30d3792", "mov eax, dword ptr [rsp + 0x54]", "mov dword ptr [rsp + 0xe4], eax",
           "mov rax, qword ptr [rsp + 0x58]", "mov qword ptr [rsp + 0x1a8], rax")
    pin(0x30d2ee7, "mov ebp, dword ptr [rsp + 0xe4]")
    series(0x30d31fe, "mov dword ptr [rbx + 0x60], ebp", "mov rax, qword ptr [rsp + 0x1a8]",
           "mov qword ptr [rbx + 0x64], rax", "mov dword ptr [rbx + 0x6c], r12d")
    rip(0x3d4f3c0, 0x459f78)
    series(0x3d4f3c7, "mov ecx, 4", "jmp 0x2f6ca60")
    rip(0x2f6ca8b, 0x459f78)
    series(0x2f6ca97, "mov ecx, 4", "call 0x2f6fa30")
    used.update(route(0x2f6ca60, 0x2f6cafc, [0x2f6ca6c]))
    # Corresponding positional Context transfers.
    series(0x30d32f3, "cmp r15d, 2", "je 0x30d3376")
    pin(0x30d3346, "jmp 0x30d3808")
    rip(0x30d381c, 0x64e2580, "call")
    series(0x30d3822, "movzx eax, byte ptr [rsp + 8]", "mov r13, qword ptr [rsp + 0x10]",
           "cmp al, 9", "jne 0x30d39c1")
    series(0x30d388b, "cmp r15d, 5", "je 0x30d39e8")
    series(0x30d38aa, "call 0x3d4f3c0", "movzx eax, byte ptr [rsp + 8]",
           "cmp al, 9", "jne 0x30d3bfe", "mov eax, dword ptr [rsp + 0xc]",
           "mov dword ptr [rsp + 0x100], eax", "test eax, eax", "je 0x30d39e8",
           "mov rax, qword ptr [rsp + 0x10]", "mov qword ptr [rsp + 0x120], rax")
    series(0x30d3bd0, "test eax, eax", "je 0x30d3c5a")
    pin(0x30d3c8d, "mov qword ptr [rsp + 0x78], r13")
    series(0x30d3cea, "mov eax, dword ptr [rsp + 0x100]", "mov dword ptr [rsp + 0xb0], eax",
           "mov rax, qword ptr [rsp + 0x120]", "mov qword ptr [rsp + 0xb4], rax")
    series(0x30d3d50, "movaps xmm0, xmmword ptr [rsp + 0xb0]",
           "movups xmmword ptr [rbx + 0x60], xmm0")
    pin(0x30d3d80, "movaps xmm2, xmmword ptr [rsp + 0x70]")
    pin(0x30d3d8d, "jmp 0x30d2ed1")
    pin(0x30d2ed5, "movups xmmword ptr [rbx + 0x20], xmm2")


def chain():
    pin(0x332d184, "jne 0x333048e")
    rip(0x333048e, 0x794e99)
    pin(0x333049d, "mov qword ptr [rsp + 0x2f8], 3")
    pin(0x332d195, "call 0x2f35c20")
    series(0x332f378, "movzx eax, byte ptr [rsp + 0x600]", "movzx r14d, byte ptr [rsp + 0x601]",
           "cmp al, 9", "jne 0x332f650", "cmp r14b, 4", "je 0x332f30c")
    rip(0x332f30c, 0x6464530)
    series(0x332f322, "mov esi, 5", "call 0x2f7fe90")
    # Fresh fixstr a5/a7 -> cached marker a0, low five bits -> string visitor.
    used.update(route(0x2f35c20, 0x2f35d15, [0x2f35c56, 0x2f35d89, 0x2f35df3, 0x2f35e18, 0x2f35c81]))
    series(0x2f35dfb, "mov edx, eax", "and dl, 0x1f", "cmp al, 0xc0", "movzx eax, al",
           "mov ecx, 0xa0", "cmovae ecx, eax", "mov eax, edx",
           "mov byte ptr [rsi + 0x20], cl", "mov byte ptr [rsi + 0x21], al")
    series(0x2f35ce9, "mov edx, 1", "call 0x3183e50", "movzx ecx, byte ptr [rsp + 0x18]",
           "movzx eax, byte ptr [rsp + 0x19]", "cmp cl, 9", "jne 0x2f35d1e")
    used.update(route(0x3183e50, 0x3183edf, [0x3183e69]))
    used.update(route(0x31840aa, 0x318436a, [0x31842b0]))
    rip(0x31842e4, 0x64dfca8, "call")
    series(0x31842ea, "cmp dword ptr [rsp], 1", "jne 0x3184319")
    series(0x31842fb, "call 0x4682470", "cmp byte ptr [rsp + 0x20], 9", "jne 0x318436b",
           "movzx eax, byte ptr [rsp + 0x21]", "mov byte ptr [r15 + 1], al",
           "mov byte ptr [r15], 9")
    series(0x2f35d52, "test bpl, bpl", "je 0x2f35e32")
    pin(0x2f35e3b, "ret")
    series(0x4682477, "mov rax, rdi", "cmp rdx, 5", "jne 0x46824be")
    series(0x46824be, "cmp rdx, 7", "jne 0x468257d", "movzx ecx, byte ptr [rsi]",
           "cmp ecx, 0x4d", "je 0x468254c", "cmp ecx, 0x54", "je 0x468251b",
           "cmp ecx, 0x53", "jne 0x468257d")
    for tag, (name, a) in enumerate([(b"Local", 0x4682480), (b"Sandbox", 0x46824de),
                                     (b"Testnet", 0x468251b), (b"Mainnet", 0x468254c)]):
        for i in range(int(tag != 0), len(name)):
            ptr = f"[rsi + {i}]" if i else "[rsi]"
            a = series(a, f"cmp byte ptr {ptr}, {name[i]:#x}", "jne 0x468257d")
        pin(a, "mov word ptr [rax], " + (hex(9+256*tag) if tag else "9"))

def locus_copy(path):
    # Static byte provenance for the Context loads and stores. No value decoding.
    # The last lane of time starts in one vector and ends in the next.
    first = [(0x332c6b2, 0x332db13), (0x332c6ba, 0x332db18), (0x332c6c2, 0x332db20),
             (0x332c6ca, 0x332db28), (0x332c6d2, 0x332dc17), (0x332db2d, 0x332db35),
             (0x332db3d, 0x332db45)]
    first += [(0x332db4d+8*i, 0x332db85-8*i) for i in range(4)]
    second = [(0x33314b1, 0x33314b9), (0x33314c1, 0x33314c9)]
    second += [(0x33314d1+8*i, 0x3331509-8*i) for i in range(4)]
    second += [(0x333152c, 0x3331531), (0x3331539, 0x3331541), (0x3331549, 0x3331551),
               (0x3331559, 0x333155e), (0x3331566, 0x333156b)]

    def through_pairs(origins, pairs):
        result = {}
        for load, store in pairs:
            a, b = ins(load), ins(store)
            assert a.mnemonic in ("mov", "movups", "movaps") and b.mnemonic in ("mov", "movups", "movaps")
            assert path.index(load) < path.index(store)
            reg, src = a.operands
            dst, out = b.operands
            assert reg.type == out.type == cs.CS_OP_REG and reg.reg == out.reg
            assert src.type == dst.type == cs.CS_OP_MEM and dst.size == src.size
            assert a.reg_name(src.mem.base) == b.reg_name(dst.mem.base) == "rsp"
            assert not src.mem.index and not dst.mem.index
            for j in range(src.size):
                assert b.disp+j not in result and a.disp+j in origins, hex(load)
                result[b.disp+j] = origins[a.disp+j]
        assert len(result) == len(origins)
        return result

    source = {0x600+i: i for i in range(128)}
    saved = through_pairs(source, first)
    staged = through_pairs(saved, second)
    assert [saved[0x1840+i] for i in range(0x58)] == list(range(0x28, 0x80))
    assert [staged[0x2e00+i] for i in range(0x58)] == list(range(0x28, 0x80))
    series(0x3331573, "lea rdi, [rsp + 0x1c98]", "lea rsi, [rsp + 0x2e00]", "mov edx, 0xa10")
    rip(0x3331588, COPY, "call")
    for i in range(0x58):
        staged[0x1c98+i] = staged[0x2e00+i]
    assert [staged[0x1c70+i] for i in range(128)] == list(range(128))
    pin(0x3331687, "mov byte ptr [rsp + 0x280a], r14b")
    assert ins(0x3331687).disp - ins(0x3331531).disp == 0xb9a
    for a in path[path.index(0x332f380)+1:path.index(0x3331687)]:
        if code[a][0] not in ("test", "cmp"):
            assert code[a][1].split(",")[0] not in ("r14", "r14d", "r14w", "r14b"), hex(a)
    series(0x33316f6, "lea rdi, [rsp + 0xc70]", "lea rsi, [rsp + 0x1c70]", "mov edx, 0xba0")
    rip(0x333170b, COPY, "call")
    series(0x3331727, "lea rsi, [rsp + 0xc70]", "jmp 0x332e022")
    series(0x332e022, "mov edx, 0xba0", "mov rdi, rbx")
    rip(0x332e02a, COPY, "call")
    pin(0x332e030, "jmp 0x332f75b")
    pin(0x332f75b, "mov rax, rbx")


def exchange():
    # Named locus. The first 40 bytes are separate from the selected tail.
    rip(0x2fe0219, 0x795a57)
    pin(0x2fe0228, "mov qword ptr [rsp + 0x2ef8], 5")
    pin(0x2fd72cb, "mov rbx, rdi")
    pin(0x2fd72d8, "mov qword ptr [rsp + 0x4b38], 2")
    pin(0x2fd73fb, "mov r12, rsi")
    pin(0x2fd77f4, "mov r13, qword ptr [r12]")
    series(0x2fd78b0, "movzx eax, byte ptr [rsp + 0x2ef1]", "movsxd rax, dword ptr [r15 + rax*4]",
           "add rax, r15", "jmp rax", "cmp dword ptr [rsp + 0x4b38], 2", "jne 0x2fe0219",
           "lea rdi, [rsp + 0xb38]", "mov rsi, r13", "xor edx, edx", "call 0x332c430",
           "mov r14, qword ptr [rsp + 0xb38]")
    used.update(route(0x2fd78c1, 0x2fd77cf, [0x2fd7935]))
    series(0x2fd7908, "cmp r14, 2", "je 0x2fdb9f4", "lea rdi, [rsp + 0x1f40]",
           "mov edx, 0xb78", "lea rsi, [rsp + 0xb60]")
    rip(0x2fd7927, COPY, "call")
    pin(0x2fd7944, "mov qword ptr [rsp + 0x4b38], r14")
    series(0x2fd796b, "lea rsi, [rsp + 0x1f40]", "mov edx, 0xb78", "lea rdi, [rsp + 0x4b60]",
           "jmp 0x2fd77cf")
    rip(0x2fd77cf, COPY, "call")
    series(0x2fda85b, "cmp dword ptr [rsp + 0x4b38], 2", "je 0x2fd759f",
           "mov qword ptr [rsp + 0xd0], rbx", "lea rdi, [rsp + 0x2ef0]",
           "lea rsi, [rsp + 0x4b38]", "mov edx, 0xba0")
    rip(0x2fda886, COPY, "call")
    rip(0x2fe4639, COPY, "mov")
    series(0x2fe464f, "lea rdi, [rsp + 0xb38]", "lea rsi, [rsp + 0x2ef0]", "mov edx, 0xba0", "call rbp")
    series(0x2fe4c55, "mov edx, 0x10e8", "mov rdi, rbx", "lea rsi, [rsp + 0xb38]", "call rbp")
    used.update(route(0x32cb0ba, 0x32cb870, [0x32cb10d, 0x32cb271]))
    pin(0x32cb0ba, "mov r14, rdi")
    series(0x32cb0cc, "lea rdi, [rsp + 0x4060]", "lea rsi, [rsp + 0xbfa0]", "call 0x2fd7260",
           "mov r15, qword ptr [rsp + 0x4060]")
    series(0x32cb109, "cmp r15, 2", "jne 0x32cb221")
    series(0x32cb221, "lea rsi, [rsp + 0x4088]", "lea rdi, [rsp + 0x9820]", "mov edx, 0x2780")
    rip(0x32cb236, COPY, "call")
    series(0x32cb260, "mov qword ptr [rsp + 0x97f8], r15", "mov eax, dword ptr [rsp + 0xbfa8]",
           "test eax, eax", "je 0x32cb797")
    series(0x32cb797, "lea rdi, [rsp + 0x1098]", "lea rsi, [rsp + 0x97f8]", "mov edx, 0x27a8")
    rip(0x32cb7ac, COPY, "call")
    series(0x32cb7c6, "lea rsi, [rsp + 0x1098]", "jmp 0x32cb868")
    series(0x32cb868, "mov edx, 0x27a8", "mov rdi, r14")
    rip(0x32cb870, COPY, "call")

    series(0x32cb01c, "movzx r8d, al")
    series(0x32cb027, "movsxd r9, dword ptr [rcx + r8*4]", "add r9, rcx", "jmp r9")
    # Exchange array16, first child and selected later aggregate copies only.
    used.update(route(0x32cb3b7, 0x32cb49c, [0x32cb1c1]))
    series(0x32cb3bf, "cmp rcx, 2", "jb 0x32cb3f6", "add rcx, -2",
           "movzx edx, word ptr [rax]", "rol dx, 8")
    used.update(route(0x32ccb5e, 0x32cb81c))
    series(0x32cb3dc, "movzx edx, dx", "jmp 0x32cb144")
    series(0x32cb15e, "mov qword ptr [rsp + 0xf8], rdi", "mov qword ptr [rsp + 0x50], rbx",
           "mov dword ptr [rsp + 0x58], edx", "test edx, edx", "mov qword ptr [rsp + 0xe0], rdx",
           "je 0x32cb9ad", "lea ebp, [rdx - 1]", "mov dword ptr [rsp + 0x58], ebp",
           "lea rdi, [rsp + 0x1098]", "mov rsi, rbx", "xor edx, edx", "call 0x332c430",
           "mov r14, qword ptr [rsp + 0x1098]")
    series(0x32cb1b8, "cmp r14, 2", "movaps xmmword ptr [rsp + 0x40], xmm0", "jne 0x32cb457")
    series(0x32cb457, "lea rsi, [rsp + 0x10c0]", "lea r15, [rsp + 0x7258]",
           "mov edx, 0xb78", "mov rdi, r15")
    rip(0x32cb46f, COPY, "call")
    pin(0x32cb494, "mov qword ptr [rsp + 0x7230], r14")
    rip(0x32cfedf, COPY, "mov")
    pin(0x32cfeee, "mov r13, qword ptr [rsp + 0x7230]")
    series(0x32cff13, "lea rdi, [rsp + 0xcb58]", "mov edx, 0xb78", "mov rsi, r15", "call r14")
    pin(0x32d03c8, "mov rdx, r13")
    pin(0x32d049e, "jmp 0x32cbe27")
    series(0x32cbe4e, "cmp rdx, 2", "jne 0x32cbe74")
    series(0x32cbe74, "lea rdi, [rsp + 0x4088]", "lea rsi, [rsp + 0xcb58]")
    rip(0x32cbe84, COPY, "mov")
    series(0x32cbe8b, "mov rbp, rdx", "mov edx, 0x10c0", "call r14")
    pin(0x32cc231, "mov qword ptr [rsp + 0x4060], rbp")
    series(0x32ccb1c, "mov eax, dword ptr [rsp + 0x58]", "test eax, eax", "je 0x32ccb5e")
    series(0x32ccb5e, "lea rdi, [rsp + 0x97f8]", "lea rsi, [rsp + 0x4060]", "mov edx, 0x27a8")
    rip(0x32ccb73, COPY, "call")
    series(0x32ccb8d, "lea rsi, [rsp + 0x97f8]", "mov edx, 0x27a8", "mov rdi, qword ptr [rsp + 0xf8]")
    rip(0x32ccba2, COPY, "call")


def verify():
    results = count_path()
    context()
    chain()
    exchange()
    return results


results = verify()


def preserved(start, end, register):
    """Check writes on the intersection of forward and backward direct CFG reachability."""
    pending, seen, pred = [start], set(), {}
    while pending:
        a = pending.pop()
        if a in seen or a == end:
            continue
        seen.add(a)
        op, args, raw = code[a]
        if op in ("ret", "int3", "ud2"):
            continue
        dests = [] if op == "jmp" else [a+len(raw)]
        if op.startswith("j"):
            assert args.startswith("0x"), hex(a)
            dests.append(int(args, 16))
        for b in dests:
            pred.setdefault(b, []).append(a)
            pending.append(b)
    live, pending = set(), [end]
    while pending:
        b = pending.pop()
        for a in pred.get(b, ()):
            if a not in live:
                live.add(a)
                pending.append(a)
    assert start in live
    for a in sorted(live):
        i = ins(a)
        assert not any(i.reg_name(reg) in (register, register+"d", register+"w", register+"b")
                       for reg in i.regs_access()[1]), hex(a)
    print(f"preserved {register} {start:#x} -> {end:#x}, {len(live)} direct-CFG instructions")


preserved(0x332f389, 0x3331687, "r14")
preserved(0x32cb46c, 0x32cff20, "r15")
preserved(0x32cfef6, 0x32d03c8, "r13")
print("Selected instruction windows, ELF VA, raw bytes, Intel syntax")
for a in sorted(used):
    print(f"{a:#x} {code[a][2].hex():<22} {at(a)}")
print("Locus sequence, zero-based. Conditional on successful present children.")
for k, (a, target) in enumerate(children):
    via = ""
    if k in wrappers:
        _, empty, payload, dest = wrappers[k]
        via = f" empty={empty:#x} payload={payload:#x} -> {'slot ' if dest < 0 else ''}{abs(dest):#x}"
    print(f"{k:2} {names[k]:3} {a:#x} -> {target:#x}{via}")
for result in results:
    print(result)
print("Context +0x00..+0x7f includes height +0x28 (8), time +0x60 (12)")
print("chn +0xb9a (1) Local=0 Sandbox=1 Testnet=2 Mainnet=3")
print("Exchange slot 0 tail +0x28..+0xb9f retained, map and array")

# Mutate a single instruction in memory *after* authentication. Re-decode it
# and rerun the semantic checks, without relying on the original body hashes.
controls = [
    (0x332d9a1, -1, "array16 byte order"), (0x332d994, -1, "array16 width"),
    (0x332c6ad, -4, "Context target"), (0x332c6da, -1, "Context error tag"),
    (0x30d381c, -4, "height reader"), (0x30d3c8d, -1, "height staging"),
    (0x30d38aa, -4, "Time target"), (0x30d3d58, -1, "time destination"),
    (0x332db4d, -4, "height source"), (0x332db65, -4, "time low source"),
    (0x33314c9, -4, "time high destination"), (0x332f307, -1, "chn index"),
    (0x332f35e, -1, "remaining bias"), (0x332f373, -4, "chain target"),
    (0x332f380, -4, "chain byte"), (0x332f391, -1, "chain absence"),
    (0x4682570, -1, "Mainnet tag"), (0x3331687, -4, "chain destination"),
    (0x304256b, -1, "msc decrement"), (0x3042569, 0, "msc exhaustion"),
    (0x3044d85, -4, "pmu presence"), (0x33319ad, -4, "length operand"),
    (0x33312ae, 0, "msc default"), (0x3331698, 0, "remaining branch"),
    (0x3331583, -4, "Context tail extent"), (0x3331706, -4, "Locus extent"),
    (0x332e02a, -4, "return import"), (0x2fd78dc, -4, "named caller"),
    (0x2fd7978, -4, "named destination"), (0x32cb193, -4, "array caller"),
    (0x32cb45f, -4, "array destination"), (0x32cbe8e, -4, "array aggregate extent"),
]
for a, pos, label in controls:
    original = code[a]
    raw = bytearray(original[2])
    raw[pos] ^= 1
    (pc, size, op, args), = md.disasm_lite(bytes(raw), a)
    assert pc == a and size == len(raw) and (op, args) != original[:2]
    code[a] = (op, args, bytes(raw))
    try:
        verify()
    except AssertionError:
        print(f"REJECT {a:#x} {label} {original[2].hex()} -> {raw.hex()} ({op} {args})")
    else:
        raise ValueError(f"missed {label} at {a:#x}")
    finally:
        code[a] = original
assert verify() == results
print(f"PASS selected static paths n=0..16, {len(controls)}/{len(controls)} corruptions rejected")
