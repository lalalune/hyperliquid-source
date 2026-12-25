"""RE-002 #3929. Static ELF64 little-endian inspection, from repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_REG_RIP
from elftools.elf.elffile import ELFFile


def check(condition, label):
    if not condition:
        raise ValueError(label)


node = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(node).hexdigest()
check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("node115", digest)
elf = ELFFile(BytesIO(node))
segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]


def read(va, size):
    for s in segments:
        off = va - s["p_vaddr"]
        if 0 <= off and off + size <= s["p_filesz"]:
            start = s["p_offset"] + off
            return node[start:start + size]
    raise ValueError(hex(va))


relative = {a: v for a, info, v in iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
            if info == 8}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
ins = {}
sender, notify, cleanup = 0x5a3d650, 0x5963c70, 0x59479a0
cie = 0x103d604
check(read(cie + 4, 21) == bytes.fromhex("00000000 01 7a504c5200 017810 07 9b11244b05 1b1b"), "CIE")
frames = [
    (sender, 128, 0x13a2e2c, 0x3e4b7c, "38d1b84a39a3759016d4784a44303213b0abe7de63622d01224645a9641b3c2d"),
    (notify, 1121, 0x1391428, 0x3db178, "56bd4b50f5bbf59f37b9852483dd1a1473659e3496d66b855a519aae86b2da11"),
    (cleanup, 213, 0x138c6ac, 0x3d91a8, "fa20b6b3539202b58ca6c0c99b1eb18bc7a6209e5f8362a2e29f3e556fd66a95"),
]
for base, size, fde, lsda, expected in frames:
    back, pc, length, aug, table = unpack_from("<IiIBi", read(fde + 4, 17))
    check((fde + 4 - back, fde + 8 + pc, length, aug, fde + 17 + table)
          == (cie, base, size, 4, lsda), "FDE")
    raw = read(base, size)
    check(sha256(raw).hexdigest() == expected, "body")
    decoded = list(md.disasm(raw, base))
    check(sum(i.size for i in decoded) == size, "decode")
    ins.update((i.address, i) for i in decoded)
    print(f"fde={fde:x} lsda={lsda:x} body={base:x}+{size} sha256={expected}")


def rip(pc):
    i = ins[pc]
    mem = i.operands[-1].mem
    check(mem.base == X86_REG_RIP, "rip")
    return pc + i.size + mem.disp


vendor = Path("src/net-utils/vendor")
tokio = vendor / "tokio-1.53.1/src"
for pc, path, line, col, statement in [
    (0x5963f50, "sync/broadcast.rs", 1054, 29, "assert!(queued.load(Relaxed));"),
    (0x5963f9d, "util/wake_list.rs", 35, 9, "self.inner[self.curr] = MaybeUninit::new(val);"),
    (0x5963f8b, "util/wake_list.rs", 36, 9, "self.curr += 1;"),
]:
    loc = rip(pc)
    n, row, column = unpack_from("<QII", read(loc + 8, 16))
    check(read(relative[loc], n).endswith(("z_vendor/tokio/src/" + path).encode()), "path")
    check((row, column) == (line, col), "location")
    check((tokio / path).read_text().splitlines()[row - 1] == " " * (col - 1) + statement, "line")
    print(f"{pc:x} -> {loc:x} RELATIVE {relative[loc]:x} {path}:{row}:{column}")
check(read(rip(0x5963f49), 38) == b"assertion failed: queued.load(Relaxed)", "assert")
for file, fragments in [
    (tokio / "loom/std/parking_lot.rs", ["MutexGuard(PhantomData, self.1.lock())"]),
    (vendor / "parking_lot-0.12.3/src/mutex.rs", ["lock_api::MutexGuard<'a, RawMutex, T>"]),
    (vendor / "parking_lot-0.12.3/src/raw_mutex.rs", ["self.lock_slow(None)", "self.unlock_slow(false)"]),
    (vendor / "lock_api-0.4.14/src/mutex.rs", ["mutex: &'a Mutex<R, T>", "self.raw.lock();",
                                            "self.mutex.raw.unlock();"]),
]:
    data = file.read_bytes()
    check(all(x.encode() in data for x in fragments), "source")
    print("candidate", file.relative_to(vendor).as_posix(), sha256(data).hexdigest())


def sequence(pc, *expected):
    for text in expected:
        i = ins[pc]
        check((i.mnemonic + " " + i.op_str).strip() == text, hex(pc))
        pc += i.size


sequence(0x5a3d662, "lea rsi, [r15 + 0x28]", "mov cl, 1", "xor eax, eax",
         "lock cmpxchg byte ptr [r15 + 0x28], cl", "jne 0x5a3d69a",
         "lea rdi, [r15 + 0x10]", "mov byte ptr [r15 + 0x50], 1", "call 0x5963c70")
sequence(0x5a3d69a, "mov rdi, rsi", "mov edx, 0x3b9aca00", "mov r14, rsi")
sequence(0x5a3d6ab, "mov rsi, r14", "jmp 0x5a3d672")
sequence(0x5963c81, "mov rbx, rsi", "mov r14, rdi")
sequence(0x5963ce9, "mov byte ptr [rsp + 0x48], 0", "mov qword ptr [rsp + 0x40], r14")
sequence(0x5963cff, "add r14, 0x18")
sequence(0x5963d30, "cmp rcx, 0x20", "jae 0x5963de0")
sequence(0x5963de0, "mov al, 1", "mov qword ptr [rsp + 8], rbx", "xor ecx, ecx",
         "lock cmpxchg byte ptr [rbx], cl", "jne 0x5963e3e")
sequence(0x5963e3e, "mov rdi, qword ptr [rsp + 8]", "xor esi, esi")
sequence(0x5963e4b, "jmp 0x5963def")
sequence(0x5963e20, "cmp r15, rbp", "je 0x5963d10")
sequence(0x5963d10, "xor eax, eax", "mov cl, 1", "lock cmpxchg byte ptr [r14], cl",
         "mov rax, r14", "mov r15, rbx", "jne 0x5963e4d")
sequence(0x5963e4d, "mov rdi, r14", "mov edx, 0x3b9aca00")
sequence(0x5963e5b, "mov rax, r14", "jmp 0x5963d25")
sequence(0x5963d2d, "mov rbx, rax")
sequence(0x5963d48, "cmp rax, r15", "je 0x5963e63")
sequence(0x5963e63, "mov byte ptr [rsp + 0x48], 1", "xor ecx, ecx", "mov al, 1",
         "lock cmpxchg byte ptr [rbx], cl", "jne 0x5963f64")
sequence(0x5963f64, "xor ebp, ebp", "mov rdi, rbx", "xor esi, esi")
sequence(0x5963f71, "jmp 0x5963e76")
sequence(0x596405d, "call 0x5cef960", "xor ebp, ebp", "mov rbx, qword ptr [rsp + 8]", "jmp 0x596407a")
sequence(0x5964031, "call 0x5cef960", "xor ebp, ebp", "jmp 0x596407a")
sequence(0x5963fb1, "mov r14, rax", "jmp 0x5964062")
sequence(0x5964077, "mov r14, rax", "mov r15, qword ptr [rsp + 0x250]")
sequence(0x5963e39, "call qword ptr [rax + 8]", "jmp 0x5963e20")
sequence(0x5963eb0, "cmp r14, r12", "je 0x5963eca")
sequence(0x5963ec5, "call qword ptr [rax + 8]", "jmp 0x5963eb0")
sequence(0x5963efd, "lea rdi, [rsp + 0x38]", "call 0x59479a0")
sequence(0x5963f46, "mov bpl, 1")
sequence(0x5964090, "cmp r15, 1", "je 0x5963fdd")
sequence(0x5963fdd, "lea rdi, [rsp + 0x38]", "call 0x59479a0")
sequence(0x5963ff9, "test bpl, bpl", "je 0x5964008", "xor ecx, ecx", "mov al, 1",
         "lock cmpxchg byte ptr [rbx], cl", "jne 0x5964010")
sequence(0x59479a4, "cmp byte ptr [rdi + 0x10], 0", "jne 0x5947a12",
         "mov rcx, qword ptr [rdi + 8]", "lea rbx, [rcx + 0x18]", "mov dl, 1",
         "xor eax, eax", "lock cmpxchg byte ptr [rcx + 0x18], dl", "jne 0x5947a25")
sequence(0x5947a12, "add rsp, 8", "pop rbx", "pop r14", "ret")
sequence(0x5947a28, "mov rdi, rbx", "mov edx, 0x3b9aca00")
sequence(0x5947a3b, "mov rdi, rbx", "xor esi, esi")
sequence(0x5947a62, "mov rdi, rbx", "xor esi, esi")
sequence(0x5964010, "mov rdi, rbx", "xor esi, esi")
sequence(0x5947a08, "xor ecx, ecx", "mov al, 1", "lock cmpxchg byte ptr [rbx], cl", "jne 0x5947a3b")
sequence(0x5947a50, "xor ecx, ecx", "mov al, 1", "lock cmpxchg byte ptr [rbx], cl", "jne 0x5947a62")
for slot, dest, sites in [
    (0x64e01f8, 0x5bb59d0, [0x5a3d6a5, 0x5963e55, 0x5947a30]),
    (0x64e0f38, 0x5bb5650, [0x5963e45, 0x5963f6b, 0x5964015, 0x5947a47, 0x5947a67]),
]:
    check(relative[slot] == dest and all(rip(p) == slot for p in sites), "slow edge")
    print(" ".join(f"{p:x}" for p in sites), f"-> GOT {slot:x} RELATIVE {dest:x}")


def call_sites(data):
    # Omitted LPStart, indirect PC-relative type table, ULEB128 call-site fields.
    check(data[:2] == b"\xff\x9b" and data[2] < 128 and data[3] == 1, "LSDA")
    pos = 4

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            byte = data[pos]
            pos += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("ULEB")

    length = uleb()
    end = pos + length
    rows = []
    while pos < end:
        start, size = uleb(), uleb()
        field = pos
        pad, action = uleb(), uleb()
        rows.append((start, start + size, pad, action, field))
    check(pos == end, "table boundary")
    return rows


def landing(data, base, pc, expected):
    i = ins[pc]
    check(i.mnemonic == "call", "call")
    [(lo, hi, pad, action, field)] = [
        row for row in call_sites(data)
        if base + row[0] <= pc and pc + i.size <= base + row[1]]
    check((base + pad, action) == (expected, 0), "landing pad")
    return field, f"{pc:x} [{base+lo:x},{base+hi:x}) -> {expected:x} action=0"


table = bytearray(read(0x3db178, 105))
for pc, pad in [(0x5963e39, 0x596404f), (0x5963ec5, 0x5964023),
                (0x5963e45, 0x5963fb1), (0x5963e55, 0x5963fb1),
                (0x5963f5c, 0x5964077), (0x5963f6b, 0x5964077)]:
    print(landing(table, notify, pc, pad)[1])
print(landing(read(0x3d91a8, 21), cleanup, 0x5947a1d, 0x5947a4d)[1])
for pc in (0x5a3d67b, 0x5963de9, 0x5963e39, 0x5963d14, 0x5963e6c, 0x5963ec5,
           0x5963fe2, 0x5963ff9, 0x5964002, 0x59479b6, 0x5947a0c, 0x5947a54):
    i = ins[pc]
    print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

# Mutate only local copies after identity checks. Both replacement pads are real.
first = landing(table, notify, 0x5963e39, 0x596404f)[0]
last = landing(table, notify, 0x5963ec5, 0x5964023)[0]
table[first:first+2] = table[last:last+2]
landing(table, notify, 0x5963e39, 0x5964023)
try:
    landing(table, notify, 0x5963e39, 0x596404f)
except ValueError as exc:
    check(str(exc) == "landing pad", "wrong rejection")
    print("REJECT full wake LSDA redirected to final wake pad 5964023")
else:
    raise ValueError("missed LSDA mutation")
pc = 0x59479ae
changed = bytearray(ins[pc].bytes)
changed[-1] ^= 8
ins[pc] = next(md.disasm(bytes(changed), pc))
sequence(pc, "lea rbx, [rcx + 0x10]")
try:
    sequence(pc, "lea rbx, [rcx + 0x18]")
except ValueError as exc:
    check(str(exc) == hex(pc), "wrong rejection")
    print("REJECT cleanup mutex address shared+0x10 instead of shared+0x18")
else:
    raise ValueError("missed receiver mutation")
print("PASS static guard handoff and cleanup edges")
