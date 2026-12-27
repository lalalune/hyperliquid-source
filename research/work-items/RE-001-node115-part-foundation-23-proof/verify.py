"""Offline comparison of ordered key loads and both result registers."""
import hashlib
import mmap
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone as cs

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SRC = ROOT / "src/node115-wrapped-u64-search"
sys.path.insert(0, str(HERE.parent / "RE-001-wrapped-u64-search-115"))
import native as n
from native import cpu

EXPECTED_FOCUSED_LOG_EXACT = ['test_controls (test_wrapped_u64_search115.WrappedSearch.test_controls) ... ok', 'test_duplicate_seam (test_wrapped_u64_search115.WrappedSearch.test_duplicate_seam) ... ok', 'test_empty_no_query (test_wrapped_u64_search115.WrappedSearch.test_empty_no_query) ... ok', 'test_frozen (test_wrapped_u64_search115.WrappedSearch.test_frozen) ... ok', 'test_premises_and_unknown_storage (test_wrapped_u64_search115.WrappedSearch.test_premises_and_unknown_storage) ... ok', 'test_sealed_replay (test_wrapped_u64_search115.WrappedSearch.test_sealed_replay) ... ok', 'test_unsigned_and_gaps (test_wrapped_u64_search115.WrappedSearch.test_unsigned_and_gaps) ... ok', '', '----------------------------------------------------------------------', 'Ran 7 tests in 0.084s', '', 'OK']

def focused_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_FOCUSED_LOG_EXACT else 'focused.log'

EXPECTED_OFFLINE_LOG_EXACT = ['RE-001 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301 Capstone 5.0.7 3.12.3', 'rustc 1.95.0 (59807616e 2026-04-14)', 'caller 0x2eedb70..0x2eedff0 0x2eedcf9 e84229ffff call 0x2ee0640', 'FDE 0x2ee0640..0x2ee0761 289 92 1efd73cd0cb516ac291a6d28230f91c441e5953af233dd06c3d4f176560b91fa', '0x2ee0640 488b4718 mov rax, qword ptr [rdi + 0x18]', '0x2ee0647 0f8497000000 je 0x2ee06e4', '0x2ee064d 488b17 mov rdx, qword ptr [rdi]', '0x2ee0650 488b4f10 mov rcx, qword ptr [rdi + 0x10]', '0x2ee066c 4c8b4708 mov r8, qword ptr [rdi + 8]', '0x2ee0670 4d8b10 mov r10, qword ptr [r8]', '0x2ee0673 488b3e mov rdi, qword ptr [rsi]', '0x2ee0683 0f84c3000000 je 0x2ee074c', '0x2ee069a 7433 je 0x2ee06cf', '0x2ee06b3 4b393c10 cmp qword ptr [r8 + r10], rdi', '0x2ee06b7 480f47c8 cmova rcx, rax', '0x2ee06cb 4d8b1400 mov r10, qword ptr [r8 + rax]', '0x2ee06d2 7404 je 0x2ee06d8', '0x2ee0703 7459 je 0x2ee075e', '0x2ee0705 488b36 mov rsi, qword ptr [rsi]', '0x2ee070e 7424 je 0x2ee0734', '0x2ee0723 4a393411 cmp qword ptr [rcx + r10], rsi', '0x2ee0727 490f47f8 cmova rdi, r8', '0x2ee073b 48393411 cmp qword ptr [rcx + rdx], rsi', 'cap head len query => 5 0 5 0 => 1 0 [64, 32, 32, 0]', 'cap head len query => 5 0 5 0 => 1 0 [64, 32, 32, 0]', 'cap head len query => 33 65 2 18446744073709551615 => 1 2 [0]', 'cap head len query => 65 32 65 18446744073709551615 => 1 65 [0, 512, 768, 896, 960, 992, 992]', 'matched 1285 visited 92 output sha256 3d4dda3d112b4345a96b64b4d80f9d38c0f8fe9ba15eb62fa953638517e728d1', 'COW 0x2ee0722 5 -> 6 trace mismatch 1 0 [64, 32, 32, 0] vs 1 0 [128, 64, 64, 0]', 'caller 0x368acd0..0x368b9c4 0x368afc0 e84b68ec00 call 0x4551810', 'FDE 0x4551810..0x455192b 283 89 aa8a369d5696b55ad505513bedea408be36ff3115ae4a044755e38bca0148c13', '0x4551810 488b4718 mov rax, qword ptr [rdi + 0x18]', '0x4551817 0f8491000000 je 0x45518ae', '0x455181d 488b17 mov rdx, qword ptr [rdi]', '0x4551820 4c8b4f10 mov r9, qword ptr [rdi + 0x10]', '0x455183b 488b4f08 mov rcx, qword ptr [rdi + 8]', '0x455183f 4c8b11 mov r10, qword ptr [rcx]', '0x4551842 488b3e mov rdi, qword ptr [rsi]', '0x4551852 0f84be000000 je 0x4551916', '0x4551869 742e je 0x4551899', '0x4551880 4a393c11 cmp qword ptr [rcx + r10], rdi', '0x4551884 480f47f0 cmova rsi, rax', '0x4551895 4c8b1401 mov r10, qword ptr [rcx + rax]', '0x455189c 7404 je 0x45518a2', '0x45518ce 7458 je 0x4551928', '0x45518d0 488b36 mov rsi, qword ptr [rsi]', '0x45518d9 7426 je 0x4551901', '0x45518f0 4a393411 cmp qword ptr [rcx + r10], rsi', '0x45518f4 490f47f8 cmova rdi, r8', '0x4551905 48393411 cmp qword ptr [rcx + rdx], rsi', 'cap head len query => 5 0 5 0 => 1 0 [112, 56, 56, 0]', 'cap head len query => 5 0 5 0 => 1 0 [112, 56, 56, 0]', 'cap head len query => 33 65 2 18446744073709551615 => 1 2 [0]', 'cap head len query => 65 32 65 18446744073709551615 => 1 65 [0, 896, 1344, 1568, 1680, 1736, 1736]', 'matched 1285 visited 89 output sha256 d3b1294966f74b4e74338ed917c3890836dbb67100e4880856852fb3e24a3702', 'COW 0x45518ef 56 -> 112 trace mismatch 1 0 [112, 56, 56, 0] vs 1 0 [224, 112, 112, 0]']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if focused_log_exact_mismatch(open(_exact_dir / 'focused.log').read().splitlines()):
    raise AssertionError('focused.log exact mismatch')
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')


SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")


class Trace(n.Machine):
    def bounds(self, a, size):
        super().bounds(a, size)
        if self.record and a in self.live:
            assert size == 8
            self.offsets.append(a - n.DATA)


def reference(image, start, end, stride, cap, head, keys, query):
    live = {n.DATA + stride * ((head + i) % cap): k for i, k in enumerate(keys)}
    m = Trace(image, live)
    m.offsets = []
    for i, word in enumerate([cap, n.DATA, head, len(keys)]):
        m.store(n.OBJ + 8*i, 8, word)
    for addr, key in live.items():
        m.store(addr, 8, key)
    if keys:
        m.store(n.QUERY, 8, query)
    m.store(n.SP, 8, cpu.RETURN_MARK)
    m.set_reg(cpu.RDI, n.OBJ)
    m.set_reg(cpu.RSI, n.QUERY)
    m.set_reg(cpu.RSP, n.SP)
    m.record = True
    try:
        m.run(start)
    except cpu.Done:
        assert start < m.pc <= end and image.fetch(m.pc-1).key == 0xc3
        assert m.get(cpu.RSP, 64) == n.SP+8
    else:
        raise AssertionError("missing RET")
    return f"{m.get(cpu.RAX,64)} {m.get(cpu.RDX,64)} {m.offsets}", m.seen


def inspect(image, lo, hi, site):
    v = image.view
    assert v.fde(lo) == (lo, hi)
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    a, b = v.fde(site)
    call = next(i for i in dis.disasm(v.read(a, b-a), a) if i.address == site)
    assert call.mnemonic == "call" and call.bytes[0] == 0xe8 and call.operands[0].imm == lo
    print(f"caller {a:#x}..{b:#x} {site:#x} {call.bytes.hex()} call {lo:#x}")
    body = v.read(lo, hi-lo)
    ins = list(dis.disasm(body, lo))
    starts = {i.address for i in ins}
    assert sum(i.size for i in ins) == len(body)
    print(f"FDE {lo:#x}..{hi:#x}", len(body), len(ins), hashlib.sha256(body).hexdigest())
    for i in ins:
        assert not i.group(cs.CS_GRP_CALL)
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts
        if i.mnemonic in ("cmp", "mov") and "ptr [" in i.op_str or i.mnemonic in ("cmova", "je"):
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    return starts


def cases():
    yield 5, 0, [4]*5, 0
    yield 0, 0, [], 1
    for cap in (1, 2, 3, 5, 8, 17, 32, 33, 56, 65, 129):
        for head in sorted({0, 1, cap//2, cap-1, cap, 2*cap-1}):
            first = cap - head % cap
            for length in sorted({0, 1, first, min(first+1, cap), cap-1, cap}):
                keys = [(1 << 63) + 2*(i//3) for i in range(length)]
                for query in sorted({0, n.MASK, 1 << 63, (1 << 63)+1,
                                     (1 << 63)+2*(first//3), (1 << 63)+2*(length//4)}):
                    yield cap, head, keys, query


def check(image, tmp):
    lib = tmp / "libsearch.rlib"
    exe = tmp / "driver"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    subprocess.run(rust + ["--crate-name=node115_wrapped_u64_search", "--crate-type=rlib",
                           SRC/"lib.rs", "-o", lib], check=True)
    subprocess.run(rust + [HERE/"driver.rs", "--extern", f"node115_wrapped_u64_search={lib}",
                           "-o", exe], check=True)
    for (lo, hi, stride), site in zip(n.FAMILIES, (0x2eedcf9, 0x368afc0), strict=True):
        starts = inspect(image, lo, hi, site)
        seen, inputs, expected = set(), [], []
        for cap, head, keys, q in cases():
            row, visited = reference(image, lo, hi, stride, cap, head, keys, q)
            inputs.append(" ".join(map(str, [stride, cap, head, len(keys), q, *keys])))
            expected.append(row)
            seen.update(visited)
            if (cap, head, len(keys), q) in [(33, 65, 2, n.MASK), (5, 0, 5, 0),
                                            (65, 32, 65, n.MASK)]:
                print("cap head len query =>", cap, head, len(keys), q, "=>", row)
        assert seen == starts, (starts-seen, seen-starts)
        output = subprocess.check_output([exe], input="\n".join(inputs)+"\n", text=True)
        for k, (actual, want) in enumerate(zip(output.splitlines(), expected, strict=True)):
            assert actual == want, (inputs[k], actual, want)
        print("matched", len(inputs), "visited", len(seen), "output sha256",
              hashlib.sha256(output.encode()).hexdigest())
        # Change only the actual shift/scale in the contiguous span loop.
        original = image.data
        image.data = mmap.mmap(image.view.file.fileno(), 0, access=mmap.ACCESS_COPY)
        try:
            addr, old, new = ((0x2ee0722, 5, 6) if stride == 32 else (0x45518ef, 56, 112))
            pos = image.view.offset(addr)
            assert image.data[pos] == old
            image.data[pos] = new
            image.cache.clear()
            args = (lo, hi, stride, 5, 0, [4]*5, 0)
            changed, _ = reference(image, *args)
        finally:
            image.data.close()
            image.data = original
            image.cache.clear()
        clean, _ = reference(image, *args)
        assert clean == output.splitlines()[0]
        assert clean.split()[:2] == changed.split()[:2] and clean != changed
        print("COW", hex(addr), old, "->", new, "trace mismatch", clean, "vs", changed)


if __name__ == "__main__":
    im = n.Image()
    try:
        assert hashlib.sha256(im.data).hexdigest() == SHA
        print("RE-001 #115", SHA, "Capstone", cs.__version__, sys.version.split()[0])
        print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
            check(im, Path(folder))
    finally:
        im.close()
