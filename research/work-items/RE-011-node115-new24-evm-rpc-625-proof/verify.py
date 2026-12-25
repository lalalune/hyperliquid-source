"""Static #115 evidence and offline Rust comparison. Run from the repo root."""
import hashlib
import json
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

assert __debug__, "run without -O"
S = Path("src/reth-rpc-eth-types")
D = Path("research/work-items/RE-002-i11388-receipt-assembler")
A = 0x171f7e0
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
sha = lambda b: hashlib.sha256(b).hexdigest()
file = open("artifacts/node/115/hl-node", "rb")
assert hashlib.file_digest(file, "sha256").hexdigest() == digest
print("node115", digest)
elf = ELFFile(file)
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
cs.detail = True


def read(a, n):
    file.seek(next(elf.address_offsets(a, n)))
    return file.read(n)


rela = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
        if t == 8}
starts = {A, 0x294cfc0, 0x2a26d40, 0x5bdbf30, 0x5bd7df0, 0x5bdbd40,
          0x2316480, 0x1756b90, 0x16c1830}
ins = {}
with open("work/index/node-115-fde.tsv") as index:
    next(index)
    for line in index:
        a, b, n, _, fde, cie, *_ = line.split()
        a = int(a, 16)
        if a not in starts:
            continue
        b, fde = int(b, 16), int(fde, 16)
        # .eh_frame #115 zR/zPLR CIEs encode a signed PC-relative initial location.
        back, off, size = struct.unpack("<IiI", read(fde + 4, 12))
        assert fde + 4 - back == int(cie, 16) and fde + 8 + off == a
        assert size == int(n) == b - a
        print(f"FDE {fde:x} {a:x}..{b:x} {size}")
        ins.update((i.address, i) for i in cs.disasm(read(a, size), a))
assert starts <= ins.keys()


def check(a, op, args=None):
    i = ins[a]
    assert i.mnemonic == op and (args is None or i.op_str == args), (hex(a), i.op_str)
    print(f"{a:x} {i.bytes.hex()} {op} {i.op_str}")
    return i


def rip(i):
    assert i.reg_name(i.operands[-1].mem.base) == "rip"
    return i.address + i.size + i.disp


def indirect(a, dest):
    slot = rip(check(a, "call"))
    assert rela[slot] == dest
    print(f"RELATIVE {slot:x} -> {dest:x}")


def registered():
    r, = json.loads((D / "records.json").read_text())["records"]
    src, target = (D / "bodies.bin").read_bytes(), read(A, 848)
    assert sha(src) == r["source_body_sha256"] == "14dbf7dbf0356fc83cfb6c7ea6f12440101cf76180ca7c204923abb0db827a00"
    assert sha(target) == r["target_body_sha256"] == "0f3ba9100174a3276edaef7b48b12d7c6bd8ce87ef5ef029beb7ae3dc906d4a5"
    diff = [i for i, (x, y) in enumerate(zip(src, target, strict=True)) if x != y]
    fields = set()
    for rel, bind in zip(r["relocations"], r["bindings"], strict=True):
        off = rel["offset"]
        assert off == bind["offset"] and rel["kind"] in (2, 4, 9) and rel["addend"] == -4
        dest = A + off + 4 + struct.unpack_from("<i", target, off)[0]
        assert dest == int(bind["destination"], 16)
        if "slot_value" in bind:
            assert rela[dest] == int(bind["slot_value"], 16)
        fields.update(range(off, off + 4))
    assert len(diff) == 59 and len(fields) == 60 and set(diff) <= fields
    print("prior Rust/target", sha(src), sha(target))
    print("raw differences", diff, "outside 15 rel32 fields: 0")


def dispatch(va, tag, corrupt=False):
    check(va, "movzx")
    table = rip(check(va + 3, "lea"))
    check(va + 10, "movsxd", "rax, dword ptr [rcx + rax*4]")
    check(va + 14, "add", "rax, rcx")
    check(va + 17, "jmp", "rax")
    entry = bytearray(read(table + 4 * tag, 4))
    if corrupt:
        entry[0] ^= 1
    arm = table + struct.unpack("<i", entry)[0]
    print(f"table {table:x}[{tag}] {entry.hex()} -> {arm:x}")
    return arm


def marker(data):
    assert int.from_bytes(data, "little") == 2, "bad 128-bit marker"


def path():
    check(0x2a27924, "movabs", "r14, 0x8000000000000000")
    check(0x2a279cb, "xor", "esi, esi")
    check(0x2a279cd, "cmp", "rbp, qword ptr [rsp + 0x40]")
    check(0x2a279db, "cmovb", "rsi, rax")
    check(0x2a279e7, "call", "0x2316480")
    check(0x231648b, "test", "rsi, rsi")
    check(0x231648e, "je", "0x23164d1")
    check(0x23164d1, "movabs", "rax, 0x8000000000000000")
    check(0x23164db, "mov", "qword ptr [rbx], rax")
    check(0x2a279ec, "cmp", "qword ptr [rsp + 0x760], r14")
    check(0x2a279f4, "jne", "0x2a27a2f")
    check(0x2a27a2a, "jmp", "0x2a27844")
    check(0x2a2784d, "mov", "r12d, 2")
    check(0x171f800, "mov", "r14, rdi")
    check(0x171f808, "call", "0x1756b90")
    check(0x171f80d, "cmp", "byte ptr [rsp + 0x20], 1")
    check(0x171f812, "jne", "0x171f920")
    check(0x171f820, "je", "0x171f861")
    tag = check(0x171f861, "mov", "byte ptr [rsp + 0x20], 2").operands[1].imm
    check(0x171f866, "lea", "rdi, [rsp + 0xf0]")
    check(0x171f86e, "lea", "rsi, [rsp + 0x20]")
    indirect(0x171f873, 0x5bdbf30)
    check(0x5bdbf41, "mov", "rbx, rsi")
    assert dispatch(0x5bdbf47, tag) == 0x5bdbf5a
    vt = rip(check(0x5bdbf88, "lea"))
    check(0x5bdbf8f, "mov", "qword ptr [rsp + 0x58], rax")
    check(0x5bdbf94, "lea", "rsi, [rsp + 0x50]")
    check(0x5bdbf99, "mov", "rdi, rbx")
    indirect(0x5bdbf9c, 0x5bd7df0)
    assert dispatch(0x5bd7df4, tag) == 0x5bd803d
    slot = check(0x5bd8044, "mov", "rax, qword ptr [rax + 0x18]").disp
    assert rela[vt + slot] == 0x5bdbd40
    print(f"writer RELATIVE {vt+slot:x} -> {rela[vt+slot]:x}")
    addr = rip(check(0x5bd8048, "lea"))
    length = check(0x5bd804f, "mov").operands[1].imm
    msg = read(addr, length)
    check(0x5bd8058, "jmp", "rax")
    check(0x5bdbd5b, "ja", "0x5bdbd87")
    check(0x5bdbd93, "call", "0x5bdac70")
    check(0x5bdbd9f, "jmp", "0x5bdbd62")
    check(0x5bdbd6c, "call")
    check(0x5bdbd75, "mov", "qword ptr [r14 + 0x10], r15")
    check(0x5bdbd79, "xor", "eax, eax")
    check(0x5bdbfa4, "jne", "0x5bdcc90")
    check(0x5bdbfb8, "movups", "xmmword ptr [r14 + 0x18], xmm0")
    packed = bytes(check(0x5bdbfbd, "movabs").bytes[-8:])
    assert packed == read(0x454470, 8)
    kind, code = struct.unpack("<Ii", packed)
    assert kind == 5
    print(f"literal {addr:x} {msg.hex()} packed {packed.hex()} kind={kind} code={code}")
    check(0x5bdbfc7, "jmp", "0x5bdc8ce")
    check(0x5bdc8ce, "mov", "qword ptr [r14 + 0x30], rax")
    check(0x171f879, "mov", "rax, qword ptr [rsp + 0x120]")
    check(0x171f881, "mov", "qword ptr [r14 + 0x40], rax")
    check(0x171f8a7, "movups", "xmmword ptr [r14 + 0x10], xmm0")
    check(0x171f8ac, "mov", "qword ptr [r14 + 8], 0")
    check(0x171f8b4, "mov", "qword ptr [r14], 2")
    for setup, call, cmp, mask, branch, op, dst, base in [
        (0x294d1c7, 0x294d1dd, 0x294d204, 0x294d210, 0x294d215, "je", "0x294d31a", 0x110),
        (0x2a27cd2, 0x2a27cf5, 0x2a27d14, 0x2a27d60, 0x2a27d65, "jne", "0x2a27de4", 0x300),
    ]:
        check(setup, "lea", f"rdi, [rsp + {base:#x}]")
        indirect(call, A)
        check(cmp - 9, "movdqa", f"xmm0, xmmword ptr [rsp + {base:#x}]")
        constant = rip(check(cmp, "pcmpeqb"))
        marker(read(constant, 16))
        check(cmp + (8 if op == "je" else 24), "pmovmskb", "eax, xmm0")
        check(mask, "cmp", "eax, 0xffff")
        check(branch, op, dst)
    check(0x294d362, "lea", "rcx, [rsp + 0x120]")
    check(0x294d36e, "mov", "qword ptr [r15 + 0x30], rax")
    check(0x2a27da1, "mov", "qword ptr [rsp + 0x1010], rax")
    check(0x2a27ddf, "jmp", "0x2a273c8")
    check(0x2a273c8, "mov", "r12d, 3")
    check(0x2a273ce, "jmp", "0x2a27853")
    check(0x2a2787e, "mov", "qword ptr [rsp + 0x15d0], r12")
    return code, msg


registered()
code, message = path()
check(0x171f931, "mov", "rcx, qword ptr [r15 + 0x40]")
check(0x171f938, "je", "0x171f9a8")
check(0x171f93d, "je", "0x171f9a8")
check(0x171f960, "add", "rax, qword ptr [r13 + rsi + 0x10]")
check(0x171f965, "jb", "0x171fa94")
check(0x171f96b, "lea", "rdi, [rsi + 0x28]")
check(0x171f973, "jb", "0x171f97d")
check(0x171f97b, "jne", "0x171f960")
check(0x171f97d, "mov", "rcx, qword ptr [r13 + rdi - 0x10]")
check(0x171f9ac, "mov", "rdx, qword ptr [rbx + 0x18]")
check(0x171f9b2, "sub", "rdx, rcx")
check(0x171f9b5, "cmovae", "rsi, rdx")
check(0x171f9fb, "mov", "qword ptr [rsp + 0xe0], rsi")
check(0x171fa03, "mov", "qword ptr [rsp + 0xe8], rax")
check(0x171fa7a, "call", "0x16c1830")
loc = rip(check(0x171fa94, "lea"))
assert struct.unpack("<QII", read(loc + 8, 16)) == (39, 19, 13)
assert read(rela[loc], 39) == b"z_forks/reth-rpc-eth-types/src/utils.rs"
indirect(0x171fa9b, 0x1681da0)


def object_display(obj):
    with obj.open("rb") as stream:
        e = ELFFile(stream)
        section, = [s for s in e.iter_sections() if s.name.startswith(".text.")
                    and "InvalidTransactionSignature" in s.name and "Display" in s.name]
        data = section.data()
        relocs = e.get_section_by_name(".rela" + section.name)
        symbols = e.get_section(relocs["sh_link"])
        literal, writer = list(relocs.iter_relocations())
        assert [(r["r_offset"], r["r_info_type"], r["r_addend"]) for r in (literal, writer)] == [
            (6, 2, -4), (17, 9, -4)]
        sym = symbols.get_symbol(literal["r_info_sym"])
        assert e.get_section(sym["st_shndx"]).data() == message
        assert "Formatter9write_str" in symbols.get_symbol(writer["r_info_sym"]).name
        assert data[10:15] == ins[0x5bd804f].bytes
        print("Rust Display", data.hex(), "6 PC32 literal -4, 17 GOTPCREL Formatter::write_str -4")
        return data


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.PIPE)


print(run("rustc", "+1.95.0", "-V").strip(), "capstone", capstone.__version__)
with tempfile.TemporaryDirectory(dir="work") as temp:
    tmp = Path(temp)
    cargo = ("--offline", "--locked", "-j2", "--manifest-path", S / "Cargo.toml", "--target-dir", tmp)
    for profile in [(), ("--release",)]:
        log = run("cargo", "+1.95.0", "test", *cargo, *profile)
        assert "9 passed; 0 failed" in log
        print("cargo test", profile or "debug", sorted(line.split()[1] for line in log.splitlines()
                                                       if line.startswith("test ") and line.endswith(" ok")))
    obj = tmp / "utils.o"
    results = []
    for _ in range(2):
        run("rustc", "+1.95.0", "--edition=2024", "--crate-type=lib", "-O",
            "--emit=obj", S / "src/utils.rs", "-o", obj)
        results.append(object_display(obj))
    assert results[0] == results[1]
    # Exercise the actual crate via its public API. No signing or target execution.
    run("cargo", "+1.95.0", "build", *cargo)
    driver = tmp / "compare.rs"
    driver.write_text("""
use reth_rpc_eth_types::utils::{receipt_at, ReceiptRow, InvalidTransactionSignature};
fn main() {
    let row = ReceiptRow { cumulative_gas_used: 1, log_count: 1 };
    let err = receipt_at(&[row], 0, || Err(())).unwrap_err();
    println!("{} {}", InvalidTransactionSignature::RPC_CODE, err);
}
""")
    exe = tmp / "compare"
    run("rustc", "+1.95.0", "--edition=2024", driver, "-L", tmp / "debug/deps",
        "--extern", f"reth_rpc_eth_types={tmp}/debug/libreth_rpc_eth_types.rlib", "-o", exe)
    result = run(exe).rstrip("\n")
    assert result == f"{code} {message.decode()}"
    print("Rust receipt_at = target", result)

    # Move recovery propagation below the log walk in a disposable source copy.
    source = (S / "src/utils.rs").read_text()
    line = "    let signer = recovered.map_err(|_| InvalidTransactionSignature)?;\n"
    anchor = "    Ok(ReceiptFields {"
    assert source.count(line) == source.count(anchor) == 1
    mutant = tmp / "late.rs"
    mutant.write_text(source.replace(line, "").replace(anchor, line + anchor))
    run("rustc", "+1.95.0", "--edition=2024", "--test", mutant, "-o", tmp / "late")
    test = "receipt_tests::recovery_error_precedes_prefix_overflow"
    failed = subprocess.run([tmp / "late", "--exact", test], capture_output=True, text=True)
    assert failed.returncode == 101 and "attempt to add with overflow" in failed.stdout
    print("REJECT late recovery propagation:", test)

bad = bytearray(read(0x452990, 16))
bad[15] ^= 1
try:
    marker(bad)
except AssertionError as error:
    assert str(error) == "bad 128-bit marker"
    print("REJECT marker high-byte corruption")
else:
    raise AssertionError("accepted damaged marker")
assert dispatch(0x5bd7df4, 2, corrupt=True) != 0x5bd803d
print("REJECT Display tag 2 displacement corruption")
