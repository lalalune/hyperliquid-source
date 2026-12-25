"""Static #115 transaction-envelope consumer check. Run from repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VENDOR = Path("src/node115-db/vendor")
MACRO = "alloy-tx-macros-2.6.1"
CONSENSUS = "alloy-consensus-2.1.1"
LABELS = ["Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702"]


def check(ok, message):
    if not ok:
        raise ValueError(message)


def source(crate, file, *tokens):
    data = (VENDOR / crate / file).read_text(encoding="utf8")
    for token in tokens:
        check(token in data, f"{crate}/{file} missing {token}")
    return data


def sources():
    for version, consumer, req in [("0.23.0", MACRO, "0.23"),
                                   ("0.24.1", "serde_with_macros-3.25.0", "0.24.0")]:
        crate = "darling-" + version
        source(crate, "Cargo.toml", 'license = "MIT"',
               f'[dependencies.darling_macro]\nversion = "={version}"',
               f'[dependencies.darling_core]\nversion = "={version}"')
        source(crate, "src/lib.rs", "pub use darling_macro::*;")
        source(consumer, "Cargo.toml", "proc-macro = true",
               f'[dependencies.darling]\nversion = "{req}"')
        locked = "0.23.0" if consumer == MACRO else "0.24.0"
        source(consumer, "Cargo.lock", f'name = "darling"\nversion = "{locked}"')
        print(f"vendor {consumer} requires darling {req} candidate={version} package-lock={locked}")
    source("darling_macro-0.23.0", "src/lib.rs", "proc_macro_derive(FromDeriveInput,",
           "proc_macro_derive(FromVariant,")
    source(MACRO, "src/lib.rs", "use darling::FromDeriveInput;",
           "EnvelopeArgs::from_derive_input(&input)")
    source(MACRO, "src/parse.rs", "derive(Debug, FromVariant)", '#[darling(rename = "ty")]\n    Typed(u8)')
    source(MACRO, "src/expand.rs", 'Error::Custom("unexpected tx type")',
           "let mut candidate = *buf;", "fallback_decode(&mut candidate)",
           "Eip2718Error::UnexpectedType(0)", "Decodable2718::typed_decode(ty, buf)")
    source("alloy-eips-2.1.1", "src/eip2718.rs", "TX_TYPE_BYTE_MAX: u8 = 0x7f",
           "buf.advance(1);", "Self::fallback_decode(buf)")
    source(CONSENSUS, "Cargo.toml", '[dependencies.alloy-tx-macros]\nversion = "2.1.1"')
    enum = source(CONSENSUS, "src/transaction/envelope.rs",
                  "derive(Clone, Debug, TransactionEnvelope)").split(
                      "pub enum EthereumTxEnvelope<Eip4844> {")[1].split("\n}")[0]
    tags = re.findall(r'#\[envelope\(ty = (\d+)\)\]\s+(\w+)\(Signed<', enum)
    check(tags == list(zip(map(str, range(5)), LABELS)), "source tags")
    lock = (VENDOR.parent / "Cargo.lock").read_text()
    check('name = "darling"' not in lock, "review workspace lock")
    print("workspace lock darling=absent")


def rip(ins):
    check("[rip " in ins.op_str, "expected rip relative")
    return ins.address + ins.size + ins.disp


def stack(n):
    return "[rsp]" if not n else f"[rsp + {n if n < 10 else hex(n)}]"


def expect(seq, *patterns):
    for ins, pattern in zip(seq, patterns):
        actual = ins.mnemonic + " " + ins.op_str
        check(actual == pattern, f"{ins.address:#x} {actual} expected {pattern}")
    check(len(seq) >= len(patterns), "short sequence")


def analyze(start, end, fde, base, table, literal, corrupt=False):
    # CIE zPLR with pcrel sdata4 for FDE pc_begin.
    size, cie_delta, delta, extent = struct.unpack("<IIiI", read(".eh_frame", fde, 16))
    check((size, fde + 4 - cie_delta, fde + 8 + delta, extent) ==
          (80, 0x103d604, start, end - start), "FDE")
    code = read(".text", start, extent)
    ins = list(md.disasm(code, start))
    by_addr = {i.address: k for k, i in enumerate(ins)}

    def at(addr):
        return ins[by_addr[addr]:]

    h = ins[7:]
    expect(h, "mov rbx, rdi", "test rdx, rdx", f"je {start + (0xc4 if not base else 0xc8):#x}",
           "mov r14, rdx", "mov r15, rsi", f"mov qword ptr {stack(base)}, rsi",
           f"mov qword ptr {stack(base+8)}, rdx", "movzx eax, byte ptr [rsi]", "test al, al",
           f"js {h[9].operands[0].imm:#x}", "dec r14", "inc r15",
           f"mov qword ptr {stack(base)}, r15", f"mov qword ptr {stack(base+8)}, r14",
           "cmp eax, 4", f"ja {h[15].operands[0].imm:#x}", "mov eax, eax")
    check(h[17].mnemonic == "lea" and h[17].op_str.startswith("rcx,") and
          rip(h[17]) == table, "jump table")
    expect(h[18:], "movsxd rax, dword ptr [rcx + rax*4]", "add rax, rcx", "jmp rax")
    err = at(h[15].operands[0].imm)
    check(err[0].mnemonic == "lea" and err[0].op_str.startswith("rdx,") and
          rip(err[0]) == literal and read(".rodata", literal, 18) == b"unexpected tx type", "literal")
    expect(err[1:], "mov rcx, rdx", "shr rcx, 8", "mov r14d, 5", "mov r12d, 9",
           "mov r8b, 0x12", "xor r9d, r9d")
    offsets = list(struct.unpack("<5i", read(".rodata", table, 20)))
    if corrupt:
        offsets[2], offsets[3] = offsets[3], offsets[2]
    else:
        print("window sha256", sha256(code).hexdigest())
        print(f"FDE={fde:#x} [{start:#x},{end:#x}) table={table:#x} rel32={offsets}")
        print(f"empty={h[2].op_str} high={h[9].op_str} invalid={err[0].address:#x} literal={literal:#x} tags=5/9 len=18")

    def callee(i):
        check(i.mnemonic == "call", "decoder call")
        if "[rip " in i.op_str:
            check(rip(i) == 0x64df950, "legacy slot")
            return legacy
        return i.operands[0].imm

    fb = at(h[9].operands[0].imm)
    out = base + 16
    sentinel = "r13" if base else "r12"
    for tag, (name, offset, field) in enumerate(zip(LABELS, offsets, [0, 104, 120, 160, 144])):
        arm = at(table + offset)
        expect(arm, f"lea rdi, {stack(out)}", f"lea rsi, {stack(base)}" if base else "mov rsi, rsp")
        if tag == (2 if base else 1):
            expect(fb, f"movabs {sentinel}, 0x8000000000000000")
            fb = fb[1:]
        tmp = base + (0x240 if not tag else 0x410 + tag * 16)
        expect(fb, f"mov qword ptr {stack(tmp)}, r15", f"mov qword ptr {stack(tmp+8)}, r14",
               f"lea rdi, {stack(out)}", f"lea rsi, {stack(tmp)}")
        target = callee(arm[2])
        check(target == callee(fb[4]), f"typed/fallback disagreement tag {tag}")
        load = f"qword ptr {stack(out+field)}"
        check(arm[3].mnemonic == "mov" and arm[3].op_str.endswith(", " + load), "typed field")
        reg = (["r12", "r13", "rcx", "r12", "r14"] if base else
               ["r12", "r13", "r13", "r13", "r14"])[tag]
        expect(fb[5:], f"mov {reg}, {load}")
        if tag == 0:
            expect(fb[6:], "cmp r12, 2")
            check(fb[7].mnemonic == "jne", "legacy test")
            next_addr = fb[8].address
        elif tag == 1:
            expect(fb[6:], "mov rax, r13", "neg rax")
            check(fb[8].mnemonic == "jo", "overflow test")
            next_addr = fb[8].operands[0].imm
        else:
            expect(fb[6:], f"cmp {reg}, {sentinel}")
            check(fb[7].mnemonic == "je", "niche test")
            next_addr = fb[7].operands[0].imm
        if not corrupt:
            print(f"{tag} {name} arm={arm[0].address:#x} calls={arm[2].address:#x}/{fb[4].address:#x} -> {target:#x} tmp=+{tmp:#x} field=+{field:#x} retry/end={next_addr:#x}")
        fb = at(next_addr)
    expect(fb, "mov r14d, 5", "mov r12d, 0xa", "xor edx, edx")
    print("fallback exhaustion tags=5/10 dl=0")


blob = Path("artifacts/node/115/hl-node").read_bytes()
check(sha256(blob).hexdigest() == DIGEST, "wrong node")
print("node115", DIGEST)
sources()
elf = ELFFile(BytesIO(blob))
sections = {name: elf.get_section_by_name(name) for name in (".text", ".rodata", ".eh_frame")}


def read(name, addr, n):
    sec = sections[name]
    offset = addr - sec["sh_addr"]
    check(0 <= offset <= sec["sh_size"] - n, name)
    p = sec["sh_offset"] + offset
    return blob[p:p+n]


check(read(".eh_frame", 0x103d60c, 17).startswith(b"\x01zPLR\0") and
      read(".eh_frame", 0x103d61c, 1) == b"\x1b", "CIE encoding")
rel = elf.get_section_by_name(".rela.dyn").data()
slots = [(t, v) for a, t, v in struct.iter_unpack("<QQq", rel) if a == 0x64df950]
check(slots == [(8, 0x1431c20)], "legacy relocation")
legacy = slots[0][1]
print(f"R_X86_64_RELATIVE 0x64df950 -> {legacy:#x}")
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
for row in [(0x22def80, 0x22e040d, 0x10ef2e0, 0, 0x5e99a4, 0x5ea8ff),
            (0x5ae6250, 0x5ae78ea, 0x13b2038, 16, 0x93ccdc, 0x93e31f)]:
    analyze(*row)
    try:
        analyze(*row, corrupt=True)
    except ValueError as exc:
        check(str(exc) == "typed/fallback disagreement tag 2", "unexpected rejection")
        print("control swap 2/3 rejected:", exc)
    else:
        raise ValueError("accepted swapped arms")
