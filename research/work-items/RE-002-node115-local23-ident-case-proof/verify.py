"""Static, root-relative replay for RE-002 #3929. No target execution."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
import re
import struct

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
raw = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(raw).hexdigest() == digest
print("RE-002 #3929 node115", digest)
elf = ELFFile(BytesIO(raw))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def read(a, n, section=".text"):
    s = elf.get_section_by_name(section)
    i = a - s["sh_addr"]
    assert 0 <= i <= s["sh_size"] - n
    p = s["sh_offset"] + i
    return raw[p:p+n]


def decode(a, data):
    ins = list(md.disasm(data, a))
    assert sum(i.size for i in ins) == len(data)
    return ins


def code(a, end):
    return decode(a, read(a, end-a))


def rip(i):
    assert "[rip " in i.op_str
    return i.address + i.size + i.disp


def check(ins, expected):
    actual = [f"{i.mnemonic} {i.op_str}".strip() for i in ins]
    assert actual == expected.split("|"), actual


vendor = Path("src/node115-db/vendor")
sources = sha256()


def source(path, *tokens):
    data = (vendor / path).read_bytes()
    sources.update(sha256(data).digest())
    s = data.decode()
    for token in tokens:
        assert token in s, (path, token)
    return s


source("ident_case-1.0.1/Cargo.toml", 'name = "ident_case"', 'version = "1.0.1"')
source("ident_case-1.0.1/src/lib.rs", "fn default() -> Self {\n        RenameRule::None",
       "None | LowerCase | SnakeCase => field.to_owned()")
core = "darling_core-0.23.0/"
source(core+"Cargo.toml", '[dependencies.ident_case]\nversion = "1.0.1"')
source(core+"src/options/core.rs", "rename_rule: if let syn::Data::Enum(_) = di.data {\n"
       "                RenameRule::SnakeCase\n            } else {\n                Default::default()")
source(core+"src/options/input_field.rs", "if self.attr_name.is_none() {\n"
       "            self.attr_name = Some(parent.rename_rule.apply_to_field(self.ident.to_string()))")
source("darling-0.23.0/Cargo.toml", '[dependencies.darling_core]\nversion = "=0.23.0"')
macro = "alloy-tx-macros-2.6.1/"
source(macro+"Cargo.toml", '[dependencies.darling]\nversion = "0.23"')
parse = source(macro+"src/parse.rs", "#[darling(attributes(envelope))]\npub(crate) struct EnvelopeArgs",
               'rename = "ty"', 'format!("{ty:x}")', 'format!("0x{tx_type_hex}")')
assert "rename" not in parse.split("pub data:")[0]
source(macro+"src/lib.rs", "match args.serde_cfg.as_ref()", "None => quote! { all() }")
source(macro+"src/expand.rs", "crate::serde::SerdeGenerator::new(", "&self.serde_cfg,")
source(macro+"src/serde.rs", '#[cfg(#serde_cfg)]', '#[serde(tag = "type"', "kind.serde_tag_and_aliases()")
env = source("alloy-consensus-2.1.1/src/transaction/envelope.rs", "pub enum EthereumTxEnvelope")
attrs = env.split("#[derive(Clone, Debug, TransactionEnvelope)]\n#[envelope(")[1].split(")]")[0]
for field in ("alloy_consensus", "tx_type_name", "typed", "arbitrary_cfg"):
    assert f"pub {field}:" in parse and field in attrs
assert "serde_cfg" not in attrs and "pub serde_cfg:" in parse
variants = re.findall(r"#\[envelope\(ty = (\d)\)\]\s+(\w+)\(", env)
assert [int(t) for t, _ in variants] == list(range(5))
source("serde-1.0.228/src/private/ser.rs", "self.delegate.serialize_map(len.map(|len| len + 1))",
       "map.serialize_entry(self.tag, self.variant_name)")
print("source SHA256(concatenated binary SHA256s)", sources.hexdigest())

# The same success path traverses the descriptor's two string pairs.
# Derive the order from the actual register loads, allowing the control to
# change complete pairs without creating invalid pointers or lengths.
assert read(0xca6ed8+8, 9, ".eh_frame") == bytes.fromhex("01 7a 52 00 01 78 10 01 1b")
for fde, start_va, size in ((0xd2ef70, 0x260fbd0, 235), (0xd2a4e8, 0x25bf160, 295)):
    cie_delta, delta, extent = struct.unpack("<IiI", read(fde+4, 12, ".eh_frame"))
    assert fde+4-cie_delta == 0xca6ed8
    assert (fde+8+delta, extent) == (start_va, size)
    print(f"FDE {fde:x} start={start_va:x} length={extent}")
a = 0x260fbd0
body = read(a, 235)
print(f"map {a:x}+{len(body)} sha256", sha256(body).hexdigest())
m = {i.address: i for i in decode(a, body)}
check(code(0x260fbdb, 0x260fbf8),
      "cmp rdx, -1|sete al|test sil, al|jne 0x260fcae|mov rbx, qword ptr [rdi + 0x40]|"
      "cmp byte ptr [rbx], 1|je 0x260fc95")
check(code(0x260fc08, 0x260fc12), "mov r12, qword ptr [rbx + 8]|cmp byte ptr [rbx + 1], 1|je 0x260fc2b")
check(code(0x260fc2b, 0x260fc3d),
      "mov byte ptr [rbx + 1], 2|mov rdi, r12|mov rdx, r13|mov rcx, rbp|call 0x25bf160")
check(code(0x260fc5b, 0x260fc69), "mov rdi, r12|mov rdx, r14|mov rcx, r15|call 0x25bf160")
for pc in (0x260fc26, 0x260fc3d, 0x260fc56, 0x260fc69):
    check(code(pc, pc+5), "test rax, rax|jne 0x260fc82")
check(code(0x260fc6e, 0x260fc73), "xor eax, eax|mov rdx, rbx")
check(code(0x260fc82, 0x260fc85), "mov rdi, rax")
check(code(0x260fc8b, 0x260fc95), "mov rbx, rax|mov eax, 1|jmp 0x260fc70")
rel = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
       if r["r_info_type"] == 8 and r["r_info_sym"] == 0}
err = rip(m[0x260fc85])
esc = rip(code(0x25bf191, 0x25bf198)[0])
assert m[0x260fc85].mnemonic == "call" and rel[err] == 0x5c54780 and rel[esc] == 0x946dcc
check(code(0x5c54785, 0x5c54793), "mov qword ptr [rsp + 8], 1|mov qword ptr [rsp + 0x10], rdi")
check(code(0x5c5479b, 0x5c547a0), "mov edi, 0x28")
print(f"RELATIVE error {err:x}->{rel[err]:x} escape {esc:x}->{rel[esc]:x}")
escape = read(rel[esc], 256, ".rodata")
check(code(0x25bf16e, 0x25bf177), "mov r14, rcx|mov r15, rdx|mov rbx, rdi")
check(code(0x25bf188, 0x25bf191), "test rax, rax|jne 0x25bf278")
assert code(0x25bf191, 0x25bf198)[0].op_str.startswith("rbp, qword ptr [rip ")
check(code(0x25bf198, 0x25bf1bb), "mov qword ptr [rsp + 0x10], rbx|xor r13d, r13d|cmp r14, r13|je 0x25bf247|"
      "movzx r12d, byte ptr [r15 + r13]|movzx ebx, byte ptr [rbp + r12]|inc r13|test bl, bl|je 0x25bf1a0")
check(code(0x25bf247, 0x25bf264), "test r14, r14|mov rbx, qword ptr [rsp + 0x10]|je 0x25bf264|"
      "mov rdi, rbx|mov rsi, r15|mov rdx, r14|call 0x22f2f70|"
      "test rax, rax|jne 0x25bf278")


def punctuation(pc):
    if pc == 0x25bf177:
        lea, length, call = code(pc, pc+17)
        check([length, call], "mov edx, 1|call 0x22f2f70")
        assert lea.op_str.startswith("rsi, [rip ")
        return read(rip(lea), 1, ".rodata")
    lea, length, dest, call = code(pc, pc+20)
    assert lea.op_str.startswith("rsi, [rip ")
    check([length, dest, call], "mov edx, 1|mov rdi, " + ("r12" if pc in (0x260fc12, 0x260fc42)
                                                        else "rbx") + "|call 0x22f2f70")
    return read(rip(lea), 1, ".rodata")


comma, colon, start, end = map(punctuation, (0x260fc12, 0x260fc42, 0x25bf177, 0x25bf264))
assert (comma, colon, start, end) == (b',', b':', b'"', b'"')


def offsets(data):
    loads = decode(0x260fbf8, data)
    assert len(loads) == 4
    for i, reg in zip(loads, ("r13", "rbp", "r14", "r15")):
        assert i.mnemonic == "mov" and i.op_str.startswith(reg+", qword ptr [rdi + ")
    return [i.disp for i in loads]


def fragment(slots, order):
    k, kl, v, vl = (slots[d] for d in order)
    key, value = read(k, kl, ".rodata"), read(v, vl, ".rodata")
    assert all(escape[c] == 0 for c in key + value)
    return start + key + end + colon + start + value + end


loads = read(0x260fbf8, 16)
order = offsets(loads)
print("loads", loads.hex(), "offsets", order)
for (tag, name), pc, entry in zip(variants, (0x22da04d, 0x22da487, 0x22da245, 0x22da381, 0x22da14c),
                                  (0x2988511, 0x298a15f, 0x298988f, 0x2989adf, 0x298961f)):
    legacy = tag == "0"
    base = 0x140 if legacy else 0
    seq = code(pc, pc + (129 if legacy else 99))
    slots = {}
    for j in range(4):
        lea, ptr, length = seq[3*j:3*j+3]
        assert lea.mnemonic == "lea" and lea.op_str.startswith("rax, [rip ")
        for ins, off in ((ptr, 16*j), (length, 16*j+8)):
            assert ins.mnemonic == "mov" and ins.op_str.startswith("qword ptr [rsp")
            assert ins.disp == base + off
        assert ptr.op_str.endswith(", rax")
        slots[j*16] = rip(lea)
        slots[j*16+8] = length.operands[1].imm
    check(seq[12:-1], "mov qword ptr [rsp + 0x180], rbx|lea rsi, [rsp + 0x140]" if legacy else
          "mov qword ptr [rsp + 0x40], rbx|mov rsi, rsp|mov rdi, r15")
    call = seq[-1]
    assert call.mnemonic == "call"
    writer = call.operands[0].imm
    prefix = code(writer, entry)
    if legacy:
        check(prefix[5:6], "mov rbx, rsi")
        assert all("rbx" not in i.op_str for i in prefix[6:-2])
    check(prefix[-2:], ("mov rdi, rbx" if legacy else "mov rdi, rsi") + "|xor esi, esi")
    post = code(entry, entry + (25 if legacy else 21))
    check(post[:4], "call 0x260fbd0|mov rcx, rax|mov rax, rdx|test cl, 1")
    assert post[4].mnemonic == "jne"
    failure = post[4].operands[0].imm
    check(post[5:], "mov qword ptr [rsp + 8], rax")
    if legacy:
        check(code(failure, 0x298861a), "cmp dword ptr [rsp + 0xe0], 2|je 0x2988643")
        check(code(0x298863a, 0x2988643), "mov rbx, rax|call qword ptr [rcx + 0x20]|mov rax, rbx")
    else:
        check(code(failure, failure+8), "add rsp, 0x78|pop rbx|pop r14|ret")
    assert read(slots[0], slots[8], ".rodata") == b"TaggedTxTypes"
    assert read(slots[16], slots[24], ".rodata") == name.encode()
    expected = f'"type":"0x{int(tag):x}"'.encode()
    actual = fragment(slots, order)
    assert actual == expected
    print(f"{name} {call.address:x}->{writer:x} {entry:x}->260fbd0 error={failure:x}",
          f"key={slots[32]:x} value={slots[48]:x}", actual.decode(), (comma+actual).decode())

bad = bytearray(loads)
for i in (3, 7, 11, 15):
    bad[i] ^= 0x10
wrong = fragment(slots, offsets(bytes(bad)))
assert wrong == b'"0x4":"type"' and wrong != expected
print("REJECT pair swap", bad.hex(), wrong.decode(), "expected", expected.decode())
