"""Offline #115 Hip3Schema sequence error bindings. Run from repository root."""
import hashlib
import json
import re
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")


def sha(data):
    return hashlib.sha256(data).hexdigest()


target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha(target.read_bytes()) == digest
print("node #115", digest)
with target.open("rb") as stream:
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    sections = {}
    for name in (".text", ".data.rel.ro", ".rodata", ".rela.dyn"):
        sec = elf.get_section_by_name(name)
        sections[name] = sec["sh_addr"], sec.data()


def read(name, va, size):
    base, data = sections[name]
    assert 0 <= va - base <= len(data) - size
    return data[va-base:va-base+size]


def code(a, end):
    return read(".text", a, end-a)


prior = Path("research/work-items/RE-007-node115-dex-registry-identity-batch-9")
schema = (prior / "harness/l/src/dex.rs").read_text().split(
    "#[derive(De)]\npub struct Hip3Schema {")[1].split("}")[0]
fields = re.findall(r"(#\[serde\(default\)\] )?pub (\w+):", schema)
assert [name for _, name in fields] == [
    "name", "full_name", "deployer", "oracle_updater", "fee_recipient",
    "asset_to_oi_cap", "sub_deployers"]
required = [i for i, (default, _) in enumerate(fields) if not default]
assert required == list(range(5))
for package, patch in [("node115-db", 228), ("node-runtime", 229),
                       ("node115-l1-block-number-precompile", 230)]:
    root = Path("src") / package / f"vendor/serde_derive-1.0.{patch}"
    assert "proc-macro = true" in (root / "Cargo.toml").read_text()
    de = (root / "src/de.rs").read_text()
    assert 'format!("{} with {} elements", expecting, deserialized_count)' in de
    assert "expr_is_missing_seq(None, index_in_seq, field, cattrs, expecting)" in de
    missing = de.split("fn expr_is_missing_seq(")[1].split("\n}")[0]
    assert missing.index("Default::default()") < missing.index("invalid_length(#index, &#expecting)")
    print("comparison only", root, "de.rs", sha(de.encode()))
core = Path("src/node-runtime/vendor/serde_core-1.0.229/src/de/mod.rs").read_text()
assert 'format_args!("invalid length {}, expected {}", len, exp)' in core
assert "impl Expected for &str" in core and "formatter.write_str(self)" in core

# Recover the two dynamic RELATIVE addends separately from the on-disk words.
descriptor, vtable = 0x641cf10, 0x641ce90
expected = f"struct Hip3Schema with {len(fields)} elements".encode()
rela = list(struct.iter_unpack("<QQq", sections[".rela.dyn"][1]))


def binding(records):
    def relative(place):
        row, = [r for r in records if r[0] == place]
        assert row[1] == 8
        return row[2]

    literal = relative(descriptor)
    method = relative(vtable + 24)
    _, length = struct.unpack("<QQ", read(".data.rel.ro", descriptor, 16))
    assert read(".rodata", literal, length) == expected, "wrong expectation"
    assert literal == 0x5c892b and method == 0x5c4f180
    assert struct.unpack("<QQQ", read(".data.rel.ro", vtable, 24)) == (0, 16, 8)
    return literal, length, method


literal, length, method = binding(rela)
print(f"RELATIVE {descriptor:#x}->{literal:#x} len={length} {expected.decode()}")
print(f"RELATIVE {vtable:#x}+24->{method:#x} size=16 align=8")
md = Cs(CS_ARCH_X86, CS_MODE_64)


def decode(start, end):
    ins = list(md.disasm(code(start, end), start))
    assert ins[-1].address + ins[-1].size == end
    return ins


# Print raw dispatch blocks. The first adapter unwraps &dyn Expected, the
# second loads (ptr,len) and dispatches through the Formatter's writer.
for start, end in [(0x17fbb40, 0x17fbb9d), (0x2d49fb0, 0x2d49fc0),
                   (method, method+23)]:
    print(f"{start:#x}", code(start, end).hex())


def destination(pc, size):
    return pc + size + struct.unpack("<i", code(pc+size-4, pc+size))[0]


def moves(start, end, operands):
    instructions = decode(start, end)
    assert [i.mnemonic for i in instructions] == ["mov"] * len(operands)
    assert [i.op_str for i in instructions] == operands


moves(0x17fbb48, 0x17fbb57, ["qword ptr [rsp + 8], rsi",
                             "qword ptr [rsp + 0x10], rdx",
                             "qword ptr [rsp + 0x18], rcx"])
moves(0x2d49fb0, 0x2d49fbe, ["rax, qword ptr [rdi]", "rcx, qword ptr [rdi + 8]",
                             "rcx, qword ptr [rcx + 0x18]", "rdi, rax"])
moves(method, method+21, ["rax, qword ptr [rdi]", "rdx, qword ptr [rdi + 8]",
                          "rdi, qword ptr [rsi]", "rcx, qword ptr [rsi + 8]",
                          "rcx, qword ptr [rcx + 0x18]", "rsi, rax"])
for jump in (0x2d49fbe, method+21):
    assert code(jump, jump+2) == b"\xff\xe1"  # jmp rcx

assert destination(0x17fbb77, 7) == 0x2d49fb0
fmt = destination(0x17fbb83, 7)
template = read(".rodata", fmt, 31)
assert template == b"\x0finvalid length \xc0\x0b, expected \xc0\0"
print(f"format {fmt:#x}", template.hex())

windows = json.loads(Path("research/byte-windows/fp-dex-registry.json").read_text())["windows"]
census = json.loads((prior / "census.json").read_text())
helper = 0x17fbb40


def check_site(start, block, index, relocs):
    # Two RIP-relative LEAs, optional sret LEA, length, direct call.
    assert block[:3] == b"\x48\x8d\x15" and block[7:10] == b"\x48\x8d\x0d"
    extra = 0 if start == 0x17fd2c9 else 5
    if extra:
        assert block[14:19] == b"\x48\x8d\x7c\x24" + bytes([8 if start < 0x1af49d0 else 32])
    length_arg = block[14+extra:-5]
    assert length_arg == (b"\xbe" + struct.pack("<I", index) if index else b"\x31\xf6"), "wrong index"
    assert block[-5] == 0xe8
    for offset, kind, addr in [(3, 2, descriptor), (10, 2, vtable), (len(block)-4, 4, helper)]:
        assert relocs[start+offset] == (kind, -4)
        assert start+offset+4+struct.unpack_from("<i", block, offset)[0] == addr, "wrong edge"


for va, end in [(0x17fd2a0, 0x17fda09), (0x1af49d0, 0x1af7887)]:
    w, = [w for w in windows if w["start"] == va]
    src = w["source"]
    assert w["end"] == end and src["length"] == end-va
    actual = code(va, end)
    off = src["offset"]
    rebuilt = Path(src["path"]).read_bytes()[off:off+len(actual)]
    assert sha(actual) == w["target_body_sha256"]
    assert sha(rebuilt) == src["body_sha256"]
    rows = census
    for key in w["relocations"]["pointer"]:
        rows = rows[key]
    reloc = {va+r["offset"]: (r["type"], r["addend"]) for r in rows}
    assert all(k in (2, 4, 9) for k, _ in reloc.values())
    diffs = {va+i for i, (x, y) in enumerate(zip(actual, rebuilt)) if x != y}
    mask = {a+j for a in reloc for j in range(4)}
    assert diffs and not diffs-mask
    print(f"{va:#x} target={sha(actual)} rebuild={sha(rebuilt)}")
    print(f"bytes={len(actual)} raw_diff={len(diffs)} relocation_bytes={len(mask)} outside=0")
    ins = decode(va, end)
    if va == 0x1af49d0:
        # Check count-based branches independently of the error blocks.
        for n, (cmp_pc, branch, fallthrough) in enumerate([
                (0x1af5651, 0x1af565a, 0x1af5660), (0x1af5bfb, 0x1af5bff, 0x1af5c05),
                (0x1af647d, 0x1af6481, 0x1af6487), (0x1af6a00, 0x1af6a04, 0x1af6a0a),
                (0x1af6d17, 0x1af6d1b, 0x1af6d21)], 1):
            guard = decode(cmp_pc, fallthrough)
            assert guard[0].mnemonic == "cmp" and guard[0].op_str == f"r12d, {n}"
            assert all(i.mnemonic == "mov" for i in guard[1:-1])
            assert guard[-1].address == branch and guard[-1].mnemonic == "jne"
            print(f"count={n} equal->{fallthrough:#x}", code(cmp_pc, fallthrough).hex())
        assert destination(0x1af560e, 6) == 0x1af64a9
        assert [i.mnemonic for i in decode(0x1af560b, 0x1af5614)] == ["test", "je"]
    seen = []
    for i, call in enumerate(ins):
        if call.bytes[0] != 0xe8 or destination(call.address, 5) != helper:
            continue
        pc = ins[i-3 if call.address == 0x17fd2d9 else i-4].address
        block = code(pc, call.address+5)
        index = [1, 2, 3, 0, 4][len(seen)] if va == 0x1af49d0 else len(seen)
        check_site(pc, block, index, reloc)
        seen.append(index)
        print(f"{pc:#x} call={call.address:#x} n={index}", block.hex())
    assert sorted(seen) == required


def reject(fn, reason):
    try:
        fn()
    except AssertionError as exc:
        assert str(exc) == reason
        print("rejected", reason)
    else:
        raise AssertionError("accepted corruption")


# Substitute the adjacent Hip3Limits literal without changing any caller.
reject(lambda: binding([(a, k, 0x5c88ca if a == descriptor else t)
                        for a, k, t in rela]), "wrong expectation")
reject(lambda: check_site(pc, block[:-9]+struct.pack("<I", 5)+block[-5:], 4, reloc), "wrong index")
reject(lambda: check_site(pc, block[:3]+bytes([block[3]^16])+block[4:], 4, reloc), "wrong edge")
print("PASS 10 calls, 30 static operands, 2 dynamic relocations, 3 controls")
