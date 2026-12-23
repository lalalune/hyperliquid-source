"""Run from repo root. Static target evidence + independent Rust execution."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess as sp
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile
from elftools.elf.descriptions import describe_reloc_type

assert __debug__, "run without -O"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
node = Path("artifacts/node/115/hl-node").read_bytes()
assert hashlib.sha256(node).hexdigest() == digest
print("node", digest, "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
with open("artifacts/node/115/hl-node", "rb") as f:
    elf = ELFFile(f)
    sections = [elf.get_section_by_name(n) for n in (".text", ".rodata", ".eh_frame", ".rela.dyn")]


def read(va, size):
    section, = [s for s in sections if s["sh_addr"] <= va and
                va + size <= s["sh_addr"] + s["sh_size"]]
    offset = va - section["sh_addr"] + section["sh_offset"]
    return node[offset:offset+size]


ins = {}
bodies = {}
for fde in (0x11221f0, 0x10be944, 0x10bebe0, 0x10c1a20, 0xcedd28,
            0xce923c, 0xce9400, 0xfdf674, 0xfdf9e8):
    length, back, disp, size = struct.unpack("<IIiI", read(fde, 16))
    cie = fde + 4 - back
    assert length >= 12 and cie in (0xca6ed8, 0x103d604)
    assert read(cie + (16 if cie == 0xca6ed8 else 24), 1) == b"\x1b"
    start = fde + 8 + disp
    raw = bodies[start] = read(start, size)
    decoded = list(md.disasm(raw, start))
    assert sum(x.size for x in decoded) == size
    ins.update({x.address: x for x in decoded})
    print(f"FDE {fde:x} {start:x}..{start+size:x}")


def check(addr, expected):
    x = ins[addr]
    actual = x.mnemonic + " " + x.op_str
    assert actual == expected, (hex(addr), actual)
    print(f"{addr:x} {x.bytes.hex()} {actual}")


for dest, sites in {
    0x1e07570: [0x25d8e18], 0x1e0c420: [0x25d8de1],
    0x1e41b20: [0x1e07815, 0x1e078dc, 0x1e41531, 0x1e4158a],
    0x1e41440: [0x1e0c692, 0x1e0c76a],
    0x1d76fd0: [0x1e07c4b, 0x1e0cc11, 0x1e41715, 0x1e41c50],
    0x1d77cf0: [0x1e41633, 0x1e07960, 0x1e0c7f6],
    0x1d77b20: [0x1d77200], 0x1d75420: [0x1d772b6],
}.items():
    for site in sites:
        check(site, f"call {dest:#x}")

# Compare the existing unlinked caller before any masking.
prior = Path("research/work-items/RE-010-alt-trading-state-json-decoders")
base = 0x1e07570
w, = [w for w in json.loads((prior/"census.json").read_text())["windows"]
      if w["start"] == base]
target = bodies[base]
obj = (prior/"bodies.bin").read_bytes()[w["offset"]:w["offset"]+len(target)]
assert hashlib.sha256(obj).hexdigest() == w["body_sha256"]
diff = {i for i, (a, b) in enumerate(zip(obj, target)) if a != b}
fields = {r["offset"]+i for r in w["relocations"] for i in range(4)}
assert len(diff) == 202 and diff <= fields
print("prior question raw differences", len(diff), "of", len(target),
      "relocation field bytes", len(fields), "outside", len(diff-fields))
i = 0x1e07c4b - base
print("lookahead call", obj[i:i+5].hex(), "=>", target[i:i+5].hex())

for addr, op in {
    0x1e4159f: "je 0x1e415f6", 0x1e4162a: "inc al",
    0x1e4162c: "mov byte ptr [r14 + 0x49], al",
    0x1d77d9e: "cmp r9d, 0x5d", 0x1d77da9: "mov qword ptr [rdi + 0x28], rax",
    0x1d76ffa: "lea ebx, [r11 - 0x5b]", 0x1d76ffe: "cmp ebx, 0x20",
    0x1d77007: "lea rax, [rip - 0x17a7eb6]", 0x1d77015: "jmp r11",
    0x1d771f5: "mov qword ptr [rsp], 5", 0x1d77243: "mov qword ptr [rsp], 9",
    0x1d7724b: "jmp 0x1d771fd", 0x1d772a8: "mov qword ptr [rsp], 0xa",
    0x1d770b0: "cmp r11d, 0x22", 0x1d7720a: "cmp r11d, 0x2d",
    0x1d77272: "add r10b, 0xd0", 0x1d77276: "cmp r10b, 0xa",
    0x1d7727a: "jae 0x1d772a8", 0x1d77250: "mov byte ptr [rsp], 0xb",
    0x1d77259: "mov byte ptr [rsp], 0xa", 0x1d77105: "mov byte ptr [rsp], 5",
}.items():
    check(addr, op)

rela = sections[-1]
got = {a: d for a, t, d in struct.iter_unpack("<QQq", read(rela["sh_addr"], rela["sh_size"])) if t == 8}
for site, dest in [(0x1d770e0, 0x5c56b60), (0x1d771ea, 0x5c54bd0)]:
    x = ins[site]
    slot = site + 6 + struct.unpack("<i", x.bytes[2:])[0]
    assert x.bytes[:2] == b"\xff\x15" and got[slot] == dest and dest in bodies
    print(f"{site:x} call [{slot:x}] R_X86_64_RELATIVE {dest:x}")

table = 0x5cf158
assert 0x1d7700e + struct.unpack("<i", ins[0x1d77007].bytes[-4:])[0] == table
arms = {chr(91+i): table+d for i, d in enumerate(struct.unpack("<33i", read(table, 132)))
        if table+d != 0x1d77272}
assert arms == {"[": 0x1d77256, "{": 0x1d7724d, "t": 0x1d77117,
                "f": 0x1d77018, "n": 0x1d7718b}
cases = []
for lead, tag, actual in [("f", 0, "Bool(false)"), ("t", 256, "Bool(true)"), ("n", 7, "Null")]:
    start = arms[lead]
    block = []
    pc = start
    while pc < 0x1d771e7:
        x = ins[pc]
        block.append(x)
        if x.mnemonic == "jmp":
            break
        pc += x.size
    if pc != 0x1d771e7:
        assert block.pop().op_str == "0x1d771e7"
    assert int(block[-1].op_str.split(", ")[1], 0) == tag
    assert block[0].op_str == "rax, [rcx + 1]"
    assert block[1].op_str == "qword ptr [rdi + 0x28], rax"
    literal = lead
    for j, x in enumerate(block):
        if x.mnemonic != "jne":
            continue
        assert x.op_str == "0x1d77243" and block[j-1].mnemonic == "cmp"
        assert block[j-2].op_str.startswith("qword ptr [rdi + 0x28],")
        assert block[j-5].mnemonic == "jae" and block[j-5].op_str == "0x1d771f5"
        assert block[j-6].op_str == "rax, r9"
        assert block[j-2].mnemonic == "mov"
        load = next(i for i in block[j-4:j-2] if i.mnemonic == "movzx")
        assert load.op_str.endswith(f"[r8 + rcx + {len(literal)}]")
        n = len(literal) + 1
        if block[j-2].op_str.endswith("rax"):
            assert block[j-4].op_str == f"rax, [rcx + {n}]"
        else:
            assert block[j-2].op_str.endswith("rcx")
            assert block[j-3].op_str == f"rcx, {n}"
        literal += chr(int(block[j-1].op_str.split(", ")[1], 0))
    print(f"{start:x} {literal} tag={tag} store-before-compare={len(literal)-1}")
    cases.append((literal+"!", len(literal), 'InvalidType { expected: "outcome payload", actual: '+actual+' }'))
    for k in range(1, len(literal)):
        cases.append((literal[:k], k, "Code(5)"))
        cases.append((literal[:k]+"?"+literal[k+1:], k+1, "Code(9)"))

assert len(cases) == 23
rust = ["rustc", "+1.95.0"]
print(sp.check_output(rust + ["-V"], text=True).strip())
with tempfile.TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    src = "src/node115-outcome-payload/lib.rs"
    sp.run(rust + ["--edition=2021", "--crate-type=rlib", "--crate-name=outcome",
                   "-O", "--emit=link,obj", "--out-dir", tmp, src], check=True)
    with (out/"outcome.o").open("rb") as f:
        e = ELFFile(f)
        sec, = [s for s in e.iter_sections() if s.name.startswith(".text.") and
                "Reader12invalid_type" in s.name]
        print("Rust invalid_type raw", len(sec.data()), sec.data().hex())
        rel = e.get_section_by_name(".rela" + sec.name)
        symbols = e.get_section(rel["sh_link"])
        for r in rel.iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            name = sym.name or e.get_section(sym["st_shndx"]).name
            print(hex(r["r_offset"]), describe_reloc_type(r["r_info_type"], e),
                  name, r["r_addend"])
    probe = out/"probe.rs"
    probe.write_text("""
use outcome::{Reader, Variant};
fn main() {
    for arg in std::env::args().skip(1) {
        let mut r = Reader::new(arg.as_bytes());
        let e = r.payload(Variant::QuestionOutcome).unwrap_err();
        println!("{} {:?} {:?}", r.cursor, r.depth, e);
    }
}
""")
    sp.run(rust + ["--edition=2021", str(probe), "--extern",
                   f"outcome={tmp}/liboutcome.rlib", "--out-dir", tmp], check=True)
    lines = sp.check_output([out/"probe"] + [c[0] for c in cases], text=True).splitlines()
    for (token, cursor, err), line in zip(cases, lines, strict=True):
        assert line == f"{cursor} Some(128) {err}", (token, line)
        print(token, line)
    print("PASS 3 complete, 10 EOF prefixes, 10 corrupted literals")
