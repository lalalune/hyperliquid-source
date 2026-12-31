"""Check the freeze writer, its adapter and the timed ABCI return block in node #115."""
import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RAX

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

ABC = ROOT / "research/work-items/RE-009-node115-apply-block/harness"


def layout_source():
    def declaration(text, header):
        start = text.index(header)
        body = start + len(header)
        end = text.index("\n}", body) + 2 if text[body:].splitlines()[0].endswith("{") else text.index("\n", body)
        return text[start:end]

    engine = (ABC / "l1/src/engine.rs").read_text()
    maps = (ABC / "base/src/l1_map.rs").read_text()
    parts = [(HERE / "types.rs").read_text(), "use std::collections::{VecDeque, BTreeMap};",
             declaration(maps, "pub enum L1Map<"),
             (ABC / "l1/src/reply.rs").read_text().replace("//!", "//")]
    for name in ("Digest", "Agreed", "Receipt", "Ended", "Saved", "Applied"):
        prefix = "#[repr(C)]\n" if name in ("Ended", "Saved", "Applied") else ""
        parts.append(declaration(engine, prefix + "pub struct " + name))
    return "\n".join(parts)


def compile_layout():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        source = Path(tmp) / "layout.rs"
        source.write_text(layout_source())
        subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
                        "--crate-type=lib", "--emit=metadata", "--out-dir", tmp, str(source)], check=True)


WRITER, ADAPTER, BLOCK = 0x4fcb590, 0x56186c0, 0x5a06600


def require(ok, label):
    if not ok:
        raise ValueError(label)


def inspect(writer, adapter, block, drop, rows):
    require(all(type(x) is bytes for x in (writer, adapter, block, drop, rows)), "body type")
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True

    def decode(body, start):
        code = {i.address-start:i for i in decoder.disasm(body, start)}
        require(sum(i.size for i in code.values()) == len(body), "incomplete decode")
        return code

    def expect(code, at, text):
        require(at in code and code[at].mnemonic + " " + code[at].op_str == text, text)

    w, a, b = decode(writer, WRITER), decode(adapter, ADAPTER), decode(block, BLOCK)
    expect(w, 0x1f8, "lea rdi, [rsp + 0xb0]")
    expect(w, 0x200, "lea rsi, [rsp + 0x50]")
    expect(w, 0x205, f"call {ADAPTER:#x}")
    expect(w, 0x20a, "movupd xmm0, xmmword ptr [rsp + 0xc8]")
    expect(w, 0x219, "mov rax, qword ptr [rsp + 0xd8]")
    expect(a, 9, "mov rbx, rdi")
    expect(a, 0x4d, "mov rdi, rbx")
    expect(a, 0x50, f"call {BLOCK:#x}")
    expect(b, 0x17, "mov qword ptr [rsp + 0x210], rdi")
    expect(b, 0x1259, "mov rax, qword ptr [rsp + 0x210]")
    expect(b, 0x1327, "mov byte ptr [rax + 0xf8], bl")
    expect(w, 0x213, "movapd xmmword ptr [rsp + 0x20], xmm0")
    expect(w, 0x221, "mov qword ptr [rsp + 0x30], rax")
    expect(w, 0x888, "lea rdi, [rsp + 0x20]")
    expect(w, 0x88d, "call 0x4f2fd70")
    expect(a, 0x62, "mov rax, rbx")
    outer, inner = decode(drop, 0x4f2fd70), decode(rows, 0x5b4dae0)
    expect(outer, 7, "call 0x5b4dae0")
    for pos in (0x18, 0x42):
        expect(outer, pos, "imul rsi, rax, 0x38")
    expect(inner, 0x28, "imul rbp, r12, 0x38")
    expect(inner, 0x2c, "mov r13, qword ptr [r15 + rbp + 0x30]")
    expect(inner, 0x36, "mov rbx, qword ptr [r15 + rbp + 0x28]")
    expect(inner, 0x43, "call 0x5b232a0")
    expect(inner, 0x48, "add rbx, 0x40")
    expect(inner, 0x54, "mov rsi, qword ptr [rbp + 0x20]")
    stores = []
    for at, ins in b.items():
        if not 0x1261 <= at < 0x132d:
            continue
        require(ins.mnemonic in ("mov", "movups") and X86_REG_RAX not in ins.regs_access()[1],
                "changed return block")
        out = ins.operands[0]
        if out.type == X86_OP_MEM:
            require(out.mem.base == X86_REG_RAX and not out.mem.index, "output address")
            stores.append((at, out.mem.disp, out.size))
    written = sorted(i for _, p, size in stores for i in range(p, p+size))
    require(len(stores) == 18 and written == list(range(249)), "return coverage")
    return stores


def read(image):
    result = []
    for addr, length in ((WRITER, 2248), (ADAPTER, 224), (BLOCK, 6326),
                         (0x4f2fd70, 86), (0x5b4dae0, 126)):
        require(addr in image.fdes and type(image.fdes[addr]["end"]) is int
                and image.fdes[addr]["end"] == addr+length, "FDE")
        body = image.body(addr, length)
        require(type(body) is bytes and len(body) == length, "body")
        result.append(body)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--layout", action="store_true")
    require(sys.argv.count("--layout") <= 1, "usage: verify.py [--layout]")
    if parser.parse_args().layout:
        compile_layout()
        print("Rust layout: Applied 256, Bundle 56, Outcome 64")
    inspect(*read(uc.load_target()))
    print("Freeze writer: 18 stores cover 249 bytes, last byte at +0xf8")
