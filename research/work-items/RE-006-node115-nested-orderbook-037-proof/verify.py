"""Offline, repository root. Only the independently built fixture is executed."""
import hashlib
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
SOURCE = P.parent / "RE-006-node115-orderbook-fde-rebuild/lib_jem.rs"
CHILD = Path("src/node115-priority-three/variant-a-cursor/src/lib.rs").resolve()
NODE = Path("artifacts/node/115/hl-node")
CALLER = 0x3D987F0
RUST = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes"]


def require(ok, message):
    if not ok:
        raise ValueError(message)


def build(d):
    src = SOURCE.read_text()
    require(hashlib.sha256(src.encode()).hexdigest() ==
            "25a240e6c0b12024dfbc05b6efb9408dd3c6bafdb4bad5dfd4b1a5ee52077bf4", "probe drift")
    mod = src.index("pub mod sweep {")
    start = src.index("    #[inline(never)]\n    pub fn search_tree", mod)
    end = src.index("    impl Map {", start)
    helper = (P / "search.rs").read_text()
    call = "search_tree(root, t.height, k)"
    require(src.count(call) == 1, "caller drift")
    integrated = src[:start] + helper + src[end:].replace(call, "unsafe { " + call + " }")
    (d / "lib_jem.rs").write_text(integrated)
    (d / "main.rs").write_text("fn main() {std::hint::black_box(ob_jem::KEEP);}\n")

    def compile_rust(*args):
        subprocess.run(RUST + list(args), cwd=d, check=True)

    types = src[src.index("    #[repr(C)]", mod):start]
    (d / "fixture.rs").write_text("use std::collections::VecDeque;\n" + types +
                                  helper + (P / "check.rs").read_text())
    subprocess.run(RUST[:2] + ["--edition=2024", "-O", "--crate-name", "cursor",
                               "--crate-type=rlib", CHILD], cwd=d, check=True)
    compile_rust("--extern", "cursor=libcursor.rlib", "fixture.rs")
    subprocess.run([d / "fixture"], check=True)
    compile_rust("-C", "embed-bitcode=yes", "--crate-name", "ob_jem", "--crate-type=rlib",
                 "-C", "relocation-model=pie", "-C", "codegen-units=1", "lib_jem.rs")
    compile_rust("-C", "embed-bitcode=yes", "--extern", "ob_jem=libob_jem.rlib",
                 "-C", "lto=thin", "-C", "save-temps", "--emit=obj,link",
                 "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs")
    obj, = d.glob("main.ob_jem.*rcgu.o")
    return obj


def extract(elf, name):
    sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if "5sweep" in s.name and name in s.name and s["st_info"]["type"] == "STT_FUNC"]
    idx = sym["st_shndx"]
    data = elf.get_section(idx).data()
    require(sym["st_value"] == 0 and sym["st_size"] == len(data), "section extent")
    rels = []
    for section in elf.iter_sections():
        if section["sh_type"] == "SHT_RELA" and section["sh_info"] == idx:
            table = elf.get_section(section["sh_link"])
            for r in section.iter_relocations():
                dest = table.get_symbol(r["r_info_sym"])
                rels.append((r["r_offset"], r["r_info_type"], r["r_addend"], dest.name or elf.get_section(dest["st_shndx"]).name))
    print(sym.name, len(data), data.hex())
    print("RELA offset type addend symbol", len(rels))
    for row in rels:
        print(*row)
    return sym.name, data, rels


def verify(obj):
    with obj.open("rb") as f:
        elf = ELFFile(f)
        symbol, helper, inner = extract(elf, "11search_tree")
        _, body, rels = extract(elf, "17ob_sweep_t")
    require(not inner and len(helper) == 146 and len(body) == 834, "body sizes")
    with NODE.open("rb") as f:
        sec = ELFFile(f).get_section_by_name(".text")
        base, text = sec["sh_addr"], sec.data()
    require(text.count(helper) == 1, "helper not unique")
    addr = base + text.index(helper)
    frames = subprocess.check_output(["readelf", "-wf", NODE], text=True)
    for va, size in [(addr, len(helper)), (CALLER, len(body))]:
        token = f"pc={va:016x}..{va+size:016x}"
        row, = [line for line in frames.splitlines() if " FDE " in line and token in line]
        print(row)
    require(addr == 0x35bd660, "child identity")
    target = text[CALLER-base:CALLER-base+len(body)]
    require(all(kind in (2, 4, 9) and i + 4 <= len(body) for i, kind, _, _ in rels),
            "relocation width")
    anchor = body[:rels[0][0]]
    require(text.count(anchor) == 1 and base + text.index(anchor) == CALLER, "caller anchor")
    print("unique caller prefix", len(anchor))
    mask = {i+j for i, _, _, _ in rels for j in range(4)}
    delta = {i for i, (a, b) in enumerate(zip(target, body)) if a != b}
    require(len(rels) == 15 and len(mask) == 60 and len(delta) == 58 and delta <= mask,
            "unexpected caller differences")
    print("raw differences", sorted(delta))
    off, = [i for i, kind, add, dest in rels if (kind, add, dest) == (4, -4, symbol)]
    require(off == 106 and body[off-1] == 0xe8 and body[off:off+4] == bytes(4), "PLT32")
    expected = addr - 4 - (CALLER + off)
    require(len(delta & set(range(off, off+4))) == 4, "edge raw count")

    def check(data):
        require(all(a == b or i in mask for i, (a, b) in enumerate(zip(data, body))), "code")
        require(struct.unpack_from("<i", data, off)[0] == expected, "callee")

    check(target)
    print(f"PLT32 S+A-P={expected} at {CALLER+off:#x}, 4/58 explained, 54 remain")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = {i.address: i for i in md.disasm(target, CALLER)}
    require(sum(i.size for i in ins.values()) == len(body), "decode")
    require(ins[CALLER + off - 1].mnemonic == "call" and
            ins[CALLER + off - 1].op_str == hex(addr) and
            ins[0x3d98863].mnemonic == "jne" and ins[0x3d98863].op_str == "0x3d988f3",
            "call or hit branch")
    for lo, hi in [(0x3d98833, 0x3d9886c), (0x3d988f3, 0x3d9890b)]:
        while lo < hi:
            i = ins[lo]
            print(hex(lo), i.mnemonic, i.op_str)
            lo += i.size
        require(lo == hi, "boundary")
    for idx, reason in [(off, "callee"), (0x3d98904-CALLER, "code")]:
        bad = bytearray(target)
        bad[idx] ^= 1
        try:
            check(bad)
        except ValueError as error:
            require(str(error) == reason, "wrong rejection")
            print("rejected bit flip", hex(CALLER+idx), reason)
        else:
            raise ValueError("accepted corruption")


if __name__ == "__main__":
    digest = hashlib.sha256(NODE.read_bytes()).hexdigest()
    require(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
    print(digest, subprocess.check_output(RUST[:2] + ["-V"], text=True).strip(), flush=True)
    with tempfile.TemporaryDirectory(dir=Path("work").resolve()) as tmp:
        verify(build(Path(tmp)))
