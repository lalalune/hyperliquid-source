"""MIT. Offline RE-008 #3926. Only execute freshly built Rust tests."""
import hashlib
import io
from pathlib import Path
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SRC = Path("src/node115-weighted-fastfold")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# ELF PCs, .eh_frame record VAs and extents from the #115 index.
BODIES = [(0x3bcad50, 0xe4d49c, 304), (0x422e280, 0xe8cd1c, 387),
          (0x43516d0, 0xe9e1b8, 434), (0x37c4430, 0x1213ba4, 532)]
EDGES = {
    0x3bcadbb: "jno 0x3bcaddf", 0x3bcae04: "ja 0x3bcae16",
    0x3bcae73: "call 0x422e280", 0x422e290: "call 0x43516d0",
    0x43516e7: "call 0x37c5980", 0x4351727: "call 0x37c5980",
    0x4351816: "call 0x4553fd0", 0x435171c: "jb 0x435186e",
    0x422e2d7: "jne 0x422e352", 0x422e2f7: "jb 0x422e3f3",
    0x422e300: "je 0x422e320", 0x422e363: "call 0x37c4430",
    0x422e3b4: "jb 0x422e3f3", 0x422e3d1: "jne 0x422e3f3",
    0x422e3ee: "setb al", 0x37c4438: "je 0x37c4473",
}
SHOW = set(EDGES) | {
    0x3bcadaa, 0x3bcadb2, 0x3bcaddf, 0x3bcade8, 0x3bcadfb, 0x3bcae01,
    0x3bcae1a, 0x3bcae21, 0x3bcae28, 0x3bcae2f, 0x3bcae6b, 0x3bcae70,
    0x4351714, 0x4351867, 0x435186e, 0x4351870, 0x422e295, 0x422e298,
    0x422e2d3, 0x422e2f0, 0x422e30b, 0x422e320, 0x422e325, 0x422e3b1,
    0x422e3cd, 0x422e3d6, 0x422e3da, 0x422e3dd, 0x422e3e5, 0x422e3e8,
    0x422e3eb, 0x422e3f3, 0x37c4431, 0x37c443a, 0x37c45fd,
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def decode(start, data):
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    rows = {i.address: i for i in decoder.disasm(data, start)}
    require(sum(i.size for i in rows.values()) == len(data), "short decode")
    for pc, i in rows.items():
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and
                    i.operands[0].imm in rows, f"bad jump {pc:x}")
        if pc in EDGES:
            require(i.mnemonic + " " + i.op_str == EDGES[pc], f"wrong edge {pc:x}")
    return rows


def inspect_node(stream):
    require(hashlib.file_digest(stream, "sha256").hexdigest() == SHA, "wrong target")
    print("RE-008 #3926 node #115", SHA, "capstone", cs.__version__, "elftools", elftools.__version__)
    elf = ELFFile(stream)
    eh = elf.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                           elf.get_dwarf_info().structs, for_eh_frame=True)
    seen = set()
    for start, va, size in BODIES:
        fde = frames._parse_entry_at(va - eh["sh_addr"])
        require((fde["initial_location"], fde["address_range"]) == (start, size), "FDE")
        stream.seek(next(elf.address_offsets(start, size)))
        data = stream.read(size)
        rows = decode(start, data)
        print(f"FDE {va:x} PC {start:x} size {size} instructions {len(rows)}",
              hashlib.sha256(data).hexdigest())
        for pc in sorted(SHOW & rows.keys()):
            i = rows[pc]
            print(f"{pc:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
            seen.add(pc)
        if start == 0x422e280:
            damaged = bytearray(data)
            damaged[0x422e3b4 - start] ^= 1  # JB -> JAE with identical destination
            try:
                decode(start, bytes(damaged))
            except ValueError as exc:
                require(str(exc) == "wrong edge 422e3b4", str(exc))
                print("rejected JAE mutation:", exc)
            else:
                raise ValueError("accepted inverted tree carry")
    require(seen == SHOW, "missing instruction")


def test(out):
    rust = ["rustc", "+1.95.0", "--edition=2021", "-C", "overflow-checks=yes"]
    print(subprocess.check_output(rust + ["-V"], text=True).strip())
    for opt in ("0", "3"):
        cmd = rust + ["-C", "opt-level=" + opt]
        lib = out / "libnode115_weighted_fastfold.rlib"
        exe = out / "tests"
        subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_weighted_fastfold",
                              SRC / "lib.rs", "-o", lib], check=True)
        for source, extra in [(SRC / "lib.rs", []), (PACKET / "cases.rs",
                              ["--extern", f"node115_weighted_fastfold={lib}"])]:
            print("opt", opt, source.name, flush=True)
            subprocess.run(cmd + ["--test", source, "-o", exe] + extra, check=True)
            subprocess.run([exe, "--quiet"], check=True)


    # Rebuild only the reconstructed library with the selected carry erased.
    source = (SRC / "selected.rs").read_text()
    require(source.count("(0, wrapped_sum)") == 1, "mutation anchor")
    (out / "selected.rs").write_text(source.replace("(0, wrapped_sum)", "(1, wrapped_sum)"))
    (out / "lib.rs").write_bytes((SRC / "lib.rs").read_bytes())
    subprocess.run(cmd + ["--crate-type=rlib", "--crate-name=node115_weighted_fastfold",
                          out / "lib.rs", "-o", lib], check=True)
    subprocess.run(cmd + ["--test", PACKET / "cases.rs", "-o", exe,
                          "--extern", f"node115_weighted_fastfold={lib}"], check=True)
    result = subprocess.run([exe, "--exact", "selected_carry_then_resume"],
                            capture_output=True, text=True)
    require(result.returncode == 101 and "assertion failed: !selected_gate" in result.stdout,
            "unexpected mutation outcome " + result.stdout)
    print("status 0 -> 1 mutant exit", result.returncode)
    print(next(line for line in result.stdout.splitlines() if "assertion failed:" in line))


if __name__ == "__main__":
    with open("artifacts/node/115/hl-node", "rb") as node:
        inspect_node(node)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        test(Path(tmp))
