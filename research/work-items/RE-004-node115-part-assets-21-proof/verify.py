"""Static ELF checks and offline Rust differential for RE-004 #3908."""
import hashlib
import io
import platform
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
SOURCE = Path("src/node115-quantity-source")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def check_elf(stream):
    assert hashlib.file_digest(stream, "sha256").hexdigest() == TARGET
    print("RE-004 #3908 Linux x86-64 #115", TARGET)
    elf = ELFFile(stream)
    eh = elf.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh.data_size, eh["sh_addr"],
                           DWARFStructs(True, 32, 8), for_eh_frame=True)
    text = elf.get_section_by_name(".text")
    rela = {slot: target for slot, info, target in struct.iter_unpack(
        "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    ins = {}
    for va, start, end in [(0xebc264, 0x446bdd0, 0x446bf59),
                           (0xe4ef68, 0x3beb980, 0x3bebd62),
                           (0xebc4bc, 0x447c3b0, 0x447c612)]:
        fde = frames._parse_entry_at(va - eh["sh_addr"])
        assert (fde["initial_location"], fde["address_range"]) == (start, end-start)
        stream.seek(text["sh_offset"] + start - text["sh_addr"])
        body = stream.read(end-start)
        decoded = {i.address: i for i in md.disasm(body, start)}
        assert sum(i.size for i in decoded.values()) == len(body)
        for i in decoded.values():
            if i.group(capstone.CS_GRP_JUMP):
                assert i.operands[0].imm in decoded
        ins.update(decoded)
        print(f"FDE {va:#x} [{start:#x},{end:#x}) {len(decoded)} instructions",
              hashlib.sha256(body).hexdigest())

    def show(i):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")

    for addr, target in [(0x446be39, 0x3beb980), (0x447c421, 0x3beb980),
                         (0x3bebbaf, 0x448b800), (0x3bebc68, 0x4524e40),
                         (0x3bebc7f, 0x4524e40), (0x3bebcab, 0x4524e40),
                         (0x446bef8, 0x4524e40)]:
        i = ins[addr]
        assert i.mnemonic == "call" and i.operands[0].mem.base == capstone.x86.X86_REG_RIP
        slot = addr + i.size + i.disp
        assert rela[slot] == target
        print(f"{addr:x} {i.bytes.hex()} call [{slot:#x}] -> {target:#x}")

    for addr, op, dest in [(0x3bebbf5, "jo", 0x3bebc43), (0x3bebc01, "jb", 0x3bebc76),
                           (0x3bebc09, "jb", 0x3bebca2), (0x3bebc74, "jae", 0x3bebc03),
                           (0x3bebc9c, "jae", 0x3bebc0f), (0x446be47, "js", 0x446bf34),
                           (0x446be58, "jo", 0x446bed5)]:
        assert ins[addr].mnemonic == op and ins[addr].operands[0].imm == dest
    for lo, hi in [(0x3bebbef, 0x3bebc2f), (0x3bebc43, 0x3bebccd),
                   (0x446be32, 0x446be5a), (0x446bed5, 0x446bf0e), (0x446bf14, 0x446bf27)]:
        for addr in sorted(ins):
            if lo <= addr < hi:
                show(ins[addr])


def compare(tmp):
    parser = (SOURCE / "tests/capacity_vectors_115.rs").read_bytes()
    vectors = Path("src/node115-vault-weight-update/tests/capacity_vectors.tsv").read_bytes()
    assert hashlib.sha256(parser).hexdigest() == "2123bef27b7c2f0e088dba6931cb0f73d0151af90d1eb185fa7c6b8f317f105c"
    assert hashlib.sha256(vectors).hexdigest() == "e2f0539d05030c28236d483612cf46ce1f254fc85d1fc24621c8bcd01cb318fd"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-O"]
    lib = tmp / "libnode115_quantity_source.rlib"
    subprocess.run(rust + ["--crate-type=lib", "--crate-name=node115_quantity_source",
                           SOURCE / "lib.rs", "-o", lib], check=True)
    harness = tmp / "cases.rs"
    harness.write_text(parser.decode().replace("../../node115-vault-weight-update/tests/", "")
                       + "\n" + (PACKET / "continuation.rs").read_text())
    for corrupt in (False, True):
        data = vectors
        if corrupt:
            # First event, event count and terminal value stay unchanged.
            data = vectors.replace(b" S6,M6,M8 ", b" S6,M6,M9 ", 1)
            assert data != vectors
        (tmp / "capacity_vectors.tsv").write_bytes(data)
        exe = tmp / "cases"
        subprocess.run(rust + ["--test", harness, "--extern", f"node115_quantity_source={lib}",
                               "-o", exe], check=True)
        run = subprocess.run([exe, "--exact", "returning_reporter", "--nocapture"],
                             capture_output=True, text=True)
        if corrupt:
            assert run.returncode == 101 and "ordered reports in k10" in run.stderr
            print("rejected k10 M8 -> M9", run.returncode)
            print("\n".join(run.stderr.splitlines()[2:5]))
        else:
            run.check_returncode()
            print(next(line for line in run.stdout.splitlines() if "checked=" in line))


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    print(platform.python_version(), "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with open("artifacts/node/115/hl-node", "rb") as stream:
        check_elf(stream)
    with tempfile.TemporaryDirectory(dir="work") as scratch:
        compare(Path(scratch))
