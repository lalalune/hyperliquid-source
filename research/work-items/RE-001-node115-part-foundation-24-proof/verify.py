import re
def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


check_manifest()

"""Offline FDE, branch, relocation and Rust replay. Run from repository root."""
import hashlib
from pathlib import Path
import subprocess
import platform
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("checks require assertions")

target = Path("artifacts/node/115/hl-node")
src = Path("src/node115-sponge-permutation")
gold = Path("research/work-items/RE-009-sponge-permutation-115")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(path):
    result = hashlib.sha256(path.read_bytes()).hexdigest()
    print(path, result)
    return result


def run(*args):
    print("$", *args, flush=True)
    return subprocess.check_output(args, text=True)


print("RE-001 #3906 foundation-24", platform.system(), platform.machine(),
      platform.python_version(), cs.__version__, elftools.__version__)
assert digest(target) == sha
assert digest(gold / "inputs.txt") == "c4e979ee94b7b04988c0da03241a6bc17103a918e54c9929b06770f1c0564211"
assert digest(gold / "expected.txt") == "93bc22dc6cf99ded2d2302b917aad4e3fe2a4fd79d499936f478efcfcb6d30b9"
for name in ["lib.rs", "tests/node115.rs", "Cargo.toml", "Cargo.lock"]:
    digest(src / name)

print(run("readelf", "--version").splitlines()[0])
frames = run("readelf", "-wf", str(target)).splitlines()
relocs = run("readelf", "-rW", str(target)).splitlines()
decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
decoder.detail = True
code = {}
with target.open("rb") as stream:
    section = ELFFile(stream).get_section_by_name(".text")
    for start, end in [(0x4e36af0, 0x4e36d11), (0x5cda910, 0x5cdad3a),
                       (0x5cda380, 0x5cda902)]:
        match, = [line for line in frames if " FDE " in line and
                  line.endswith(f"pc={start:016x}..{end:016x}")]
        print(match)
        assert section["sh_addr"] <= start < end <= section["sh_addr"] + section["sh_size"]
        offset = start - section["sh_addr"] + section["sh_offset"]
        stream.seek(offset)
        data = stream.read(end - start)
        body = {i.address: i for i in decoder.disasm(data, start)}
        assert sum(i.size for i in body.values()) == len(data)
        jumps = [i for i in body.values() if i.group(cs.CS_GRP_JUMP)]
        for i in jumps:
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in body
            if i.mnemonic != "jmp":
                assert i.address + i.size in body
        print(hex(offset), hashlib.sha256(data).hexdigest(), len(body), "instructions",
              len(jumps), "internal branches")
        code.update(body)


def show(i):
    print(f"{i.address:x} {i.bytes.hex():24} {i.mnemonic} {i.op_str}".rstrip())


for addr, dest in [(0x4e36bf7, 0x5cda910), (0x5cda937, 0x5cda380),
                   (0x5cda9d3, 0x5cda380), (0x5cdad34, 0x1681e40)]:
    i = code[addr]
    assert i.mnemonic == "call" and i.operands[0].mem.base == cs.x86.X86_REG_RIP
    slot = addr + i.size + i.disp
    line, = [r for r in relocs if r.startswith(f"{slot:016x} ")]
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    show(i)
    print(line)

for addr in [0x4e36bd9, 0x4e36be5, 0x4e36bef, 0x5cda924, 0x5cda92b,
             0x5cda92d, 0x5cda93d, 0x5cda948, 0x5cda953, 0x5cda956,
             0x5cda95a, 0x5cda961, 0x5cda968, 0x5cda96b, 0x5cda971,
             0x5cda974, 0x5cda9d9, 0x5cda9dc, 0x5cda9eb, 0x5cda9ee,
             0x5cdaa27, 0x5cdaa2a, 0x5cdaa6e, 0x5cdab94, 0x5cdabc4,
             0x5cdac40, 0x5cdac84, 0x5cdaca5, 0x5cdacb1, 0x5cdacb4,
             0x5cdacc9, 0x5cda821, 0x5cda901]:
    show(code[addr])


def check_fill(insn):
    if (insn.mnemonic, insn.op_str) != ("jae", "0x5cda9c5"):
        raise ValueError("exact-fill edge changed")


branch = code[0x5cda974]
check_fill(branch)
bad = bytearray(branch.bytes)
assert bad[0] == 0x73
bad[0] = 0x77
mutant, = decoder.disasm(bad, branch.address)
show(mutant)
try:
    check_fill(mutant)
except ValueError as error:
    print("rejected corrupt caller:", error)
else:
    raise AssertionError("strict comparison escaped")

print(run("rustc", "+1.95.0", "-Vv"))
print(run("cargo", "+1.95.0", "test", "--locked", "--offline", "-j2",
          "--target-dir", "work/24build", "--manifest-path", str(src / "Cargo.toml")).rstrip())
