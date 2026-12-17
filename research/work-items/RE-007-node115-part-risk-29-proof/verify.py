"""RE-007 #3916. Static target, fresh offline Rust objects. MIT."""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("requires assertions")

CRATE = Path("src/node115-risk-spot-keyed-refresh")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# FDE address, extent, symbol selector, relocation offset/type/symbol/target VA
CASES = {
    0x3bfa110: (0x124272c, 350, "18spot_keyed_refresh17h", [
        (0x2f, 4, "13rebuild_keyed", 0x3ceb880),
        (0x9e, 9, "_rjem_sdallocx", 0x64df4a0),
        (0xd7, 4, "10dying_next", 0x390e190),
        (0x130, 4, "8callback17h", 0x3ddbb40),
        (0x15a, 4, "_Unwind_Resume", 0x63f0a50)]),
    0x3ddbb40: (0xe63868, 318, "8callback17h", [
        (0x24, 4, "9call_once", 0x5bbd780),
        (0x3a, 9, "15global_registry", 0x64e4e70),
        (0xed, 4, "9in_worker", 0x3b91230),
        (0x107, 4, "12refresh_user17h", 0x3674a40),
        (0x128, 2, "anon.", 0x7a160f),
        (0x12f, 2, "anon.", 0x646f068),
        (0x13a, 9, "panic_fmt", 0x64df6b8)]),
    0x3674a40: (0x11ee584, 250, "12refresh_user17h", [
        (0x21, 4, "12rebuild_user", 0x3cebeb0),
        (0x80, 9, "_rjem_sdallocx", 0x64df4a0),
        (0xb7, 4, "10dying_next", 0x390e190),
        (0xf6, 4, "_Unwind_Resume", 0x63f0a50)]),
}


def build(directory):
    root = Path(directory)
    crate = root / CRATE
    crate.mkdir(parents=True)
    for name in ("Cargo.toml", "Cargo.lock", "main.rs"):
        shutil.copyfile(CRATE / name, crate / name)
    for name in ("vendor", "tests", "../net-utils", "../node115-consensus",
                 "../node115-risk-spot-hold-reserve"):
        (crate / name).symlink_to((CRATE / name).resolve(), target_is_directory=True)
    assert hashlib.sha256((crate / "main.rs").read_bytes()).hexdigest() == (
        "cb8d534668452f26fb8906f6345089bba5d9d92af08db378bddcf9fcefab381e")
    subprocess.run(["patch", "--batch", "--fuzz=0", "-p1", "-i",
                    str((CRATE / "per-user.patch").resolve())], cwd=root, check=True, stdout=subprocess.PIPE)
    env = dict(os.environ, CARGO_TARGET_DIR=directory, RUSTFLAGS="-C save-temps")
    for action, extra in [("rustc", ["--bin", "recon", "--", "-Ccodegen-units=4"]),
                          ("test", [])]:
        command = ["cargo", "+1.95.0", action, "--locked", "--offline", "--release",
                   "-j2", "--manifest-path", str(CRATE / "Cargo.toml"), *extra]
        print('RUSTFLAGS="-C save-temps"', *command, flush=True)
        result = subprocess.run(command, check=True, cwd=root, env=env,
                       stdout=None if action == "rustc" else subprocess.PIPE)
        if action == "rustc":
            objects = extract(directory)
        if action == "test":
            tests = result.stdout.decode().splitlines()
            assert sum(line.startswith("test result: ok. 1 passed") for line in tests) == 2
            for line in tests:
                if line.startswith("test ") and line.endswith(" ... ok"):
                    print(line)
    return objects


def extract(directory):
    found = {}
    for path in Path(directory, "release/deps").glob("recon-*.recon.*-cgu.*.rcgu.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            symbols = obj.get_section_by_name(".symtab")
            for sym in symbols.iter_symbols():
                for va, (_, size, needle, fields) in CASES.items():
                    if not sym["st_size"] or needle not in sym.name:
                        continue
                    assert va not in found and sym["st_size"] == size
                    section = obj.get_section(sym["st_shndx"])
                    assert sym["st_value"] == 0 and section.data_size == size
                    rels = obj.get_section_by_name(".rela" + section.name)
                    for rel, (off, kind, name, _) in zip(rels.iter_relocations(), fields, strict=True):
                        ref = symbols.get_symbol(rel["r_info_sym"])
                        assert name in (ref.name or obj.get_section(ref["st_shndx"]).name)
                        assert (rel["r_offset"], rel["r_info_type"], rel["r_addend"]) == (off, kind, -4)
                    found[va] = section.data()
    assert found.keys() == CASES.keys()
    return found


def read(elf, va, size):
    elf.stream.seek(next(elf.address_offsets(va, size)))
    return elf.stream.read(size)


def differences(body, target):
    return {j for j, (a, b) in enumerate(zip(body, target, strict=True)) if a != b}


def compare(elf, va, body):
    fde, size, _, fields = CASES[va]
    delta, extent = struct.unpack("<iI", read(elf, fde + 8, 8))
    assert (fde + 8 + delta, extent) == (va, size)
    target = read(elf, va, size)
    decoder = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    decoder.detail = True
    ins = {i.address: i for i in decoder.disasm(target, va)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in ins
    print(f"{va:#x} FDE={fde:#x} size={size} instructions={len(ins)}")
    mask = set()
    for off, kind, name, dest in fields:
        end = va + off + 4
        i = ins[end - (5 if kind == 4 else 6 if kind == 9 else 7)]
        assert i.address + i.size == end and i.mnemonic == ("lea" if kind == 2 else "call")
        assert end + struct.unpack_from("<i", target, off)[0] == dest
        assert body[off:off+4] == bytes(4)
        mask.update(range(off, off+4))
        print(f" {i.address:x} {i.mnemonic} {i.op_str} -> {dest:#x} +{off:#x} type={kind} {name}")
    for addr in (0x3ddbba6, 0x3ddbba9, 0x3ddbbc4, 0x3ddbbca, 0x3ddbc36,
                 0x3ddbc3b, 0x3ddbc40, 0x3ddbc4b, 0x3ddbc52, 0x3674a6e,
                 0x3674ab0, 0x3674ab8, 0x3674b0d, 0x3674b11, 0x3674b2b, 0x3674b2f):
        if addr in ins:
            print(f" {addr:x} {ins[addr].mnemonic} {ins[addr].op_str}")
    diff = differences(body, target)
    print(" object", hashlib.sha256(body).hexdigest(), "target", hashlib.sha256(target).hexdigest())
    print(" raw differences", len(diff), "masked", len(mask), "residual", sorted(diff-mask))
    assert not diff-mask
    return target, mask


def main():
    assert hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA
    print("RE-007 #3916 Linux x86-64 #115", SHA, "capstone", cs.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir=Path("work").resolve()) as tmp:
        objects = build(tmp)
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        assert read(elf, 0x7a160f, 9) == b"mid > len"
        assert read(elf, 0x43f20f, 60).endswith(b"rayon/src/slice/mod.rs")
        for va, body in sorted(objects.items()):
            target, mask = compare(elf, va, body)
            if va == 0x3ddbb40:
                bad = bytearray(body)
                assert bad[0xfe] == 32
                bad[0xfe] = 24
                assert differences(bad, target) - mask == {0xfe}
                print(" rejected corrupt object add rbx,24 at +0xfe (expected 32)")


if __name__ == "__main__":
    main()
