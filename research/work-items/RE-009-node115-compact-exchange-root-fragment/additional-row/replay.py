"""Run from the repository root. Only the source-built probe executes."""
import hashlib
import platform
import runpy
import struct
import subprocess
import sys
from pathlib import Path

if not __debug__:
    raise SystemExit("Refusing Python -O or -OO: checks require assertions")

PACKET = Path(__file__).parent
WORK = Path("work/row26")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REFERENCE = PACKET.parents[1] / "RE-009-node115-hash-signature-tracker-root/reference.py"


def inputs():
    elf = Path("artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(elf).hexdigest() == TARGET
    print("Linux x86-64 #115", TARGET)

    # Executable LOAD has VA - file offset = 0x1000. Rodata LOAD is identity.
    def code(va, prefix):
        start = va - 0x1000
        op = bytes.fromhex(prefix)
        assert elf[start:start + len(op)] == op, hex(va)
        return start + len(op)

    def data(va, op, size):
        end = code(va, op)
        addr = end + 0x1004 + struct.unpack_from("<i", elf, end)[0]
        value = elf[addr:addr + size]
        print(f"{va:#x} -> {addr:#x} {value.hex()}")
        return value

    assert data(0x56774E6, "48 8d 05", 30) == b"hlp_start_of_day_account_value"
    code(0x5677509, "49 83 ff 01")
    code(0x4D3F3B3, "83 3f 01")
    code(0x4D3F3D8, "48 83 c7 08")
    code(0x4D3F7F0, "31 c0 48 3b 06 0f 90 c0 c0 e0 02 c3")
    field, capture = struct.unpack_from("<I4xI", elf, code(0x4E34F66, "49 8d 87"))
    source, pair = struct.unpack_from("<I4xI", elf, code(0x544267F, "4c 8b 8f"))
    assert capture - 0x128 == source and field == 0x10F8
    assert pair - 0x10 == 16 * 26
    print(f"field={field:#x} pointer={source // 8} row={(pair - 0x10) // 16}")
    markers = [data(va, "48 8d 3d", 8) for va in (0x4D3F496, 0x4D3F448)]
    assert markers == [bytes(8), struct.pack("<Q", 1)]
    return field, markers


def build(directory):
    exe = directory / "probe"
    debug = WORK / "debug"
    subprocess.run(["rustc", "--edition=2024", "-Dwarnings", directory / "check.rs",
                    "-L", f"dependency={debug}/deps", "--extern",
                    f"node115_abci={debug}/libnode115_abci.rlib", "-o", exe], check=True)
    return exe


def main():
    print("RE-009 #3923 python3 -B", sys.argv[0])
    print(platform.system(), platform.machine(), platform.python_version())
    for tool in ("rustc", "cargo"):
        print(subprocess.check_output([tool, "-V"], text=True).strip())
    field, markers = inputs()
    ref_hash = hashlib.sha256(REFERENCE.read_bytes()).hexdigest()
    assert ref_hash == "a506be29cff87c47c46eb315dcb0b14bd8610af6aa59872c15b089674e147be6"
    ref = runpy.run_path(str(REFERENCE))
    print("Python reference", ref_hash, "vectors", ref["self_test"]())
    hash_bytes = ref["blake3"]
    subprocess.run(["cargo", "build", "--quiet", "--locked", "--offline", "--manifest-path",
                    "src/node115-abci/Cargo.toml", "--target-dir", WORK], check=True)
    for name in ("row.rs", "check.rs"):
        (WORK / name).write_bytes((PACKET / name).read_bytes())
    probe = build(WORK)

    def compare(exe, image, verbose=False):
        lines = subprocess.check_output([exe], input=image).decode().splitlines()
        before, actual, digest = lines
        tag, amount = struct.unpack_from("<I4x8s", image, field)
        present = tag == 1
        marker = ("leaf", hash_bytes(markers[present]))
        children = [(1, marker)]
        if present:
            quantity = [(0, ("leaf", hash_bytes(amount))), (1, ("leaf", hash_bytes(b"")))]
            children.insert(0, (0, ("nested", quantity)))
        expected = ref["encode"](("nested", [(26, ("nested", children))]))
        want = hash_bytes(expected).hex()
        if verbose:
            print("before", before, "after isolated row 26", image[field:field+16].hex())
            print("encoded", actual)
            print("Python", want, "Rust", digest)
        return actual == expected.hex(), digest == want

    def fixture(tag, amount):
        image = bytearray(0x42C8)
        struct.pack_into("<Q", image, 0x28, 41)
        struct.pack_into("<QQ", image, field, tag, amount)
        return image

    mixed = 0x1020304050607080
    for tag, amount in [(0, 2**64-1), (1, 0), (1, mixed), (1, 2**64-1),
                        (2, mixed), (0x100000001, mixed)]:
        assert all(compare(probe, fixture(tag, amount), True))
    for tag in (0, 1):
        for bit in range(24 * 8):
            image = fixture(tag, mixed)
            image[field + bit // 8] ^= 1 << (bit % 8)
            assert all(compare(probe, image)), (tag, bit)
    print("6 cases and 384 single-bit mutations of tag, payload and following word passed")

    source = (PACKET / "row.rs").read_text(encoding="utf-8")
    for name, old, new, tag in [
        ("wide", "0x10fc] == 1u32", "0x1100] == 1u64", 0x100000001),
        ("zero-word", "leaf(1, &[])", "leaf(1, &[0; 8])", 1),
    ]:
        assert source.count(old) == 1
        mutant = WORK / name
        mutant.mkdir(exist_ok=True)
        (mutant / "check.rs").write_bytes((PACKET / "check.rs").read_bytes())
        (mutant / "row.rs").write_text(source.replace(old, new), encoding="utf-8")
        print("expected mismatch", name)
        assert compare(build(mutant), fixture(tag, mixed), True) == (False, False)
    print("Both compiled corruptions detected in serialization and digest")


if __name__ == "__main__":
    main()
