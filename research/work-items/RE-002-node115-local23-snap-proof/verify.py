"""RE-002 #3929. Read the ELF as data. Build and run only the independent reader."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
with open("artifacts/node/115/hl-node", "rb") as stream:
    assert sha256(stream.read()).hexdigest() == digest
    elf = ELFFile(stream)
    assert elf["e_machine"] == "EM_X86_64"
    regions = [(s["sh_addr"], s.data()) for s in
               (elf.get_section_by_name(n) for n in (".text", ".rodata"))]
print("node115", digest)


def read(va, n):
    for start, buf in regions:
        if start <= va and va + n <= start + len(buf):
            return buf[va-start:va-start+n]
    raise ValueError(hex(va))


def compare(start, size, packet, name, offset, expected):
    with (Path("research/work-items/RE-002-node115-" + packet) / name).open("rb") as f:
        f.seek(offset)
        source = f.read(size)
    target = read(start, size)
    assert sha256(target).hexdigest() == expected == sha256(source).hexdigest()
    assert source == target
    print(hex(start), "raw equal", size, "both sha256", expected)


compare(0x616c010, 4113, "rocksdb-snappy-source-link", "linked-code.bin", 3776184,
        "a066a0c8867a59ca64da3b4a96c0d16b8b62ed6cf21e88d3e0706410d12caf4b")
compare(0x620b5a0, 187, "vendor-census", "bodies.bin", 4066836,
        "a43c28fa90472f708f861a11eaf33f1908e8e363442b167a13ed882853a54c55")


def relative(va, prefix):
    assert read(va, len(prefix)) == prefix
    field = va + len(prefix)
    return field + 4 + unpack_from("<i", read(field, 4))[0]


def dispatch(base, cell):
    dest = base + unpack_from("<i", cell)[0]
    if dest != 0x616c3e8:
        raise ValueError(hex(dest))
    return dest


for lea in (0x616c0b3, 0x616c0d8):
    base = relative(lea, bytes.fromhex("488d0d"))
    entries = unpack_from("<65i", read(base, 65 * 4))
    assert [i for i, delta in enumerate(entries) if base + delta == 0x616c3e8] == [1]
    cell = read(base + 4, 4)
    print(hex(lea), "table", hex(base), "code=1", cell.hex(), "->", hex(dispatch(base, cell)))
    try:
        dispatch(base, bytes([cell[0] ^ 1]) + cell[1:])
    except ValueError as error:
        print("reject changed cell ->", error)
    else:
        raise AssertionError("changed dispatch accepted")

assert relative(0x616c412, b"\xe8") == 0x620b5a0
assert relative(0x616c419, b"\x0f\x85") == 0x616ca40
assert relative(0x616c42d, b"\x0f\x85") == 0x616cf99
assert relative(0x616cf9d, b"\x0f\x85") == 0x616c33b
msg = relative(0x616c38d, bytes.fromhex("488d05"))
length = unpack_from("<I", read(0x616c382, 4))[0]
assert read(msg, length) == b"Corrupted compressed block contents"
assert relative(0x616c39b, b"\xe8") == 0x61cf670
print("0x616c412 -> 0x620b5a0 false/code=1 -> 0x616c33b", hex(msg), read(msg, length).decode())

# Static transcription of the pinned unrolled decoder, not ELF execution.
def length_model(data, bound):
    result = 0
    for i, byte in enumerate(data[:5]):
        if i == 4 and byte > bound:
            return "err"
        result |= (byte & 127) << (7*i)
        if byte < 128:
            return str(result)
    return "err"


# All five end checks converge on the no-store false exit.
for va in (0x620b5b1, 0x620b5ce):
    assert relative(va, bytes.fromhex("0f83")) == 0x620b658
for va in (0x620b5f4, 0x620b616, 0x620b638):
    assert read(va, 2) == bytes([0x73, 0x620b658 - va - 2])
assert read(0x620b658, 3) == bytes.fromhex("31c0c3")
assert read(0x620b64a, 11) == bytes.fromhex("89f0488907b801000000c3")
guard = read(0x620b640, 5)
assert guard[:2] == b"\x83\xfa" and guard[3:] == b"\x77\x15"
bound = guard[2]
prefix = b"\xff" * 4
for limit, count in ((bound, 16), (bound ^ 1, 15)):
    accepted = [i for i in range(256) if length_model(prefix + bytes([i]), limit) != "err"]
    assert accepted == list(range(count))
    print("fifth byte cmp", limit, "accepted", count, "/256", "control" if limit != bound else "target model")

cases = [
    ("", "err", "0 invalid"),
    ("80", "err", "err invalid"),
    ("00", "0", "0 zero"),
    ("01 00 41", "1", "1 A"),
    ("81 80 80 80 00 00 41", "1", "1 A"),
    ("81 80 80 80 80 00 00 41", "err", "1 A"),
    ("ff ff ff ff 0f", "4294967295", "4294967295 limit"),
    ("80 80 80 80 10", "err", "err invalid"),
]
with TemporaryDirectory(dir="work") as temp:
    out = Path(temp).resolve()
    run(["cargo", "+1.95.0", "build", "--quiet", "--config", "profile.dev.debug=0", "--offline", "--frozen", "-j1",
         "--target-dir", out, "--manifest-path", "src/node115-db/Cargo.toml"], check=True)
    deps = out / "debug/deps"
    snap, = deps.glob("libsnap-*.rlib")
    run(["rustc", "+1.95.0", "--edition=2024", Path(__file__).with_name("probe.rs"),
         "-L", f"dependency={deps}", "--extern", f"snap={snap}", "--extern",
         f"node115_db={deps.parent}/libnode115_db.rlib", "-o", out / "probe"], check=True)
    results = run([out / "probe"], input="".join(x+"\n" for x, _, _ in cases),
                  text=True, capture_output=True, check=True).stdout.splitlines()
assert len(results) == len(cases)
print("payload | native-length-model | snap-length reader(limit=1)")
for (data, expected, rust), actual in zip(cases, results):
    native = length_model(bytes.fromhex(data), bound)
    assert native == expected and actual == rust, (data, native, actual)
    print(data or "empty", "|", native, "|", actual)
