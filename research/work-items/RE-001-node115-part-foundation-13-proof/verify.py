"""From repository root, Python 3, static ELF reads and source-only builds."""
from hashlib import sha256
from pathlib import Path
from struct import unpack, pack, unpack_from
from subprocess import check_output
from tempfile import TemporaryDirectory
import platform
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
node = Path("artifacts/node/115/hl-node")
digest = sha256(node.read_bytes()).hexdigest()
if not (digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
print("RE-001 #3906 node115", digest)
print(platform.system(), platform.machine(), platform.python_version(),
      "capstone", cs.__version__, "pyelftools", elftools.__version__)
rust = ["rustc", "+1.95.0"]
print(check_output(rust + ["--version"], text=True).strip())
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def read(va, size):
    stream.seek(next(elf.address_offsets(va, size)))
    data = stream.read(size)
    if not (len(data) == size):
        raise AssertionError()
    return data


def decode(start, data):
    ins = {i.address: i for i in md.disasm(data, start)}
    if not (sum(i.size for i in ins.values()) == len(data)):
        raise AssertionError()
    return ins


def body(fde, start, end, expected):
    # This CIE uses zR, encoding 0x1b (pcrel sdata4).
    length, back, offset, size = unpack("<IIiI", read(fde, 16))
    if not (12 <= length < 256 and fde + 4 - back == 0xca6ed8):
        raise AssertionError()
    if not (read(0xca6ed8, 17).hex() == "1400000000000000017a5200017810011b"):
        raise AssertionError()
    if not (fde + 8 + offset == start and start + size == end):
        raise AssertionError()
    data = read(start, size)
    if not (sha256(data).hexdigest() == expected):
        raise AssertionError()
    ins = decode(start, data)
    edges = 0
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP):
            if not (i.operands[0].type == cs.CS_OP_IMM):
                raise AssertionError()
            if not (i.operands[0].imm in ins):
                raise AssertionError()
            if i.mnemonic != "jmp":
                if not (i.address + i.size in ins):
                    raise AssertionError()
            edges += 1
    print(f"FDE {fde:#x} [{start:#x},{end:#x}) {size} bytes {len(ins)} instructions {edges} jumps", expected)
    return ins


def ref(i):
    op = i.operands[-1]
    if not (op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP):
        raise AssertionError()
    return i.address + i.size + op.mem.disp


def check_cutoff(ins):
    branch = ins[0x5a304dd]
    if not (branch.mnemonic == "ja" and branch.operands[0].imm == 0x5a30568):
        raise AssertionError()
    if not (ins[branch.address + branch.size].operands[1].imm == 3):
        raise AssertionError()
    if not (ins[0x5a3057b].operands[1].imm == 1):
        raise AssertionError()


with node.open("rb") as stream:
    elf = ELFFile(stream)
    caller = body(0xfc326c, 0x5a30130, 0x5a305da,
                  "9b2e1d41364bbe9cb2cd815e9d1b2d85cb2b5b06aefdc21bf68ef55098f74bda")
    provider = body(0xcbf1bc, 0x162a290, 0x162a42b,
                    "4e6a48de01cb915adb84718584904b4aa3546e1507b109ac85851f7e2247d0f5")
    slot = ref(caller[0x5a3047d])
    if not (slot == 0x64e0fc0 and caller[0x5a3047d].mnemonic == "call"):
        raise AssertionError()
    rela = elf.get_section_by_name(".rela.dyn")
    records = rela.data()
    if not (rela["sh_entsize"] == 24):
        raise AssertionError()
    writers = [unpack_from("<QQq", records, i) for i in range(0, len(records), 24)
               if unpack_from("<Q", records, i)[0] == slot]
    if not (writers == [(slot, 8, min(provider))]):
        raise AssertionError()
    print(f"call -> {slot:#x} R_X86_64_RELATIVE -> {min(provider):#x}")
    for ins in (provider, caller):
        for a, i in ins.items():
            if (0x5a30446 <= a < 0x5a304ed or a in (
                    0x5a303af, 0x5a303b4, 0x5a3057b, 0x5a30583, 0x5a3059e,
                    0x162a297, 0x162a2f2, 0x162a2f8, 0x162a345, 0x162a34b,
                    0x162a34f, 0x162a35c, 0x162a35f, 0x162a3ab, 0x162a3b2,
                    0x162a3bf, 0x162a3c4, 0x162a3ca, 0x162a403, 0x162a40a,
                    0x162a40d, 0x162a410, 0x162a41d)):
                print(f"{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())
    values = []
    for a in (0x5a304b3, 0x5a304c7, 0x5a304d5):
        ptr = ref(caller[a])
        raw = read(ptr, 8)
        values.append(unpack("<d", raw)[0])
        print(hex(ptr), raw.hex(), values[-1])
    scale, infinity, limit = values
    if not (values == [1e9, float("inf"), 180.]):
        raise AssertionError()
    check_cutoff(caller)
    # Change only the actual short/near condition, retaining the destination.
    damaged = bytearray(read(min(caller), 1194))
    pos = 0x5a304de - min(caller)
    if not (damaged[pos] == 0x87):
        raise AssertionError()
    damaged[pos] = 0x83
    mutant = decode(min(caller), bytes(damaged))
    if not (mutant[0x5a304dd].mnemonic == "jae"):
        raise AssertionError()
    try:
        check_cutoff(mutant)
    except AssertionError:
        print("rejected JA -> JAE at 0x5a304dd below digest check")
    else:
        raise AssertionError("corrupt cutoff accepted")

# Independent oracle uses the original Unix readings, bypassing packed dates.
cases = []
for base in (0, 951782400, 1609459200, 4107542400, 8000000000000):
    for elapsed in (0, 1, 179, 180, 181, 86400):
        for n in (0, 1, 123456789, 999999999):
            for r in (0, 1, 999999999):
                cases.append((base + elapsed, n, base, r))
                cases.append((base, r, base + elapsed, n))
cases += [(1000000000, 123456789, 0, 0), (8000000000000, 123456789, 0, 0)]
# Cross midnight into leap day, March 1, a new year and non-leap March 2100.
for midnight in (951782400, 951868800, 1609459200, 4107542400):
    for n in (0, 1, 2):
        cases.append((midnight, n, midnight - 180, 1))
        cases.append((midnight - 180, 1, midnight, n))
cases = sorted(set(cases))
inputs = "".join("%d %d %d %d\n" % case for case in cases)
with TemporaryDirectory(dir="work") as tmp:
    out = Path(tmp)
    flags = rust + ["--edition=2024", "-O", "-C", "overflow-checks=yes", "-L", tmp]
    for name, src in [
        ("node115_time_producer", "src/node115-time-producer/src/lib.rs"),
        ("node115_packed_date_difference", "src/node115-packed-date-difference/src/lib.rs"),
        ("heartbeat_clock", "src/node115-time-producer/heartbeat_clock.rs"),
    ]:
        print(name, sha256(Path(src).read_bytes()).hexdigest())
        lib = out / f"lib{name}.rlib"
        check_output(flags + ["--crate-name", name, "--crate-type=rlib", src, "-o", lib])
        flags += ["--extern", f"{name}={lib}"]
    exe = out / "probe"
    check_output(flags + [packet / "probe.rs", "-o", exe])
    rows = check_output([exe], input=inputs, text=True).splitlines()

inclusive = rounded = 0
for case, actual in zip(cases, rows, strict=True):
    s, n, t, r = case
    diff = (s - t) * int(scale) + n - r
    whole, rem = divmod(max(diff, 0), int(scale))
    age = float(whole) + rem / scale
    bits = unpack("<Q", pack("<d", age))[0]
    tag = 1 if age > limit else 3
    if not (actual == f"{bits} {tag}"):
        raise AssertionError((case, actual, bits, tag))
    inclusive += age == limit
    rounded += float(max(diff, 0)) / scale != age
    if case in [(180, 0, 0, 1), (180, 0, 0, 0), (180, 1, 0, 0),
                (1000000000, 123456789, 0, 0)]:
        print(case, age, actual)
if not (inclusive and rounded):
    raise AssertionError()
print(len(rows), "age bits + tags matched; 5 invalid-date precedence checks passed")
print("differing predictions: >= cutoff", inclusive, "single total-nanos conversion", rounded)
