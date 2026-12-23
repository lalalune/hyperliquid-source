"""Offline node #115 comparison. Run from repository root."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, unpack_from, pack
from subprocess import check_output, run
from tempfile import TemporaryDirectory

import capstone
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("node115", digest)
print("capstone", capstone.__version__, "pyelftools", elftools.__version__)
print(check_output(["rustc", "+1.95.0", "-V"]).decode().strip())
elf = ELFFile(BytesIO(data))
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
rela = elf.get_section_by_name(".rela.dyn").data()
relative = {a: b for a, t, b in iter_unpack("<QQq", rela) if t == 8}


def read(va, length):
    offset, = elf.address_offsets(va, length)
    return data[offset:offset + length]


def window(va, fde, length):
    # #115 .eh_frame PC-relative sdata4 initial_location and udata4 size.
    delta, size = unpack_from("<iI", read(fde + 8, 8))
    assert (fde + 8 + delta, size) == (va, length)
    body = read(va, size)
    code = list(decoder.disasm(body, va))
    assert sum(i.size for i in code) == size
    print(f"fde={fde:#x} [{va:#x},{va+size:#x}) {size}B", sha256(body).hexdigest())
    return body, code


def rip(body, va, field):
    return va + field + 4 + unpack_from("<i", body, field)[0]


def object_file(archive, key):
    names = check_output(["ar", "t", archive]).decode().splitlines()
    name, = [n for n in names if key in n]
    return ELFFile(BytesIO(check_output(["ar", "p", archive, name])))


def compare(obj, key, target, va):
    sec, = [s for s in obj.iter_sections()
            if s.name.startswith(".text.") and key in s.name]
    raw = sec.data()
    assert len(raw) == len(target)
    rel = obj.get_section_by_name(".rela" + sec.name)
    symbols = obj.get_section(rel["sh_link"])
    mask = set()
    fields = {}
    for r in rel.iter_relocations():
        offset, kind = r["r_offset"], r["r_info_type"]
        assert kind in (2, 4, 9) and r["r_addend"] == -4
        assert raw[offset:offset+4] == bytes(4)
        mask.update(range(offset, offset + 4))
        name = symbols.get_symbol(r["r_info_sym"]).name
        fields[offset] = (kind, name)
        dest = rip(target, va, offset)
        suffix = f" => {relative[dest]:#x}" if kind == 9 else ""
        print(f"  +{offset:#x} type={kind} -> {dest:#x}{suffix}")
    diff = [i for i in range(len(raw)) if raw[i] != target[i]]
    print(key, "object_sha256", sha256(raw).hexdigest(), "raw_diff", diff,
          "equal_unmasked", len(raw)-len(mask))
    assert set(diff) <= mask
    return raw, fields, sec.name


fill = 0x5bbba70
slot, = [a for a, dest in relative.items() if dest == fill]
assert slot == 0x64ec1b8
body, ins = window(fill, 0x13c6158, 156)
assert [(i.mnemonic, i.op_str) for i in ins if i.mnemonic.startswith("j")] == [
    ("je", "0x5bbba8a"), ("jne", "0x5bbba90"), ("je", "0x5bbbae3")]
assert rip(body, fill, 0x62) == 0x64bd788
assert read(rip(body, fill, 0x5b), 10) == b"\x07Error: \xc0\x00"
assert relative[rip(body, fill, 0x4f)] == 0x5bbbb10
display, _ = window(0x5bbbb10, 0xfd7bb0, 51)
assert rip(display, 0x5bbbb10, 12) == 0x5bbbb50
assert read(rip(display, 0x5bbbb10, 31), 2) == b"\xc0\0"
chunks, ops = window(0x273fe80, 0xd5156c, 558)
by_addr = {i.address: i for i in ops}
for location, src, line, col in [(0x64bd788, "os", 63, 13),
                                  (0x64bd830, "impls", 92, 64),
                                  (0x64bd818, "impls", 92, 79)]:
    path = f"/home/ubuntu/hl/code_Mainnet/z_vendor/rand_core-0.6.4/src/{src}.rs".encode()
    assert read(relative[location], len(path)+1) == path + b"\0"
    assert read(location+8, 16) == pack("<QII", len(path), line, col)
    print(hex(location), hex(relative[location]), src, line, col)
for branch, dest, call, loc in [(0x273ff5a, 0x2740087, 0x2740093, 0x64bd830),
                                (0x273ff66, 0x2740099, 0x27400a8, 0x64bd818)]:
    assert by_addr[branch].mnemonic == "ja" and by_addr[branch].op_str == hex(dest)
    assert by_addr[dest].mnemonic == "lea" and rip(read(dest, 7), dest, 3) == loc
    assert by_addr[call].mnemonic == "call"
    assert relative[rip(read(call, 6), call, 2)] == 0x16817e0
    print(hex(branch), "ja", hex(dest), "call", hex(call), "=> 0x16817e0")


def check_caller(raw, va, candidate):
    if rip(candidate, va, 28) != slot:
        raise ValueError("wrong GOT slot")
    linked = raw[:28] + pack("<i", slot - (va+32)) + raw[32:]
    if linked != candidate:
        raise ValueError("instruction mismatch")


with TemporaryDirectory(dir="work") as tmp:
    run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
         "-j2", "--manifest-path", packet/"Cargo.toml", "--target-dir", tmp], check=True)
    archive = Path(tmp)/"release/libprobe.a"
    rand = object_file(archive, ".rand_core-")
    probe = object_file(archive, ".probe.")
    _, fields, fill_section = compare(rand, "10fill_bytes", body, fill)
    assert len(fields) == 11 and "getrandom_inner" in fields[18][1]
    assert "rand_core..error..Error" in fields[79][1]
    _, fields, _ = compare(rand, "rand_core..error..Error$u20$as$u20$core..fmt..Display",
                        display, 0x5bbbb10)
    assert len(fields) == 3 and "write" in fields[42][1]
    for n, va, fde, size in [(20, 0x5bb8b10, 0xfd7894, 763),
                             (32, 0x5bb8e10, 0xfd78e0, 1219)]:
        target, code = window(va, fde, size)
        raw, fields, _ = compare(probe, f"draw{n}", target, va)
        assert list(fields) == [28]
        kind, symbol = fields[28]
        assert kind == 9 and "rand_core..os..OsRng" in symbol and "10fill_bytes" in symbol
        assert ".text." + symbol == fill_section
        check_caller(raw, va, target)
        assert code[-1].mnemonic == "ret" and not any(i.mnemonic.startswith("j") for i in code)
        calls = [j for j, i in enumerate(code) if i.mnemonic == "call"]
        assert len(calls) == n
        for j in calls:
            assert code[j].op_str == "r14"
            assert (code[j-1].mnemonic, code[j-1].op_str) == ("mov", "edx, 4")
            assert code[j-2].mnemonic == "lea" and code[j-2].op_str.startswith("rsi, [rsp")
        print(f"{n} calls {code[calls[0]].address:#x}..{code[calls[-1]].address:#x}",
              f"resolved_equal={size}/{size}")
        for index, reason in [(28, "wrong GOT slot"), (38, "instruction mismatch")]:
            damaged = bytearray(target)
            damaged[index] ^= 1
            try:
                check_caller(raw, va, damaged)
            except ValueError as e:
                assert str(e) == reason
                print("rejected", hex(va+index), reason)
            else:
                raise AssertionError("corruption accepted")
