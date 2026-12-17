"""Static #115 RecentOiBucketGuard placement. Run from the repository root."""
import io
import json
import struct
import subprocess
from hashlib import sha256
from pathlib import Path

import capstone as cs
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.dwarf.structs import DWARFStructs
from elftools.elf.elffile import ELFFile

START = 0x2C7DEA0
SIZE = 521
TARGET = Path("artifacts/node/115/hl-node")
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
HERE = Path(__file__).resolve().parent
BUILD = Path("work/d03/build")
HARNESS = "src/dex-registry/identity/recent_oi_guard/Cargo.toml"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
# Established foundation windows, selected by symbol role before comparison.
HELPERS = {"write_uint": 0x25E9F10, "do_reserve_and_handle": 0x231E050}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def body(elf, va, length):
    section = elf.get_section_by_name(".text")
    off = va - section["sh_addr"]
    require(0 <= off <= section["sh_size"] - length, "outside .text")
    elf.stream.seek(section["sh_offset"] + off)
    return elf.stream.read(length)


def decode(data, va):
    ins = {i.address: i for i in MD.disasm(data, va)}
    require(sum(i.size for i in ins.values()) == len(data), "undecoded tail")
    return ins


def cfg(ins):
    pending, seen = [START], set()
    while pending:
        addr = pending.pop()
        if addr in seen:
            continue
        require(addr in ins, "branch outside body or into instruction")
        seen.add(addr)
        i = ins[addr]
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM, "indirect jump")
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("ret", "jmp"):
            pending.append(addr + i.size)
    require(seen == set(ins), "unreachable bytes")
    print("reachable instructions", len(seen))


def place(raw, base, names):
    result = bytearray(raw)
    roles = []
    for i in decode(raw, base).values():
        if not i.group(cs.CS_GRP_CALL):
            continue
        require(i.bytes[0] == 0xe8 and i.size == 5, "unexpected call encoding")
        symbol = names.get(i.operands[0].imm, "")
        role, = [key for key in HELPERS if key in symbol]
        roles.append(role)
        off = i.address - base
        struct.pack_into("<i", result, off + 1, HELPERS[role] - (START + off + 5))
        print(f"+{off:#05x} {role} -> {HELPERS[role]:#x}")
    require(roles == ["write_uint"] * 2 + ["do_reserve_and_handle"] * 5, "call roles")
    return bytes(result)


def compare(candidate, reference):
    require(len(candidate) == len(reference) == SIZE, "extent")
    if candidate != reference:
        off = next(i for i, pair in enumerate(zip(candidate, reference)) if pair[0] != pair[1])
        raise ValueError(f"mismatch at +{off:#x}")


def verify(target, built):
    syms = list(built.get_section_by_name(".symtab").iter_symbols())
    sym, = [s for s in syms if "guard115" in s.name and "Guard" in s.name
            and "serialize" in s.name and s["st_size"] == SIZE]
    base = sym["st_value"]
    raw = body(built, base, SIZE)
    names = {s["st_value"]: s.name for s in syms if s["st_info"]["type"] == "STT_FUNC"}
    placed = place(raw, base, names)
    redirected = bytearray(raw)
    redirected[0x9f] ^= 1
    try:
        place(redirected, base, names)
    except ValueError:
        print("rejected unresolved first call before placement")
    else:
        raise ValueError("accepted invalid compiler call")

    eh = target.get_section_by_name(".eh_frame")
    frames = CallFrameInfo(io.BytesIO(eh.data()), eh["sh_size"], eh["sh_addr"],
                           DWARFStructs(True, 32, 8), True)
    for record, va, length in [(0xD87CF4, START, SIZE), (0xD841C4, 0x2BC2700, 1844)]:
        fde = frames._parse_entry_at(record - eh["sh_addr"])
        require((fde["initial_location"], fde["address_range"]) == (va, length), "FDE")
        print(f"FDE {record:#x} [{va:#x},{va+length:#x})")
    windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
    for role, va in HELPERS.items():
        w, = [w for w in windows if w["start"] == va and role in w["label"]]
        require(w["raw_equal"] and sha256(body(target, va, w["bytes"])).hexdigest()
                == w["target_body_sha256"], "helper witness")
        print("witness", w["id"])
    caller = decode(body(target, 0x2BC2700, 1844), 0x2BC2700)
    call = caller[0x2BC2864]
    require(call.mnemonic == "call" and call.operands[0].imm == START, "caller")
    ref = body(target, START, SIZE)
    ins = decode(ref, START)
    cfg(ins)
    for i in [caller[0x2BC2806], call, *ins.values()]:
        if i.address in (0x2BC2806, 0x2C7DEE1, 0x2C7DFA5) or i.mnemonic in ("call", "movabs"):
            print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
    compare(placed, ref)
    print("raw equal", sum(a == b for a, b in zip(raw, ref)), "of", SIZE)
    print("raw differences", [i for i in range(SIZE) if raw[i] != ref[i]])
    print("placed equal", SIZE, sha256(placed).hexdigest())
    for off in (0x44, 0x9f):
        bad = bytearray(placed)
        bad[off] ^= 1
        try:
            compare(bad, ref)
        except ValueError as exc:
            print("rejected", exc)
        else:
            raise ValueError("accepted mutation")
    require(placed == bytes.fromhex((HERE / "placed.hex").read_text()), "saved placement")


if __name__ == "__main__":
    require(sha256(TARGET.read_bytes()).hexdigest() == DIGEST, "wrong artifact")
    print(DIGEST, "capstone", cs.__version__, "pyelftools", elftools.__version__, flush=True)
    subprocess.run(["rustc", "+1.95.0", "-V"], check=True)
    for action in ("build", "test"):
        subprocess.run(["cargo", "+1.95.0", action, "--release", "--offline", "--locked",
                        "-j2", "--manifest-path", HARNESS, "--target-dir", BUILD], check=True)
    with TARGET.open("rb") as target, (BUILD / "release/guard115").open("rb") as built:
        verify(ELFFile(target), ELFFile(built))
