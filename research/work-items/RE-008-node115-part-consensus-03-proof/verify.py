#!/usr/bin/env python3
"""RE-008 #3926. Run from the repository root. Static target, authored Rust only."""
import ast
import hashlib
import io
import pathlib
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

P = pathlib.Path(__file__).resolve().parent
SRC = pathlib.Path("src/node115-rpc-flat-materializer")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = 0x50f95f0


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def uleb(stream):
    n = 0
    for shift in range(0, 64, 7):
        byte = stream.read(1)[0]
        n |= (byte & 127) << shift
        if byte < 128:
            return n
    raise ValueError("ULEB overflow")


def sites(data):
    stream = io.BytesIO(data)
    require(stream.read(4) == bytes.fromhex("ff9b1d01"), "LSDA encoding")
    size = uleb(stream)
    end = stream.tell() + size
    result = []
    while stream.tell() < end:
        start, length, pad, action = [uleb(stream) for _ in range(4)]
        result.append((BASE + start, BASE + start + length, BASE + pad if pad else 0, action))
    require(stream.tell() == end, "call site table extent")
    require(result == [(BASE, 0x50f9686, 0, 0),
                       (0x50f9686, 0x50f968c, 0x50f96cb, 0),
                       (0x50f968c, 0x50f9712, 0, 0),
                       (0x50f9712, 0x50f9718, 0x50f971a, 1)], "landing pads")
    return result


def decode(data):
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    ins = {i.address: i for i in cs.disasm(data, BASE)}
    require(sum(i.size for i in ins.values()) == 304, "decode")
    for i in ins.values():
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].imm in ins, "branch boundary")
    require(ins[0x50f9628].operands[0].imm == 0x5b9cab0, "collector")
    for va, slot in [(0x50f9659, 0x64e4cb8), (0x50f96b6, 0x64df4a0),
                     (0x50f96e8, 0x64df4a0), (0x50f971a, 0x64df4c0)]:
        i = ins[va]
        require(i.address + i.size + i.disp == slot, "slot")
    listing = "".join(f"{i.address:x} {i.bytes.hex():<28} {i.mnemonic} {i.op_str}\n".rstrip()
                      + "\n" for i in ins.values())
    require(listing == (P / "body.asm").read_text(), "disassembly")
    reachable = set()
    pending = [BASE, 0x50f96cb, 0x50f971a]
    while pending:
        va = pending.pop()
        if va in reachable:
            continue
        reachable.add(va)
        i = ins[va]
        if i.group(capstone.CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret") and va not in (0x50f96f1, 0x50f971a):
            pending.append(va + i.size)
    require(ins.keys() - reachable == {0x50f9662, 0x50f96ff}, "CFG coverage")
    return ins


def static():
    with open("artifacts/node/115/hl-node", "rb") as f:
        require(hashlib.file_digest(f, "sha256").hexdigest() == SHA, "target")
        e = ELFFile(f)
        frame = e.get_section_by_name(".eh_frame")
        cfi = CallFrameInfo(io.BytesIO(frame.data()), frame.data_size, frame["sh_addr"],
                            e.get_dwarf_info().structs, for_eh_frame=True)
        entry = cfi._parse_entry_at(0x131d924 - frame["sh_addr"])
        require((entry["initial_location"], entry["address_range"], entry.lsda_pointer)
                == (BASE, 304, 0x38dd34), "FDE")

        def read(name, addr, size):
            sec = e.get_section_by_name(name)
            pos = addr - sec["sh_addr"]
            require(0 <= pos <= sec.data_size - size, name)
            f.seek(sec["sh_offset"] + pos)
            return f.read(size)

        relocs = {addr: target for addr, kind, target in
                  struct.iter_unpack("<QQq", e.get_section_by_name(".rela.dyn").data())
                  if kind == 8 and addr in (0x64e4cb8, 0x64df4a0)}
        require(relocs == {0x64e4cb8: 0x5a8e7c0, 0x64df4a0: 0x635de30}, "relative slots")
        for addr, target in sorted(relocs.items()):
            print(f"R_X86_64_RELATIVE {addr:x} -> {target:x}")
        data = read(".text", BASE, 304)
        lsda = read(".gcc_except_table", entry.lsda_pointer, 36)
        ins = decode(data)
        print("RE-008 #3926", SHA, "FDE 0x131d924 304 bytes", len(ins), "instructions")
        print("LSDA 0x38dd34", lsda.hex())
        for lo, hi, pad, action in sites(lsda):
            print(f"{lo:x}..{hi:x} pad={pad:x} action={action}")
        # Change the first landing pad from +0xdb to +0xdc, retaining valid ULEB.
        for check, original, index, mask, reason in [
            (sites, lsda, 13, 7, "landing pads"),
            (decode, data, 0x50f96f9 - BASE, 0x18, "disassembly"),
        ]:
            corrupt = bytearray(original)
            corrupt[index] ^= mask
            try:
                check(bytes(corrupt))
            except ValueError as err:
                require(str(err) == reason, "unexpected failure")
                print(f"rejected {reason} +{index:#x} {original[index]:02x}->{corrupt[index]:02x}")
            else:
                raise ValueError("corruption accepted")


def rust():
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    with tempfile.TemporaryDirectory(dir="work") as out:
        for name, source, deps in [
            ("node115_rpc_flat_materializer", "lib.rs", []),
            ("flat_owned", "owned.rs", ["--extern", "node115_rpc_flat_materializer=" +
                                        out + "/libnode115_rpc_flat_materializer.rlib"]),
        ]:
            subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--crate-type=rlib",
                            "--crate-name", name, "--out-dir", out, *deps,
                            SRC / "src" / source], check=True)
            print("built rlib", name)
        for profile in [[], ["--release"]]:
            cmd = ["cargo", "+1.95.0", "test", "--offline", "--locked", "-j2",
                   "--manifest-path", str(SRC / "Cargo.toml"), *profile,
                   "--tests", "--", "--nocapture", "--test-threads=1"]
            print(" ".join(cmd[:3] + ["--target-dir", "work/<temp>"] + cmd[3:]))
            run = subprocess.run(cmd[:3] + ["--target-dir", out] + cmd[3:],
                                 stdout=subprocess.PIPE, text=True, check=True)
            traces = {}
            for line in run.stdout.splitlines():
                if line.startswith("test result:"):
                    print(line)
                if "release " in line:
                    length, at, values = line.split("release ", 1)[1].split(" ", 2)
                    traces[int(length), int(at)] = ast.literal_eval(values)
            expected = {}
            for n in (1, 2, 4, 5, 9):
                expected[n, n] = list(range(n))
                for j in range(n):
                    # At call r12, r15 started at 1-n and advanced once per prior slot.
                    remaining = -(1 - n + j)
                    expected[n, j] = list(range(j + 1)) + [j + 1 + k for k in range(remaining)]
            require(traces == expected, "release traces")
            print(len(traces), "release traces matched; n=5 fail=2", traces[5, 2])


if __name__ == "__main__":
    print(sys.version.split()[0], "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    static()
    rust()
