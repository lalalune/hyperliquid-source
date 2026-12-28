# SPDX-License-Identifier: MIT
"""Run from repository root. Only the independent Rust test binary executes."""
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import struct

import capstone as cs

packet = Path(__file__).resolve().parent
sys.path.insert(0, str(packet.parent / "RE-007-i3916-dex-registry-book-refresh"))
import verify as elf  # reuse the registered wrapper's ELF reader and flags

assert __debug__
src = Path("src/node115-dex-registry-book-refresh")
scratch = Path("work/new23-130").resolve()
crate = scratch / src
env = dict(os.environ, CARGO_BUILD_JOBS="2", CARGO_TARGET_DIR=str(scratch / "target"),
           RUSTFLAGS=" ".join(elf.MAIN_FLAGS))
target = elf.Target()
print(elf.TARGET_SHA256, cs.__version__)
version = sp.check_output([*elf.RUSTC, "--version"], text=True).strip()
assert version == elf.RUSTC_VERSION
print(version)


def build():
    sp.run([*elf.CARGO, "--manifest-path", str(crate / "Cargo.toml")], env=env, check=True)
    funcs = {}
    for obj in sorted((scratch / "target/release/deps").glob("recon*.rcgu.o")):
        blob = obj.read_bytes()
        if blob.startswith(b"\x7fELF"):
            funcs.update(elf.functions(blob))
    [(name, _)] = [(n, b) for n, b in funcs.items() if n.endswith("5State7refresh")]
    chain = []
    for marker in ("5State7refresh", "21spec_from_iter_nested", "4fold", "16binary_search_by"):
        assert marker in name
        body, rows = funcs[name]
        chain.append((body, rows))
        if len(chain) < 4:
            name = next(r["symbol"] for r in rows if r["kind"] == 4)
    return chain


crate.mkdir(parents=True, exist_ok=True)
for dep in set(re.findall(r'path = "../([^/]+)/', (src / "Cargo.toml").read_text(encoding="utf-8"))):
    link = crate.parent / dep
    if not link.exists():
        link.symlink_to((src.parent / dep).resolve(), target_is_directory=True)
for f in ("Cargo.toml", "Cargo.lock", "b/Cargo.toml", "b/src/main.rs", "b/src/refresh.rs"):
    (crate / f).parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(src / f, crate / f)
before = build()
print("indexed lengths", *(len(body) for body, _ in before))
sp.run(["patch", "-s", "-p1", "-i", str((src / "checked-lookup.patch").resolve())], cwd=scratch, check=True)
after = build()
print("checked lengths", *(len(body) for body, _ in after))
assert [len(x) for x, _ in before] == [450, 259, 551, 289]
assert [len(x) for x, _ in after] == [450, 259, 518, 289]
shutil.copyfile(src / "lookup_tests.rs", crate / "b/src/lookup_tests.rs")
tests = scratch / "lookup-tests"
sp.run([*elf.RUSTC, "--edition=2021", "--test", "-O", "-C", "overflow-checks=yes",
        str(crate / "b/src/lookup_tests.rs"), "-o", str(tests)], check=True)
result = sp.check_output([tests, "--test-threads=1"], text=True)
assert "2 passed" in result
print(*[line for line in result.splitlines() if line.endswith(" ... ok")], sep="\n")

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
addresses = [0x274f9d0, 0x3d6f260, 0x37bfc90, 0x45547e0]


def decode(start):
    size = target.fde_extent(start)
    instructions = list(md.disasm(target.read(start, size), start))
    assert sum(i.size for i in instructions) == size
    return {i.address: i for i in instructions}


def compare(native, body, rows):
    assert len(native) == len(body), "extent"
    fields = set()
    for r in rows:
        assert r["kind"] in (2, 4, 9) and r["addend"] == -4
        fields.update(range(r["offset"], r["offset"] + 4))
    assert len(fields) == 4 * len(rows) and all(i < len(body) for i in fields)
    diff = {i for i, (a, b) in enumerate(zip(native, body)) if a != b}
    assert not diff - fields, "non-relocation"
    return len(diff)


def reject(native, body, rows, reason):
    try:
        compare(native, body, rows)
    except AssertionError as exc:
        assert str(exc) == reason
    else:
        raise ValueError("accepted bad input")
    print("rejected", reason)


caller = decode(0x2bf2ed0)
assert [i.address for i in caller.values() if i.mnemonic == "call" and
        i.op_str == hex(addresses[0])] == [0x2bf3401]
print("0x2bf3401 call", caller[0x2bf3401].op_str)
total = 0
for index, (va, (body, rows)) in enumerate(zip(addresses, after)):
    instructions = decode(va)
    native = target.read(va, target.fde_extent(va))
    if index != 2:
        assert before[index][0] == body
    else:
        old, old_rows = before[index]
        print("indexed fold raw unequal aligned prefix", sum(a != b for a, b in zip(old, native)),
              "extra", len(old) - len(native), "relocations", len(old_rows))
        print("indexed object", old.hex())
        for row in old_rows:
            sym = elf.plain_name(row["symbol"])
            print("indexed", hex(row["offset"]), row["kind"], row["addend"],
                  "local" if sym.startswith("anon.") else sym)
    diff = compare(native, body, rows)
    total += diff
    print(hex(va), len(body), "raw_diff", diff, "outside", 0, "instructions", len(instructions))
    print("object", body.hex())
    for r in rows:
        off = r["offset"]
        site = va + off
        dest = site + 4 + int.from_bytes(native[off:off+4], "little", signed=True)
        symbol = elf.plain_name(r["symbol"])
        if symbol.startswith("anon."):
            symbol = "local.Location"
        ptr = target.pointer(dest) if r["kind"] == 9 else None
        print(hex(off), r["kind"], r["addend"], symbol, "=>", hex(dest), hex(ptr) if ptr else "-")
        if r["kind"] == 2 and index == 2:
            length, line, col = struct.unpack("<QII", target.load(dest + 8, 16))
            path = target.load(target.pointer(dest), length)
            assert (path, line, col) == (b"l1/src/asset/pdi.rs", 32, 14)
            data, refs = r["data"]
            size, l, c = struct.unpack_from("<QII", bytes.fromhex(data), 8)
            file = bytes.fromhex(refs[0][1][0])[:size]
            assert file.endswith(b"src/refresh.rs") and file != path
            print("Location mismatch", file.decode(), l, c, "vs", path.decode(), line, col)
        if r["kind"] == 2 and index == 0:
            assert bytes.fromhex(r["data"][0]) == target.load(dest, 16)
    if index < 3:
        edge = next(r for r in rows if r["kind"] == 4)
        call = instructions[va + edge["offset"] - 1]
        assert call.mnemonic == "call" and call.operands[0].imm == addresses[index + 1]
        print(hex(call.address), call.mnemonic, call.op_str)
    if index == 2:
        reject(native, body[:-1], rows, "extent")
        reject(native, body, rows[1:], "non-relocation")
        for addr in (0x37bfd0c, 0x37bfd15, 0x37bfddd, 0x37bfddf, 0x37bfde1,
                     0x37bfde6, 0x37bfdf0, 0x37bfce6, 0x37bfcee):
            ins = instructions[addr]
            print(hex(addr), ins.mnemonic, ins.op_str)
        for addr, op, to in [(0x37bfdf0, "jae", 0x37bfce6), (0x37bfddf, "jne", 0x37bfe37),
                             (0x37bfd0c, "jo", 0x37bfe58), (0x37bfd15, "jb", 0x37bfe67)]:
            branch = instructions[addr]
            assert branch.mnemonic == op and branch.operands[0].imm == to and to in instructions
assert sum(len(rows) for _, rows in after) == 19 and total == 73
print("1516 bytes, 73 raw differences, 0 outside 19 ELF fields")
