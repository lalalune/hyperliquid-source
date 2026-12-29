"""RE-010 #3920. Offline source build, static ELF comparison."""
import hashlib
import re
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import capstone

if not __debug__:
    raise SystemExit("assertions required")
root = Path("work") / sys.argv[1]
assert root.parent == Path("work") and root.name.startswith("resume-")
base = Path("research/work-items/RE-002-node115-collections-monomorph-census/harness")
src = Path("src/node115-hip3-disabled-record/comparison")
sha = lambda data: hashlib.sha256(data).hexdigest()
elf = Path("artifacts/node/115/hl-node")
data = elf.read_bytes()
assert sha(data) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def run(*cmd):
    return subprocess.check_output(cmd, text=True)


def build():
    for f in ["Cargo.toml", "Cargo.lock", "lib_coll/Cargo.toml", "bin_coll/Cargo.toml"]:
        (root/f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(base/f, root/f)
    for part in ["lib_coll", "bin_coll"]:
        (root/part/"src").mkdir(exist_ok=True)
    with (root/"Cargo.toml").open("a") as manifest:
        manifest.write("\n[profile.release.package.hl_w12_coll_lib]\ncodegen-units = 16\n")
    helper = (src/"resume.rs").read_text(encoding="utf-8").split("static LAZY_308")[0]
    (root/"lib_coll/src/lib.rs").write_text(helper, encoding="utf-8")
    shutil.copy(src/"resume_remove.rs", root/"bin_coll/src/main.rs")
    for f in sorted(root.glob("*/src/*.rs")) + [root/"Cargo.lock"]:
        print(f.name, sha(f.read_bytes()))
    cmd = "cargo +1.95.0 rustc --offline --locked --release -p hl_w12_coll_bin -- -C save-temps".split()
    subprocess.run(cmd, cwd=root, check=True)
    subprocess.run([root/"target/release/hl_w12_coll_bin"], check=True)
    print("4096 hits, 4096 repeat misses, empty set passed")


def body(a):
    end = fdes[a]
    raw = data[a-4096:end-4096]
    ins = list(md.disasm(raw, a))
    assert ins[-1].address + ins[-1].size == end
    print("FDE", hex(a), hex(end), sha(raw))
    return raw, ins


def section(token):
    found = []
    for obj in (root/"target/release/deps").glob("*coll_lib-*.o"):
        for line in run("objdump", "-h", obj).splitlines():
            if token in line and ".text." in line:
                fields = line.split()
                name = fields[1]
                size, off = int(fields[2], 16), int(fields[5], 16)
                raw = obj.read_bytes()[off:off+size]
                block = run("objdump", "-r", obj).split(f"RELOCATION RECORDS FOR [{name}]:")[1].split("\n\n")[0]
                rel = []
                for row in block.splitlines()[2:]:
                    offset, kind, symbol = row.split()
                    assert symbol.endswith("-0x0000000000000004")
                    rel.append((int(offset, 16), kind, symbol.split("-0x")[0]))
                found.append((name[6:], raw, rel))
    result, = found
    return result


def compare(a, candidate, destinations):
    name, raw, rel = candidate
    want, ins = body(a)
    assert len(raw) == len(want)
    print(name, "raw", sha(raw), raw.hex())
    placed = bytearray(raw)
    for (off, kind, symbol), dest in zip(rel, destinations, strict=True):
        assert kind in ("R_X86_64_PLT32", "R_X86_64_GOTPCREL", "R_X86_64_PC32")
        assert raw[off:off+4] == bytes(4)
        op, = [i for i in ins if i.address+i.size == a+off+4]
        print(hex(op.address), op.bytes.hex(), op.mnemonic, op.op_str, kind, symbol, hex(dest))
        struct.pack_into("<i", placed, off, dest-a-off-4)
    assert placed == want
    for off, _, _ in rel:
        bad = placed.copy()
        bad[off] ^= 1
        assert bad != want
    print("before", sum(x == y for x,y in zip(raw,want)), "after", len(raw),
          "rejected", len(rel), "placed", placed.hex())


print("node115", sha(data), sys.version.split()[0], capstone.__version__)
print(run("rustc", "+1.95.0", "-V").strip(), run("objdump", "-v").splitlines()[0])
frames = run("readelf", "-wf", elf)
fdes = {int(a, 16): int(b, 16) for a, b in re.findall(r"FDE .*pc=(\w+)\.\.(\w+)", frames)}
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True

if __name__ == "__main__":
    build()
    remove = section("6remove17h")
    track = section("18remove_kv_tracking17h")
    leaf = section("remove_leaf_kv17h")
    assert remove[2][0] == (153, "R_X86_64_PLT32", track[0])
    assert track[2] == [(o, "R_X86_64_PLT32", ".text."+leaf[0]) for o in (211, 376)]
    for callers, a, t, l, loc, msg, err in [
        ([0x2bee530], 0x243fb20, 0x1d5e4a0, 0x1d4c230, 0x64376d0, 0x5cd788, 0x641fb30),
        ([0x54c9810, 0x54c9950], 0x51d6a30, 0x4d2fe70, 0x4d1ba20, 0x64a36d0, 0x913418, 0x649a528),
    ]:
        for c in callers:
            raw, ins = body(c)
            call, = [i for i in ins if i.address == c+129]
            assert len(raw) == 308 and call.mnemonic == "call" and call.operands[0].imm == a
            print(hex(call.address), call.bytes.hex(), "call", hex(a))
        compare(a, remove, [t, 0x64df4a0, loc, 0x64df830, msg, err, 0x64df730])
        compare(t, track, [l, l])
        assert len(body(l)[0]) == len(leaf[1]) == 1539
