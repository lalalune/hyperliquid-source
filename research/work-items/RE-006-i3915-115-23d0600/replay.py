"""RE-006 #3915. Object-only spot cancellation experiment."""
import hashlib
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
P = Path("research/work-items/RE-006-i3915-unlinks")
V = Path("src/node115-risk-spot-hold-release/vendor")
LIBS = [V / "equivalent-1.0.2",
        Path("src/node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2"),
        V / "indexmap-2.10.0"]
MAP = Path("src/node115-base/src/l1_map.rs")
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x23d0600
CALLS = {0x2db8ce0: "entry", 0x2423360: "or_default",
         0x26dbf50: "insert_entry", 0x24b9f40: "insert_mut"}
SITES = [0x23d14a4, 0x23d14ac, 0x23d207a, 0x23d2183, 0x23d2258]
EXPECTED = ["entry", "or_default", "entry", "insert_entry", "insert_mut"]
RUST = ["rustup", "run", "1.95.0", "rustc"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def decode(data, start=0):
    ins = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(data, start))
    assert sum(i.size for i in ins) == len(data)
    print("bytes sha256 instructions calls", len(data), sha(data), len(ins),
          sum(i.mnemonic == "call" for i in ins))
    return ins


def native():
    with open("artifacts/node/115/hl-node", "rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == NODE
        print("RE-006 #3915 node115", NODE)
        f.seek(0x1107718)
        size, cie, delta, length = struct.unpack("<IIiI", f.read(16))
        assert (size, 0x110771c - cie, 0x1107720 + delta, length) == (
            80, 0x103d604, START, 8586)
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        assert text["sh_addr"] - text["sh_offset"] == 4096
        f.seek(0x23ce383 - 4096)
        assert f.read(1) == b"\xe8" and 0x23ce388 + struct.unpack("<i", f.read(4))[0] == START
        f.seek(START - 4096)
        data = f.read(length)
    assert sha(data) == "474b529d63960b7e1a07a68047b2451b51582989ca4731dbbc2ac520ccfacca3"
    ins = decode(data, START)
    calls = [(i.address, CALLS[int(i.op_str, 16)]) for i in ins
             if i.mnemonic == "call" and i.op_str.startswith("0x")
             and int(i.op_str, 16) in CALLS]
    assert calls == list(zip(SITES, EXPECTED))
    return ins, calls


def build(w, src, name, *args):
    subprocess.run([*RUST, "--target", "x86_64-unknown-linux-gnu", "-O",
                    "-Coverflow-checks=yes", "-Crelocation-model=pie", "-Awarnings",
                    "--crate-name", name, src, "--out-dir", w, *args], check=True)


def deps(w):
    for path in LIBS:
        name = path.name.split("-")[0]
        src = path / "src"
        extra = []
        if name == "indexmap":
            src = shutil.copytree(src, w / name)
            core = src / "map/core.rs"
            code = core.read_text(encoding="utf-8")
            for key in ("get_index_of<", "swap_remove_full<", "pop("):
                needle = "pub(crate) fn " + key
                assert code.count(needle) == 1
                code = code.replace(needle, "#[inline(never)] " + needle)
            core.write_text(code, encoding="utf-8")
            extra = ["--cfg", 'feature="std"', "-L", f"dependency={w}",
                     "--extern", f"hashbrown={w}/libhashbrown.rlib",
                     "--extern", f"equivalent={w}/libequivalent.rlib"]
        build(w, src / "lib.rs", name, "--edition=2021", "--crate-type=rlib",
              "-Ccodegen-units=1", *extra)
    peer = (P / "peer.rs").read_text(encoding="utf-8")
    (w / "peer.rs").write_text(peer.replace("../../../src/node115-base/src/l1_map.rs", "l1_map.rs"), encoding="utf-8")
    shutil.copyfile(MAP, w / "l1_map.rs")
    shutil.copyfile(P / "display.rs", w / "display.rs")


def extract(f):
    elf = ELFFile(f)
    sec = elf.get_section_by_name(".text.cancel_spot")
    if sec is None:
        return None
    table = elf.get_section_by_name(".symtab")
    sym, = table.get_symbol_by_name("cancel_spot")
    data = sec.data()
    assert sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"] == len(data)
    assert sym["st_value"] == 0 and elf.get_section(sym["st_shndx"]).name == sec.name
    rel = elf.get_section_by_name(".rela.text.cancel_spot")
    calls = []
    names = {"5entry17h": "entry", "10or_default17h": "or_default",
             "12insert_entry17h": "insert_entry", "10insert_mut17h": "insert_mut"}
    for r in rel.iter_relocations():
        name = table.get_symbol(r["r_info_sym"]).name
        for key, role in names.items():
            if key in name and (role != "entry" or "L1Map" in name):
                off = r["r_offset"]
                assert r["r_info_type"] == 4 and r["r_addend"] == -4
                assert data[off-1:off+4] == b"\xe8" + bytes(4)
                print("PLT32", hex(off), -4, name)
                calls.append((off-1, role))
    print("RELA", rel.num_relocations())
    return data, sorted(calls)


def trial(w, changed, threshold):
    print("explicit spot match", changed, "threshold", threshold)
    code = (P / "lib.rs").read_text(encoding="utf-8")
    if changed:
        needle = "if self.users.entry(*user).or_default().active.remove(&i)"
        assert code.count(needle) == 1
        code = code.replace(needle, (HERE / "owner.rs").read_text(encoding="utf-8").strip())
    (w / "lib.rs").write_text(code, encoding="utf-8")
    build(w, w / "lib.rs", "book_unlink", "--edition=2024", "--crate-type=lib",
          "-Ccodegen-units=8", "-Cllvm-args=-inline-cold-callsite-threshold=900",
          "-Cllvm-args=-import-instr-limit=1500", f"-Cllvm-args=-inline-threshold={threshold}",
          "--emit=obj", "-L", f"dependency={w}", "--extern", f"indexmap={w}/libindexmap.rlib")
    rows = []
    for path in sorted(w.glob("*.o")):
        with path.open("rb") as f:
            result = extract(f)
            if result:
                rows.append(result)
    (data, calls), = rows
    ins = decode(data)
    if not changed:
        with (P / "bodies.bin").open("rb") as f:
            f.seek(8485)
            assert data == f.read(8500)
        assert sha(data) == "7e068e75b023c863e7976a5746a84d5c9bd6918e9281eb9fd25f8e5cc84c2db9"
    else:
        assert sha(data) == "4df136988f15683272b4b811ce4f1415eb6fe6d9798fcbc834e2565b6f283386"
    return ins, calls


def check(ins, calls, verbose=False):
    assert [role for _, role in calls] == EXPECTED
    lo, tree, ring = [a for a, _ in calls[2:]]
    block = [i for i in ins if lo <= i.address <= ring]
    assert [i.address for i in block if i.mnemonic == "call"] == [lo, tree, ring]
    branches = [i for i in block if i.mnemonic.startswith("j")]
    assert [i.mnemonic for i in branches] == ["jne", "jne", "jmp", "je", "je", "jmp"]
    a, b, c, d, e, f = [int(i.op_str, 16) for i in branches]
    assert a == branches[2].address + branches[2].size
    assert b == branches[4].address + branches[4].size
    assert d == branches[5].address + branches[5].size
    assert a < branches[3].address < tree < branches[4].address < b < d < ring < e < c < f
    assert {a, b, c, d, e, f} <= {i.address for i in ins}
    if verbose:
        for i in block:
            if i.mnemonic in ("cmp", "test", "call") or i in branches:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    native_ins, sites = native()
    check(native_ins, sites, True)
    files = [P / n for n in ("lib.rs", "display.rs", "peer.rs", "Cargo.lock")] + [MAP]
    for lib in LIBS:
        files.extend(sorted((lib / "src").rglob("*.rs")))
    digest = sha("".join(f"{sha(f.read_bytes())}  {f}\n" for f in files).encode())
    assert digest == "115d4af030483aae830a3e6ad445b77612062da40ede901e8dece701a65fef81"
    print("Rust inputs", len(files), digest)
    print(subprocess.check_output([*RUST, "-V"], text=True).strip())
    with tempfile.TemporaryDirectory() as tmp:
        w = Path(tmp)
        deps(w)
        old, old_calls = trial(w, False, 400)
        assert [role for _, role in old_calls] == ["entry", "or_default"] * 2
        new, calls = trial(w, True, 150)
        check(new, calls, True)
    inverted = [i for i in native_ins if i.address == 0x23d2118][0]
    assert inverted.mnemonic == "je"
    damaged = bytearray(inverted.bytes)
    damaged[1] ^= 1
    flipped, = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(
        bytes(damaged), inverted.address)
    assert flipped.mnemonic == "jne" and flipped.op_str == inverted.op_str
    native_ins[native_ins.index(inverted)] = flipped
    for label, ins, refs in [
        ("old", old, old_calls),
        ("swapped insertion roles", new, calls[:3] + [(calls[3][0], "insert_mut"),
                                                     (calls[4][0], "insert_entry")]),
        ("inverted vacant branch", native_ins, sites),
    ]:
        try:
            check(ins, refs)
        except AssertionError:
            print("rejected", label)
        else:
            raise AssertionError(label)


if __name__ == "__main__":
    main()
