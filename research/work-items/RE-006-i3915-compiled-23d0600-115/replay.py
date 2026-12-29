"""RE-006 #3915. MIT. Slot dispatch experiment adapted from the m-orderbook-b owner replay."""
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


def deps(w, inline):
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
            if inline:
                public = src / "map.rs"
                needle = "pub fn swap_remove_full<"
                code = public.read_text(encoding="utf-8")
                assert code.count(needle) == 1
                public.write_text(code.replace(needle, "#[inline(always)] " + needle), encoding="utf-8")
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
    slots = []
    masked = set()
    names = {"5entry17h": "entry", "10or_default17h": "or_default",
             "12insert_entry17h": "insert_entry", "10insert_mut17h": "insert_mut"}
    for r in rel.iter_relocations():
        name = table.get_symbol(r["r_info_sym"]).name
        off = r["r_offset"]
        assert r["r_info_type"] in (2, 4, 9, 41, 42)
        assert off + 4 <= len(data)
        masked.update(range(off, off + 4))
        if "IndexMap" in name and ("swap_remove" in name or "3pop17h" in name):
            assert r["r_info_type"] == 4 and r["r_addend"] == -4
            assert data[off-1:off+4] == b"\xe8" + bytes(4)
            print("slot PLT32", hex(off), -4, name)
            slots.append((off-1, name))
        for key, role in names.items():
            if key in name and (role != "entry" or "L1Map" in name):
                off = r["r_offset"]
                assert r["r_info_type"] == 4 and r["r_addend"] == -4
                assert data[off-1:off+4] == b"\xe8" + bytes(4)
                print("PLT32", hex(off), -4, name)
                calls.append((off-1, role))
    print("RELA", rel.num_relocations())
    return data, sorted(calls), sorted(slots), masked


def trial(w, stage, target):
    print("stage", stage)
    code = (P / "lib.rs").read_text(encoding="utf-8")

    def edit(old, new, count=1):
        nonlocal code
        assert code.count(old) == count
        code = code.replace(old, new)

    edit("if self.users.entry(*user).or_default().active.remove(&i)",
         (HERE / "owner.rs").read_text(encoding="utf-8").strip())
    if stage >= 1:
        edit("fn detach_family(&mut self, user: User,", "fn detach_family(&mut self, user: &User,")
        edit("self.lookup(user,", "self.lookup(*user,", 4)
        edit("detach(self, user,", "detach(self, *user,")
        edit("self.detach_family(*user,", "self.detach_family(user,")
    if stage >= 2:
        edit("""let Some(i) = self.slots.swap_remove(&id) else {
                return false;
            };""", (HERE / "slot.rs").read_text(encoding="utf-8").strip())
    print("lib.rs", sha(code.encode()))
    threshold = 150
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
    (data, calls, slots, mask), = rows
    ins = decode(data)
    assert sha(data) == [
        "4df136988f15683272b4b811ce4f1415eb6fe6d9798fcbc834e2565b6f283386",
        "b49aa08443ca0f178d4f2d04be47f1e7ab6ae58767b0413f1a3c9bda9cb6cc7a",
        "a8eee29e3a8455d04d765fd9b5b0c934d423a9394e1c36784e4ad84bbcf61a1a",
        "81cc57937e8647eab06f1b178970c26680976430d1ea8301a8cdbfca9ebff17d",
    ][stage]
    check(ins, calls)
    pairs = list(zip(data, target))
    kept = [p for i, p in enumerate(pairs) if i not in mask]
    print("raw equal/overlap", sum(a == b for a,b in pairs), len(pairs),
          "outside RELA", sum(a == b for a,b in kept), len(kept),
          "length delta", len(data)-len(target))
    if stage < 3:
        (_, name), = slots
        assert "IndexMapCore" not in name
        assert ("16swap_remove_full17h" if stage == 2 else "11swap_remove17h") in name
    else:
        (a, pop), (b, full) = slots
        assert all("IndexMapCore" in n for n in (pop, full))
        assert "3pop17h" in pop and "16swap_remove_full17h" in full
        assert (a, b) == (0x73d, 0x879)
        for _, name in slots:
            sizes = []
            for obj in w.glob("*.o"):
                with obj.open("rb") as f:
                    sec = ELFFile(f).get_section_by_name(".text." + name)
                    if sec is not None:
                        sizes.append(sec.data_size)
            size, = sizes
            print("core helper bytes", name, size)
    return ins, data, mask


def check(ins, calls):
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


def dispatch(ins, report=False):
    base = ins[0].address
    by = {i.address-base: i for i in ins}
    if base:
        assert base == START
        start, pop, hashed, full, miss, join = 0xed4, 0xf06, 0x104e, 0x1073, 0x13d2, 0x1093
        assert by[pop].op_str == "0x26f6010" and by[full].op_str == "0x26f5d10"
    else:
        start, pop, hashed, full, miss, join = 0x708, 0x73d, 0x852, 0x879, 0x154c, 0x899
    short = [i for off, i in by.items() if start <= off < hashed and off <= pop+32]
    short = short[:next(j for j,i in enumerate(short) if i.mnemonic == "jmp")+1]
    long = [i for off, i in by.items() if hashed <= off < join]
    for block, site in [(short, pop), (long, full)]:
        assert [i.address-base for i in block if i.mnemonic == "call"] == [site]
    assert short[0].op_str.endswith(" + 0x10]")
    assert short[1].mnemonic == "test" and short[3].op_str == "rax, 1"
    assert any(i.mnemonic == "cmp" and i.op_str.endswith("[rax + 8]") for i in short)
    assert [(i.mnemonic, int(i.op_str, 16)-base) for i in short+long
            if i.mnemonic.startswith("j")] == [
        ("je", miss), ("jne", hashed), ("jne", miss), ("jne", miss),
        ("jmp", join), ("jne", miss)]
    assert by[miss].mnemonic == "xor" and by[miss].op_str == "eax, eax"
    assert by[join].op_str == "rdi, [rax + 0x38]"
    assert [i.mnemonic for i in long[:3]] == ["movabs", "imul", "rol"]
    assert long[0].op_str == "rdx, 0xf1357aea2e62a9c5" and long[2].op_str == "rdx, 0x14"
    for block, site, delta in [(short, pop, 16), (long, full, 24)]:
        arg, = [i for i in block if i.mnemonic == "lea" and i.op_str.startswith("rdi,")]
        slot = int(arg.op_str.split(" + ")[1][:-1], 16)
        tag = by[site+5]
        assert tag.mnemonic == "cmp" and tag.op_str == f"dword ptr [rsp + {slot:#x}], 1"
        assert any(i.mnemonic == "mov" and i.op_str.endswith(f"[rsp + {slot+delta:#x}]")
                   for i in block if i.address > tag.address)
    if report:
        for i in short + long + [by[miss], by[join]]:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)


def controls(native_ins):
    for off, label in [(0xee6, "inverted singleton branch"), (0xf07, "wrong pop target"),
                       (0x108f, "wrong full payload displacement")]:
        data = bytearray(b"".join(i.bytes for i in native_ins))
        data[off + (1 if off == 0xee6 else 0)] ^= 1
        bad = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(bytes(data), START))
        assert len(bad) == len(native_ins)
        try:
            dispatch(bad)
        except AssertionError:
            print("rejected", label)
        else:
            raise AssertionError(label)


def main():
    if not __debug__:
        raise SystemExit("Assertions required")
    print("python3 -I -B research/work-items/RE-006-i3915-compiled-23d0600-115/replay.py")
    native_ins, sites = native()
    check(native_ins, sites)
    dispatch(native_ins, True)
    controls(native_ins)
    target = b"".join(i.bytes for i in native_ins)
    files = [P / n for n in ("lib.rs", "display.rs", "peer.rs", "Cargo.lock")] + [MAP]
    for lib in LIBS:
        files.extend(sorted((lib / "src").rglob("*.rs")))
    digest = sha("".join(f"{sha(f.read_bytes())}  {f}\n" for f in files).encode())
    assert digest == "115d4af030483aae830a3e6ad445b77612062da40ede901e8dece701a65fef81"
    print("Rust inputs", len(files), digest)
    print(subprocess.check_output([*RUST, "-V"], text=True).strip())
    builds = []
    for inline in (False, True):
        with tempfile.TemporaryDirectory() as tmp:
            w = Path(tmp)
            deps(w, inline)
            for stage in ([3] if inline else [0, 1, 2]):
                builds.append(trial(w, stage, target))
    dispatch(builds[-1][0], True)
    common = set(range(min(len(target), *(len(b) for _, b, _ in builds))))
    for _, _, mask in builds:
        common -= mask
    print("common unmasked offsets", len(common), "equal by stage",
          [sum(b[i] == target[i] for i in common) for _, b, _ in builds])


if __name__ == "__main__":
    main()
