"""RE-007 #3916. From the repository root, offline only."""
import hashlib
from pathlib import Path
from struct import unpack_from
import subprocess as sp
from tempfile import TemporaryDirectory

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
ROOT = Path("src/node115-risk-spot-try-hold")
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CALL, SPEND, HOLD = 0x3c0de20, 0x3c479c0, 0x3bf4b00
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def build(tmp):
    rust = ["rustc", "+1.95.0"]
    version = sp.check_output(rust + ["-Vv"], text=True)
    assert "host: x86_64-unknown-linux-gnu" in version and "rustc 1.95.0 " in version
    print(version.splitlines()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
    sp.run(["cargo", "+1.95.0", "build", "-q", "--offline", "--locked", "-j2", "--release",
            "--manifest-path", "src/node115-risk-spot-hold-reserve/Cargo.toml",
            "--target-dir", tmp], check=True)
    deps = tmp / "release/deps"
    indexmap, = deps.glob("libindexmap-*.rlib")
    flags = rust + ["-C", "opt-level=3", "-C", "overflow-checks=yes", "-C", "codegen-units=1",
                    "-L", f"dependency={deps}", "--out-dir", tmp]
    sp.run(flags + ["--edition=2024", "--crate-type=rlib", "--emit=link,obj",
                    "--extern", f"indexmap={indexmap}", ROOT / "connected/ext.rs"], check=True)
    caller = flags + ["--edition=2021", "--extern", f"ext={tmp}/libext.rlib"]
    sp.run(caller + ["--emit=obj", ROOT / "src/main.rs"], check=True)
    sp.run(caller + ["--test", ROOT / "connected/tests.rs"], check=True)
    log = sp.check_output([tmp / "tests", "--test-threads=1"], text=True)
    assert "3 passed; 0 failed" in log
    print(*[line for line in log.splitlines() if line.startswith("test ") and line.endswith("ok")], sep="\n")


def extract(path, name):
    with path.open("rb") as f:
        elf = ELFFile(f)
        symbol, = (s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if name in s.name and s["st_info"]["type"] == "STT_FUNC")
        sec = elf.get_section(symbol["st_shndx"])
        code = sec.data()
        assert symbol["st_value"] == 0 and symbol["st_size"] == len(code)
        rel = elf.get_section_by_name(".rela" + sec.name)
        syms = elf.get_section(rel["sh_link"])
        rows = []
        for r in rel.iter_relocations():
            s = syms.get_symbol(r["r_info_sym"])
            rows.append((r["r_offset"], r["r_info_type"], r["r_addend"],
                         s.name or elf.get_section(s["st_shndx"]).name))
        return symbol.name, code, rows


def xref(text, site, got):
    ins = next(md.disasm(text(site, 6), site))
    assert ins.mnemonic == "call" and ins.bytes[:2] == b"\xff\x15"
    slot = site + ins.size + ins.disp
    print(f"peer {site:#x} {ins.bytes.hex()} call [{slot:#x}] -> {got[slot]:#x}")
    return slot


def compare(va, obj, target, bindings, verbose=True):
    name, code, rels = obj
    assert len(code) == len(target)
    ins = list(md.disasm(target, va))
    assert sum(i.size for i in ins) == len(target)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in starts
    diff = {j for j, (a, b) in enumerate(zip(code, target)) if a != b}
    if verbose:
        print(f"{va:#x} {name} raw={len(code)-len(diff)}/{len(code)} instructions={len(ins)}")
        print("obj", code.hex())
        print("115", target.hex())
    assert len(rels) == {CALL: 2, SPEND: 6, HOLD: 7}[va]
    for off, kind, add, sym in rels:
        assert kind in (2, 4, 9) and add == -4
        i, = [i for i in ins if i.address-va+(i.imm_offset if kind == 4 else i.disp_offset) == off]
        assert (i.imm_size if kind == 4 else i.disp_size) == 4
        dest = va + off + 4 + unpack_from("<i", target, off)[0]
        if va == CALL:
            assert kind == 9 and sym in bindings and i.mnemonic == "call"
            expected = bindings[sym] + add - (va + off)
            assert unpack_from("<i", target, off)[0] == expected, "wrong peer slot"
            if verbose:
                print(f"peer predicted disp32={expected:#x}")
        if va == HOLD and kind == 4:
            helper = {0x4717440: "4hash", 0x3ee69c0: "4find", 0x3ccabb0: "balance_entry",
                      0x3f16820: "or_default", 0x3d08df0: "discard"}
            assert i.mnemonic == "call" and helper[dest] in sym
        if verbose:
            print(f"+{off:x} type={kind} A={add} {sym} -> {dest:#x}")
        diff.difference_update(range(off, off + 4))
    assert not diff, sorted(diff)
    if verbose:
        for i in ins:
            if i.address-va in {CALL: (30, 34, 37, 45, 51, 62, 83, 96),
                                SPEND: (22, 24, 26, 33, 59, 83, 88, 105, 108),
                                HOLD: (16, 20, 26, 28, 31, 150, 153, 185, 193, 205, 208, 214, 225, 231)}[va]:
                print(f" {i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def verify(tmp, f):
    elf = ELFFile(f)
    eh = elf.get_section_by_name(".eh_frame")
    tx = elf.get_section_by_name(".text")
    gotsec = elf.get_section_by_name(".got")
    got = {r["r_offset"]: r["r_addend"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
           if r["r_info_type"] == 8 and gotsec["sh_addr"] <= r["r_offset"] < gotsec["sh_addr"]+gotsec["sh_size"]}

    def read(sec, va, size):
        off = va - sec["sh_addr"]
        assert 0 <= off <= sec["sh_size"] - size
        f.seek(sec["sh_offset"] + off)
        return f.read(size)

    def text(va, size):
        return read(tx, va, size)

    objects = {CALL: extract(tmp / "main.o", "spot_try_hold"),
               SPEND: extract(tmp / "ext.o", "spent_token_and_wei"),
               HOLD: extract(tmp / "ext.o", "spot_hold_raise")}
    bindings = {}
    for site, entry in [(0x3c0db13, SPEND), (0x3bfa36a, HOLD), (0x23f308e, CALL)]:
        slot = xref(text, site, got)
        assert [s for s, a in got.items() if a == entry] == [slot]
        bindings[objects[entry][0]] = slot
    for va, fde in [(SPEND, 0xe54058), (HOLD, 0xe4f744), (CALL, 0xe50d48)]:
        length, back, disp, size = unpack_from("<IIiI", read(eh, fde, 16))
        cie = fde + 4 - back
        assert read(eh, cie+4, 13) == bytes.fromhex("00000000017a5200017810011b")
        assert length >= 13 and fde + 8 + disp == va
        print(f"FDE {fde:#x} CIE {cie:#x} {va:#x}..{va+size:#x}")
        target = text(va, size)
        compare(va, objects[va], target, bindings)
    assert va == CALL
    for off, label in [(0x2f, "side inversion"), (0x35, "GOT displacement")]:
        bad = bytearray(target)
        bad[off] ^= 1
        try:
            compare(CALL, objects[CALL], bytes(bad), bindings, False)
        except AssertionError as exc:
            assert str(exc) == ("[47]" if off == 47 else "wrong peer slot")
            print("rejected", label, exc)
        else:
            raise AssertionError(label)


if __name__ == "__main__":
    assert hashlib.sha256(NODE.read_bytes()).hexdigest() == SHA
    print("node #115", SHA)
    with TemporaryDirectory(dir="work") as tmp, NODE.open("rb") as f:
        build(Path(tmp))
        verify(Path(tmp), f)
