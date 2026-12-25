"""Offline only. Run with python3 from the repository root."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
TARGET = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
NAMES = ("SSL_get_rbio", "BIO_get_data")
TRIPLE = "x86_64-unknown-linux-gnu"
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
if not __debug__:
    raise RuntimeError("assertions required")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def prior(folder, file, start, body):
    directory = HERE.parent / folder
    rows = json.loads((directory / file).read_text())["records"]
    row, = [r for r in rows if r["start"] == start]
    with (directory / "bodies.bin").open("rb") as f:
        f.seek(row["source_offset"])
        raw = f.read(len(body))
    assert digest(raw) == row["source_body_sha256"]
    assert digest(body) == row["target_body_sha256"]
    diff = [i for i, (a, b) in enumerate(zip(raw, body)) if a != b]
    fields = {r["offset"]: r["kind"] for r in row["relocations"]}
    assert all(any(o <= i < o+4 for o in fields) for i in diff)
    print(f"prior {start:#x} equal={len(body)-len(diff)}/{len(body)} diff_offsets={diff}")
    return raw, fields


def read(elf, section, addr, size):
    sec = elf.get_section_by_name(section)
    offset = addr - sec["sh_addr"]
    assert 0 <= offset <= sec["sh_size"] - size
    elf.stream.seek(sec["sh_offset"] + offset)
    return elf.stream.read(size)


def imports(elf):
    needed = [t.needed for t in elf.get_section_by_name(".dynamic").iter_tags("DT_NEEDED")]
    provenance = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())
    inventory = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
    assert provenance["sha256"] == inventory["target"]["sha256"] == SHA
    fact, = [r for r in provenance["facts"] if r["key"] == "dynamic.needed"]
    assert needed == fact["value"]
    print("DT_NEEDED", *needed)
    for name in ("openssl", "openssl-sys", "tokio-native-tls"):
        row, = [r for r in inventory["vendored"] if r["directory"] == name]
        assert row["version_in_path"] is None
        assert not any(name in r["directory"] for r in inventory["forks"])
        print("unversioned", name, *row["source_files"])
    providers = {aux["vna_other"]: (lib.name, aux.name)
                 for lib, entries in elf.get_section_by_name(".gnu.version_r").iter_versions()
                 for aux in entries}
    versions = elf.get_section_by_name(".gnu.version")
    syms = elf.get_section_by_name(".dynsym")
    ssl = set()
    slots = {}
    for i, sym in enumerate(syms.iter_symbols()):
        idx = versions.get_symbol(i)["ndx"]
        if providers.get(idx) == ("libssl.so.3", "OPENSSL_3.0.0"):
            assert sym["st_shndx"] == "SHN_UNDEF"
            ssl.add(i)
        if sym.name in NAMES:
            lib = "libssl.so.3" if sym.name == NAMES[0] else "libcrypto.so.3"
            assert providers[idx] == (lib, "OPENSSL_3.0.0") and lib in needed
            assert sym["st_shndx"] == "SHN_UNDEF" and sym["st_info"]["type"] == "STT_FUNC"
            print(f"dynsym={i} {sym.name} version={idx} {lib} OPENSSL_3.0.0")
    bound = set()
    for offset, info, addend in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        i = info >> 32
        if not i:
            continue
        name = syms.get_symbol(i).name
        if i in ssl or name in NAMES:
            assert info & 0xffffffff == 6 and addend == 0
            read(elf, ".got", offset, 8)
            if i in ssl:
                assert i not in bound
                bound.add(i)
            if name in NAMES:
                assert name not in slots
                slots[name] = offset
                print(f"GLOB_DAT {offset:#x} {name} +0")
    assert bound == ssl and len(ssl) == 30
    print("verified libssl.so.3 OPENSSL_3.0.0 GLOB_DAT imports", len(bound))
    return slots


def fde(elf, addr, cleanup):
    raw = read(elf, ".eh_frame", addr, 24)
    size, back, rel, length = struct.unpack_from("<IIiI", raw)
    cie = read(elf, ".eh_frame", addr+4-back, 28)
    assert cie[4:9] == bytes(4) + b'\x01'
    if cleanup:
        assert cie[9:19] == b'zPLR\0\x01\x78\x10\x07\x9b' and cie[23:25] == b'\x1b\x1b'
        assert raw[16] == 4
        lsda = addr+17+struct.unpack_from("<i", raw, 17)[0]
    else:
        assert cie[9:17] == b'zR\0\x01\x78\x10\x01\x1b' and raw[16] == 0
        assert size == 20
        lsda = None

    start = addr+8+rel
    return start, read(elf, ".text", start, length), lsda


def unwind(elf, addr):
    record = read(elf, ".eh_frame", addr, 24)
    back, = struct.unpack_from("<I", record, 4)
    cie = read(elf, ".eh_frame", addr+4-back, 24)
    print(f"unwind {addr:#x} CIE {cie.hex()} FDE {record.hex()}")
    return cie, record


def pads(data, start):
    assert data[:3] == b'\xff\xff\x01' and data[3] < 128
    cursor = 4
    end = cursor + data[3]
    assert end <= len(data)

    def uleb():
        nonlocal cursor
        value = 0
        for shift in range(0, 64, 7):
            assert cursor < end
            byte = data[cursor]
            cursor += 1
            value |= (byte & 127) << shift
            if byte < 128:
                return value
        raise ValueError("uleb")

    while cursor < end:
        off, length, pad, action = [uleb() for _ in range(4)]
        assert not action
        if pad:
            yield start+off, start+off+length, start+pad


def rip(ins):
    return ins.address + ins.size + ins.disp


def peer(elf, addr, slots):
    start, body, lsda = fde(elf, addr, True)
    code = {i.address: i for i in MD.disasm(body, start)}
    assert sum(i.size for i in code.values()) == len(body)
    table = read(elf, ".gcc_except_table", lsda, 32)
    targets = set()
    for lo, hi, pad in pads(table, start):
        assert any(lo <= i.address < hi and i.mnemonic == "call" for i in code.values())
        path = []
        while pad in code:
            ins = code[pad]
            path.append(ins)
            if ins.mnemonic == "jmp":
                assert ins.bytes == b'\xeb\x00'
            pad += ins.size
        calls = [i for i in path if i.mnemonic == "call"]
        first, resume = calls
        assert all(i.mnemonic in ("mov", "call", "jmp") for i in path)
        assert first.bytes[0] == resume.bytes[0] == 0xe8 and path[-1] == resume
        plt = resume.operands[0].imm
        stub = next(MD.disasm(read(elf, ".plt", plt, 6), plt))
        assert stub.bytes[:2] == b'\xff\x25'
        rel, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
                if r["r_offset"] == rip(stub)]
        assert rel["r_info_type"] == 7
        assert elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name == "_Unwind_Resume"
        targets.add(first.operands[0].imm)
        print(f"FDE {addr:#x} {start:#x}+{len(body)} LSDA {lsda:#x} [{lo:#x},{hi:#x})"
              f" pad={path[0].address:#x} call={first.address:#x}->{first.op_str} resume={plt:#x}")
    target, = targets
    if start == 0x22dedd0:
        _, fields = prior("RE-002-node115-zforks-wave3-byte-matches", "records.json", start, body)
        for offset, name in zip((21, 34, 72, 81), NAMES*2):
            ins, = [i for i in code.values() if i.address+i.disp_offset == start+offset]
            assert fields[offset] == 9 and rip(ins) == slots[name]
        assert fields[141] == fields[149] == 4
        assert first.address == start+140 and resume.address == start+148
        for off in (44, 85):
            i = code[start+off]
            assert i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rax + 0x20], ")
            print("context", hex(i.address), i.bytes.hex(), i.op_str)
    return target


def build(tmp, start, slots):
    rust = ["rustc", "+1.95.0"]
    def output(*args):
        return subprocess.check_output(args, text=True).strip()
    lld = Path(output(*rust, "--print", "sysroot")) / "lib/rustlib" / TRIPLE / "bin/rust-lld"
    print(output(*rust, "-V"), output(lld, "-flavor", "gnu", "--version").split(" (")[0])
    obj, script, so = (tmp / f for f in ("guard.o", "layout.ld", "guard.so"))
    subprocess.run([*rust, "--target", TRIPLE, "--edition=2024", "--crate-type=lib",
                    "-O", "--emit=obj", HERE/"guard.rs", "-o", obj], check=True)
    with obj.open("rb") as f:
        elf = ELFFile(f)
        raw = elf.get_section_by_name(".text.clear_context").data()
        print("object", raw.hex())
        syms = elf.get_section_by_name(".symtab")
        rels = [(r["r_offset"], r["r_info_type"], syms.get_symbol(r["r_info_sym"]).name, r["r_addend"])
                for r in elf.get_section_by_name(".rela.text.clear_context").iter_relocations()]
        print("object GOTPCREL", rels)
        loc, = elf.get_section_by_name(".rela.eh_frame").iter_relocations()
        section = syms.get_symbol(loc["r_info_sym"])["st_shndx"]
        assert elf.get_section(section).name == ".text.clear_context"
        assert (loc["r_offset"], loc["r_info_type"], loc["r_addend"]) == (32, 2, 0)
        print("object .eh_frame +32 PC32 .text.clear_context +0")
        assert rels == [(6, 9, NAMES[0], -4), (15, 9, NAMES[1], -4)]
    script.write_text(f"SECTIONS {{ .text {start:#x} : {{ *(.text*) }} "
                      f".got {min(slots.values()):#x} : {{ *(.got) }} }}\n")
    print(script.read_text().strip())
    subprocess.run([lld, "-flavor", "gnu", "-shared", "-T", script, obj, "-o", so], check=True)
    with so.open("rb") as f:
        elf = ELFFile(f)
        syms = elf.get_section_by_name(".dynsym")
        assert {syms.get_symbol(r["r_info_sym"]).name: (r["r_offset"], r["r_info_type"], r["r_addend"])
                for r in elf.get_section_by_name(".rela.dyn").iter_relocations()} == {
                    name: (va, 6, 0) for name, va in slots.items()}
        text = elf.get_section_by_name(".text")
        assert text["sh_addr"] == start
        addr = elf.get_section_by_name(".eh_frame")["sh_addr"] + 24
        assert fde(elf, addr, False) == (start, text.data(), None)
        return raw, text.data(), unwind(elf, addr)


def check(guard, linked, start, slots):
    code = list(MD.disasm(guard, start))
    assert [i.mnemonic for i in code] == "push mov call mov call mov pop ret".split()
    for i, name in zip((code[2], code[4]), NAMES):
        assert i.bytes[:2] == b'\xff\x15' and rip(i) == slots[name], "binding"
    assert guard == linked, "raw"


def main():
    print("capstone", cs.__version__, "pyelftools", elftools.__version__)
    with TARGET.open("rb") as f:
        assert hashlib.file_digest(f, "sha256").hexdigest() == SHA
        print("node115", SHA)
        elf = ELFFile(f)
        slots = imports(elf)
        peers = [peer(elf, a, slots) for a in (0x10ef1bc, 0x10ef210, 0x10ef264, 0x10ef29c)]
        start, body, _ = fde(elf, 0xcfec4c, False)
        assert peers == [start]*4
        target_cie, target_fde = unwind(elf, 0xcfec4c)
    registry = json.loads(Path("research/byte-windows.json").read_text())
    row, = [r for r in registry["windows"] if r["start"] == start]
    assert row["target_body_sha256"] == digest(body)
    print("registered", row["id"], row["source"]["body_sha256"])
    old, _ = prior("RE-002-i3922-tls-harness-unit-sweep", "census.json", start, body)
    with tempfile.TemporaryDirectory(dir="work") as d:
        raw, linked, (cie, record) = build(Path(d), peers[0], slots)
    assert raw == old and digest(raw) == row["source"]["body_sha256"]
    assert cie == target_cie
    diff = [i for i in range(24) if record[i] != target_fde[i]]
    assert set(diff) <= set(range(4, 12))
    print("CIE equal 24/24 FDE raw diff offsets", diff, "same decoded PC, range and CFI")
    print("linked", linked.hex())
    print("target", body.hex(), digest(body))
    check(body, linked, start, slots)
    print("raw equal", len(body), "masked 0")
    for offset, reason in [(6, "binding"), (15, "binding"), (22, "raw")]:
        damaged = bytearray(body)
        damaged[offset] ^= 8
        try:
            check(bytes(damaged), linked, start, slots)
        except AssertionError as err:
            assert str(err) == reason
            print("rejected corrupt input", offset, reason)
        else:
            raise AssertionError("accepted corrupt input")


if __name__ == "__main__":
    main()
