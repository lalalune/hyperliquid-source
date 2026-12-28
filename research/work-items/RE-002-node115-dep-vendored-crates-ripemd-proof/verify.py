"""Static node #115 comparison. Run from repo root with Python 3.12."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
CACHE = Path("work/rip")
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WRAPPER, CORE = 0x5bed950, 0x5c3ce60
LOC, SLOT = 0x64c00e8, 0x64ec328
if not __debug__:
    raise RuntimeError("assertions required")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def target():
    raw = Path("artifacts/node/115/hl-node").read_bytes()
    assert sha(raw) == NODE
    print("node115", NODE)
    elf = ELFFile(io.BytesIO(raw))

    def read(va, size):
        offset, = elf.address_offsets(va, size)
        return raw[offset:offset + size]

    rel = {}
    for slot, info, value in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()):
        if slot in (LOC, SLOT, 0x64bff88, 0x64df870):
            assert info == 8 and slot not in rel
            rel[slot] = value
            print("RELATIVE", hex(slot), hex(value))
    assert rel == {LOC: 0x4460d5, SLOT: CORE, 0x64bff88: WRAPPER, 0x64df870: 0x1681dc0}
    length, line, col = struct.unpack("<QII", read(LOC + 8, 16))
    path = read(rel[LOC], length).decode()
    assert path.endswith("/z_vendor/ripemd/src/lib.rs")
    print("Location", path, line, col)
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True

    assert read(0xca6ed8 + 8, 9) == bytes.fromhex("01 7a 52 00 01 78 10 01 1b")

    def body(fde, start, size, digest):
        # Both entries use the common zR CIE with pcrel sdata4 encoding.
        _, back, delta, span = struct.unpack("<IIiI", read(fde, 16))
        assert fde + 4 - back == 0xca6ed8
        assert (fde + 8 + delta, span) == (start, size)
        data = read(start, span)
        assert sha(data) == digest
        print("FDE", hex(fde), hex(start), span, sha(data))
        return data

    wrapper = body(0xfdad88, WRAPPER, 631,
                   "432546a6f0892265b41f01b2fd94b0b626969f0b2793e0b2db43af2a6c0b7297")
    core = body(0xfdd4d4, CORE, 5771,
                "0ab235340aa7d68f18886a4b117e294aa0cc78113efec3959e8a12daa6ebf21f")
    linked = (HERE.parent / "RE-002-node115-revm-crypto-link/linked-code.bin").read_bytes()
    assert linked[10079:10079 + len(wrapper)] == wrapper
    code = {i.address: i for i in md.disasm(wrapper, WRAPPER)}
    assert sum(i.size for i in code.values()) == len(wrapper)
    pending, seen = [WRAPPER], set()
    while pending:
        pc = pending.pop()
        if pc in seen:
            continue
        seen.add(pc)
        i = code[pc]
        if i.group(cs.CS_GRP_JUMP):
            pending.append(i.operands[0].imm)
        if i.mnemonic not in ("jmp", "ret") and pc != 0x5bedbc1:
            pending.append(pc + i.size)
    assert seen == code.keys()
    for pc, dest in [(0x5bed9e7, SLOT), (0x5bedb0f, SLOT), (0x5bedb6f, SLOT),
                     (0x5bedbba, LOC), (0x5bedbc1, 0x64df870)]:
        i = code[pc]
        assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
        assert pc + i.size + i.disp == dest
        print(hex(pc), i.mnemonic, i.op_str, "->", hex(dest))
    for pc in [0x5bed9f7, 0x5bedb1f, 0x5bedb5c, 0x5beda9e, 0x5bedaa2, 0x5bedaab, 0x5bedaaf]:
        i = code[pc]
        print(hex(pc), i.mnemonic, i.op_str)
    for pc in (0x5bedaa2, 0x5bedaaf):
        assert code[pc].mnemonic == "jne" and code[pc].operands[0].imm == 0x5bedbba
    return core, (path.split("/ripemd/")[1], line, col)


def probe(obj, crate):
    elf = ELFFile(io.BytesIO(obj))

    def refs(section):
        rela = elf.get_section_by_name(".rela" + section)
        symbols = elf.get_section(rela["sh_link"])
        for r in rela.iter_relocations():
            yield r, symbols.get_symbol(r["r_info_sym"])

    rows = list(refs(".text.probe"))
    r, sym = rows[-2]
    panic, helper = rows[-1]
    assert "panic_const_mul_overflow" in helper.name and panic["r_info_type"] == 9
    assert r["r_info_type"] == 2 and r["r_addend"] == -4
    assert panic["r_offset"] == r["r_offset"] + 6
    sec = elf.get_section(sym["st_shndx"])
    assert sec.name.startswith(".data.rel.ro") and sym["st_value"] == 0
    _, size, line, col = struct.unpack("<QQII", sec.data())
    (ptr, string), = refs(sec.name)
    assert ptr["r_info_type"] == 1 and ptr["r_offset"] == 0
    offset = string["st_value"] + ptr["r_addend"]
    path = elf.get_section(string["st_shndx"]).data()[offset:offset+size].decode()
    assert path.endswith(".rs") and crate + "/" in path
    names = [s.name for r, s in rows if "c1608compress" in s.name]
    assert len(names) == 3 and len(set(names)) == 1
    return names[0], (path.split(crate + "/")[1], line, col), elf.get_section_by_name(".text.probe").data()


def build(root, filename, expected):
    archive = CACHE / filename
    if "--fetch" in sys.argv and not archive.exists():
        subprocess.run(["curl", "-fsSL", "https://static.crates.io/crates/ripemd/" + filename,
                        "-o", archive], check=True)
    assert sha(archive.read_bytes()) == expected
    crate = archive.stem
    version = crate.removeprefix("ripemd-")
    with tarfile.open(archive) as tar:
        tar.extractall(root, filter="data")
    (root / "probe.rs").write_bytes((HERE / "probe.rs").read_bytes())
    manifest = (HERE / "probe.toml").read_text(encoding="utf-8").replace("0.2.0", version)
    (root / "Cargo.toml").write_text(manifest, encoding="utf-8")
    lock = "v1.lock" if version.startswith("0.1.") else "v2.lock"
    (root / "Cargo.lock").write_text((HERE / lock).read_text(encoding="utf-8").replace('"0.1.3"', f'"{version}"'), encoding="utf-8")
    cargo = ["cargo", "+1.95.0"]
    if "--fetch" in sys.argv:
        subprocess.run(cargo + ["fetch", "--locked"], cwd=root, check=True)
    output = subprocess.check_output(cargo + ["rustc", "--frozen", "-j2", "--release",
                                     "--message-format=json", "--", "--emit=obj"], cwd=root)
    files = {}
    for msg in map(json.loads, output.splitlines()):
        if msg["reason"] == "compiler-artifact":
            files[msg["target"]["name"]] = Path(msg["filenames"][0])
    # Cargo exposes the top-level rlib. Its object also holds the probe relocations.
    def object_file(name):
        lib = files[name]
        members = subprocess.check_output(["ar", "t", lib]).decode().splitlines()
        member, = [m for m in members if m.endswith(".o")]
        return subprocess.check_output(["ar", "p", lib, member])

    symbol, location, caller = probe(object_file("rip_probe"), crate)
    lib = ELFFile(io.BytesIO(object_file("ripemd")))
    sec = lib.get_section_by_name(".text." + symbol)
    assert lib.get_section_by_name(".rela" + sec.name) is None
    return location, caller, sec.data()


def main():
    CACHE.mkdir(exist_ok=True)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"]).decode().strip(),
          "capstone", cs.__version__, "pyelftools", elftools.__version__)
    core, location = target()
    results = {}
    with tempfile.TemporaryDirectory(dir=CACHE) as temp:
        for row in (HERE / "archives.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = row.split()
            loc, caller, code = build(Path(temp), name, digest)
            print(name, *loc, "probe", len(caller), sha(caller), "core", len(code),
                  sha(code), "raw_equal", code == core, "location_equal", loc == location)
            results[name] = (loc, code)

    def matches(body, site):
        return [name for name, pair in results.items() if pair == (site, body)]

    assert all(body == core for _, body in results.values())
    assert matches(core, location) == ["ripemd-0.1.3.crate"]
    corrupt = bytearray(core)
    corrupt[200] ^= 1
    assert not matches(corrupt, location)
    print("core bit flip +200 rejected")
    changed = (location[0], 158, location[2])
    print("Location line 160 -> 158", matches(core, changed))
    assert matches(core, changed) == ["ripemd-0.1.2.crate"]


if __name__ == "__main__":
    main()
