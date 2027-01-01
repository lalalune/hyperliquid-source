"""Offline RE-002 check. Run from the repository root with Python 3.11+."""
import hashlib
import json
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path("src/node-runtime")
BASE = 0x48D0280
ARM = 0x48D0DF6
SIZE = 0x48D0E53 - ARM
OFFSETS = [0xb7e, 0xb8e, 0xbad, 0xbba]
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CS = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CS.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def diff(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def signed(data):
    return struct.unpack("<i", data)[0]


def provenance():
    p = ROOT / "vendor/proc-macro2-1.0.107"
    manifest = (p / ".cargo-checksum.json").read_bytes()
    assert sha(manifest) == "2fc58a08340ecaa507bdbc0457670c0f3e1173e92177413e21f09ae2b595a713"
    meta = json.loads(manifest)
    for name, digest in meta["files"].items():
        assert sha((p / name).read_bytes()) == digest
    print("proc-macro2 1.0.107 files", len(meta["files"]), "package", meta["package"])
    for path, digest in [
        ("Cargo.toml", "4e2ef3500addbd278bfc53622f423f28fefa8e81d37642e735feee46a05b5771"),
        ("Cargo.lock", "6df77b17e051f2294a9f42529b6661eaafb577db259eefa92d850ad7b1c647ea"),
        ("src/gossip_config/file.rs", "7d78a818d5611ee278f3bad48b16f3ef0cbb854c60161a003d3937ecd803f5cd"),
        ("vendor/serde_derive-1.0.229/src/de/identifier.rs",
         "b653c26f4274e5c323e3f893c6f9a2b21bd5c873abdc2a801f0289a5e56a9f6c"),
    ]:
        assert sha((ROOT / path).read_bytes()) == digest


def build(tmp):
    # Preserve the actual relative path graph. Only the scratch lock can change.
    root = tmp / "node-runtime"
    root.mkdir()
    for path in sorted(ROOT.parent.iterdir()):
        if path.is_dir() and path != ROOT:
            (tmp / path.name).symlink_to(path.resolve())
    for name in ("src", "vendor", "wire"):
        (root / name).symlink_to((ROOT / name).resolve())
    for name in ("Cargo.toml", "Cargo.lock"):
        shutil.copyfile(ROOT / name, root / name)

    def cargo(*args):
        return subprocess.check_output(["cargo", "+1.95.0", *args], cwd=root, text=True)

    graph = json.loads(cargo("metadata", "--offline", "--format-version", "1"))
    assert sha((root / "Cargo.lock").read_bytes()) == "9e7718854ce485f4e5f37b54f393a8277be7238e15d3a618b02a94bbc60efefa"
    packages = {p["name"]: p for p in graph["packages"]}
    nodes = {n["id"]: n for n in graph["resolve"]["nodes"]}
    chain = ["node-runtime", "serde", "serde_derive", "proc-macro2"]
    for caller, dep in zip(chain, chain[1:]):
        assert packages[dep]["id"] in nodes[packages[caller]["id"]]["dependencies"]
    assert "proc-macro" in packages["serde_derive"]["targets"][0]["kind"]
    pm = packages["proc-macro2"]
    assert Path(pm["manifest_path"]).samefile(ROOT / "vendor/proc-macro2-1.0.107/Cargo.toml")
    assert nodes[pm["id"]]["features"] == ["proc-macro"]
    print(" -> ".join(x + "@" + packages[x]["version"] for x in chain), "features=proc-macro")
    cargo("rustc", "-j2", "--offline", "--locked", "--release", "--lib",
          "--target-dir", "target", "--", "--emit=obj")
    obj, = (root / "target/release/deps").glob("node_runtime-*.o")
    with obj.open("rb") as f:
        return excerpt(ELFFile(f))


def excerpt(obj):
    rel, = [s for s in obj.iter_sections() if s.name.startswith(".rela.text.")
            and "GossipConfigFile12from_msgpack" in s.name]
    code = obj.get_section(rel["sh_info"]).data()
    symtab = obj.get_section(rel["sh_link"])
    refs = []
    for r in rel.iter_relocations():
        p = r["r_offset"]
        if code[p-4:p-1] != bytes.fromhex("660f74"):
            continue
        assert (r["r_info_type"], r["r_addend"]) == (2, -4)
        sym = symtab.get_symbol(r["r_info_sym"])
        sec = obj.get_section(sym["st_shndx"])
        assert sec.name.startswith(".rodata")
        a = sym["st_value"] + r["r_addend"] + 4
        refs.append((p, sec.data()[a:a+16]))
    assert len(refs) == 4
    start = refs[0][0] - 8
    assert [p-start for p, _ in refs] == [BASE+x-ARM for x in OFFSETS]
    raw = code[start:start+SIZE]
    print("GossipConfigFile::from_msgpack", hex(start), "hex", raw.hex())
    print("R_X86_64_PC32 addend=-4", [hex(p) for p, _ in refs])
    return raw, [value for _, value in refs]


def prior(body):
    directory = Path("research/work-items/RE-002-node115-harness-rematch-06")
    records = json.loads((directory / "census.json").read_bytes())["records"]
    row, = [r for r in records if r["start"] == BASE]
    pos = row["source_offset"]
    source = (directory / "bodies.bin").read_bytes()[pos:pos+len(body)]
    assert sha(source) == row["source_body_sha256"]
    assert sha(body) == row["target_body_sha256"]
    fields = {r["offset"]+i for r in row["relocations"] for i in range(r["width"])}
    changed = diff(source, body)
    assert len(changed) == 515 and set(changed) <= fields
    print("rematch source", sha(source), "target", sha(body))
    print("FDE raw differences", len(changed), "field bytes", len(fields),
          "offsets SHA256 (u16le)", sha(struct.pack("<515H", *changed)))
    selected = [(r, ref) for r, ref in zip(row["relocations"], row["references"], strict=True)
                if r["offset"] in OFFSETS]
    assert [ref[0] for _, ref in selected] == ["!", "?", "!", "!"]
    assert all((r["kind"], r["width"], r["addend"]) == (2, 4, -4) for r, _ in selected)
    return [ref[2] for _, ref in selected]


def target(f):
    assert hashlib.file_digest(f, "sha256").hexdigest() == NODE
    print("node115", NODE)
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"

    def read(va, length):
        f.seek(next(elf.address_offsets(va, length)))
        data = f.read(length)
        assert len(data) == length
        return data

    # zPLR, FDE pointer encoding 0x1b (pcrel sdata4).
    addr = 0x12d9d68
    length, back, delta, size = struct.unpack("<IIiI", read(addr, 16))
    cie = addr + 4 - back
    assert read(cie+8, 17).hex() == "017a504c5200017810079b11244b051b1b"
    assert (length, addr+8+delta, size) == (80, BASE, 8702)
    body = read(BASE, size)
    expected = prior(body)
    ins = {i.address: i for i in CS.disasm(body, BASE)}

    def edge(pc, op, dest):
        i = ins[pc]
        assert i.mnemonic == op and i.operands[0].imm == dest

    call = next(CS.disasm(read(0x50dbf7b, 5), 0x50dbf7b))
    assert call.mnemonic == "call" and call.operands[0].imm == BASE

    def dispatch(pc, indices):
        i = ins[pc]
        table = pc + i.size + i.disp
        assert i.mnemonic == "lea" and "rip" in i.op_str
        seq = list(CS.disasm(read(pc+i.size, 10), pc+i.size))
        assert [x.mnemonic for x in seq[:3]] == ["movsxd", "add", "jmp"]
        assert seq[0].operands[1].mem.scale == 4
        return [table + signed(read(table+4*k, 4)) for k in indices]

    assert read(0x48d0b2f, 8).hex() == "4883c1fb4883f90e"
    edge(0x48d0b37, "ja", 0x48d0e51)
    assert dispatch(0x48d0b45, [17-5, 19-5]) == [ARM, 0x48d0e25]
    edge(0x48d0e1f, "jne", 0x48d0e51)
    edge(0x48d0e23, "jmp", 0x48d0e53)
    edge(0x48d0e4b, "je", 0x48d0f67)
    assert read(0x48d0f67, 2) == b"\xb0\x05"
    edge(0x48d0f69, "jmp", 0x48d0e53)
    edge(0x48d0e5c, "jmp", 0x48d05b0)
    assert dispatch(0x48d05c5, [3, 5, 6]) == [0x48d06c3, 0x48d077f, 0x48d07dd]
    edge(0x48d06cc, "jne", 0x48d206b)
    edge(0x48d0787, "jne", 0x48d2017)
    print("0x50dbf7b -> 0x48d0280 lengths 17/19 -> tags 3/5 else 6")
    constants = []
    for off, dest in zip(OFFSETS, expected, strict=True):
        i = ins[BASE+off-4]
        assert i.mnemonic == "pcmpeqb" and i.operands[1].size == 16
        assert i.disp_offset == i.size - 4 == 4 and signed(i.bytes[4:]) == i.disp and "rip" in i.op_str
        assert i.address+i.size+i.disp == dest
        constants.append(read(dest, 16))
        print(hex(off), hex(dest), constants[-1].hex())
    return read(ARM, SIZE), constants


def compare(raw, data, native, loads):
    if loads != data:
        raise ValueError("constant mismatch")
    a, b, c, d = loads
    assert a+b[:1] == b"reserved_peer_ips" and b[1:] == bytes(15)
    assert c[3:] == d[:13] and c+d[13:] == b"split_client_blocks"
    changes = diff(raw, native)
    fields = {BASE+x-ARM+i for x in OFFSETS for i in range(4)}
    assert set(changes) == fields | {0x48d0e4d-ARM}
    assert raw[0x48d0e4d-ARM:0x48d0e51-ARM] == bytes.fromhex("20010000")
    print("excerpt", SIZE, "raw differences", changes, "PC32 bytes 16 branch bytes differing 1")
    print("equal constant bytes 64/64")


def main():
    if not __debug__:
        raise RuntimeError("assertions required")
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    provenance()
    with open("artifacts/node/115/hl-node", "rb") as f:
        native, loads = target(f)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        raw, data = build(Path(tmp))
    compare(raw, data, native, loads)
    for i, j in [(1, 15), (3, 0)]:
        bad = list(loads)
        bad[i] = bytes(v ^ (k == j) for k, v in enumerate(bad[i]))
        try:
            compare(raw, data, native, bad)
        except ValueError as err:
            assert str(err) == "constant mismatch"
            print("rejected altered vector", i, "lane", j)
        else:
            raise AssertionError("corruption accepted")


if __name__ == "__main__":
    main()
