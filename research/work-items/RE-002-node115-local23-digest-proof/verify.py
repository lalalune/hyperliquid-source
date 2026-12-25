"""Offline #115 digest cursor ABI and incoming PLT32 checks. Run at repo root."""
import hashlib
import json
import struct
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run with assertions enabled")

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
D, H, F = 0x159eb70, 0x15b4550, 0x15cb480
FDE = {D: 0xcb97a8, H: 0xcba01c, F: 0xcba76c}
db = Path("src/node115-db/vendor")
l1 = Path("src/node115-l1-block-number-precompile/vendor")


def source(path, *markers):
    data = path.read_bytes()
    for marker in markers:
        assert marker in data.decode(), (path, marker)
    print(path, hashlib.sha256(data).hexdigest())


def candidates():
    for root, version, api, dep in [(db, "0.10.7", "core_api", "0.10"),
                                    (l1, "0.11.3", "block_api", "0.12")]:
        crate = root / ("digest-" + version)
        source(crate / "Cargo.toml", 'name = "digest"', f'version = "{version}"',
               f'[dependencies.block-buffer]\nversion = "{dep}"')
        source(crate / "src" / (api + ".rs"), "pub type Buffer<S> =",
               "BlockBuffer<<S as BlockSizeUser>::BlockSize, <S as BufferKindUser>::BufferKind>")
        source(crate / "src" / api / "ct_variable.rs", "type BufferKind = T::BufferKind;",
               "type BlockSize = T::BlockSize;")
    source(db / "digest-0.10.7/src/core_api/wrapper.rs",
           "core.finalize_fixed_core(buffer, out);\n        core.reset();\n        buffer.reset();")
    source(db / "sha2-0.10.9/src/core_api.rs", "type BlockSize = U64;",
           "type BufferKind = Eager;", "buffer.get_pos() as u64 + bs * self.block_len")
    source(db / "block-buffer-0.10.4/src/lib.rs", "buffer: Block<BlockSize>,\n    pos: u8,",
           "let pos = self.pos as usize;", "self.pos = pos as u8;")
    source(l1 / "block-buffer-0.12.2/src/sealed.rs", "impl Sealed for super::Eager {\n    type Pos = ();",
           "buf_ptr.add(N::USIZE - 1)", "ptr::read(last_byte_ptr)", "ptr::write(last_byte_ptr, val as u8)")


def windows():
    rows = json.loads(Path("research/byte-windows/dep-vendored-crates-01.json").read_bytes())["windows"]
    bodies = {}
    with open("artifacts/node/115/hl-node", "rb") as stream:
        assert hashlib.file_digest(stream, "sha256").hexdigest() == NODE
        print("node115", NODE)
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        eh = elf.get_section_by_name(".eh_frame")
        frames = eh.data()
        # Common zR CIE with signed 4-byte PC-relative start.
        assert frames[:17].hex() == "1400000000000000017a5200017810011b"
        for va, fde in FDE.items():
            row, = [w for w in rows if w["target"] == "node115" and w["start"] == va]
            off = fde - eh["sh_addr"]
            cie, delta, n = struct.unpack_from("<IiI", frames, off + 4)
            assert off + 4 == cie and fde + 8 + delta == va and va + n == row["end"]
            assert 0 <= va - text["sh_addr"] <= text["sh_size"] - n
            stream.seek(text["sh_offset"] + va - text["sh_addr"])
            target = stream.read(n)
            s = row["source"]
            with open(s["path"], "rb") as src:
                src.seek(s["offset"])
                build = src.read(n)
            assert len(build) == len(target) == n
            assert hashlib.sha256(build).hexdigest() == s["body_sha256"]
            assert hashlib.sha256(target).hexdigest() == row["target_body_sha256"]
            diff = {i for i in range(n) if build[i] != target[i]}
            print(f"{va:#x} FDE={fde:#x} raw={n-len(diff)}/{n}", "build", s["body_sha256"],
                  "target", row["target_body_sha256"])
            if va == F:
                rel = row["relocations"]
                entries = json.loads(Path(rel["path"]).read_bytes())
                for key in rel["pointer"]:
                    entries = entries[key]
                assert len(entries) == 24
                assert diff == {r["offset"] + j for r in entries for j in range(r["width"])}
                fields = [r["offset"] for r in entries if r["kind"] == 4]
                assert fields == [100, 619, 1490]
                assert all(r["addend"] == -4 and r["width"] == 4 for r in entries if r["kind"] == 4)
                placed = bytearray(build)
                for pos in fields:
                    assert build[pos-1:pos+4] == bytes.fromhex("e800000000")
                    placed[pos:pos+4] = struct.pack("<i", H - (F + pos + 4))
                    assert target[pos:pos+4] == placed[pos:pos+4]
                equal = sum(a == b for a, b in zip(placed, target))
                assert equal == 1473
                print(f"fill_bytes PLT32 {fields} -> {H:#x} placed={equal}/{n} remaining={n-equal}")
                print("fill_bytes differing ranges (offset,width)", [(r["offset"],r["width"]) for r in entries])
            else:
                assert not diff
            bodies[va] = target
    return bodies


def trace(bodies, verbose):
    decoded = {}
    for va, body in bodies.items():
        ins = list(Cs(CS_ARCH_X86, CS_MODE_64).disasm(body, va))
        assert sum(i.size for i in ins) == len(body)
        decoded.update({i.address: bytes(i.bytes) for i in ins})

    def field(addr, prefix, size=0, suffix=""):
        raw = decoded[addr]
        p, q = bytes.fromhex(prefix), bytes.fromhex(suffix)
        assert raw.startswith(p) and raw.endswith(q) and len(raw) == len(p) + size + len(q)
        if verbose:
            print(f"{addr:#x}", raw.hex())
        return int.from_bytes(raw[len(p):len(p)+size], "little", signed=True)

    for addr, dest in [(0x15cb4e3,H), (0x15cb6ea,H), (0x15cba51,H),
                       (0x15b45e8,D), (0x15b47f8,D)]:
        assert addr + 5 + field(addr, "e8", 4) == dest, "direct edge"
    field(0x15cb491, "4889fb")  # RBX = fill_bytes receiver
    outer = field(0x15cb4dc, "488d7b", 1)
    field(0x15cb4e0, "4889e6")
    read = field(0x15cb538, "0fb6ab", 4)
    base = field(0x15cb53f, "488d83", 4)
    field(0x15cb546, "488d3c28")
    field(0x15cb54a, "4883fd20")
    assert 0x15cb554 + field(0x15cb54e, "0f82", 4) == 0x15cb4b0
    field(0x15cb4be, "4883cd20")
    write = field(0x15cb4c9, "4088ab", 4)
    field(0x15b4564, "4989fe")  # R14 = reset receiver
    core = field(0x15b45bc, "4d8da6", 4)
    buf = field(0x15b45d6, "498db6", 4)
    field(0x15b45dd, "488d942480000000")
    field(0x15b45e5, "4c89e7")
    reset = field(0x15b4616, "41c686", 4, "00")
    count = field(0x159eb7d, "488b47", 1)
    field(0x159eb9e, "4989f7")  # R15 = buffer
    pos = field(0x159eba4, "440fb66e", 1)
    clear = field(0x159ec3f, "41c647", 1, "00")
    assert outer + buf == base and core + count + 8 == buf
    assert read == write == outer + reset == base + pos == base + clear, "cursor disagreement"
    assert pos == 64 and pos != 63
    if verbose:
        print(f"receiver +{outer:#x} core +{outer+core:#x} buffer +{base:#x} cursor +{read:#x}")
        print("U64 eager cursor: +64 compatible, +63 excluded")


candidates()
bodies = windows()
trace(bodies, True)
for addr, value, reason in [(0x159eba8, 63, "cursor disagreement"), (0x15cb4e4, 0x69, "direct edge")]:
    va = max(v for v in bodies if v <= addr)
    copy = bytearray(bodies[va])
    copy[addr-va] = value
    try:
        trace({**bodies, va: bytes(copy)}, False)
    except AssertionError as exc:
        assert str(exc) == reason
        print(f"rejected {addr:#x}={value:#x} ({reason})")
    else:
        raise AssertionError("corruption survived")
