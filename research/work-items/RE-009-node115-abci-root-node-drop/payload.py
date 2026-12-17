"""Static identification of the root node leaf payload drop 0x41d4490 as BufWriter<blake3::Hasher> Drop."""
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-maintenance-identity"))
sys.path.insert(0, str(HERE.parents[2] / "tools"))
import byte_progress
from dispatch import ROOT, Target, operands, require, sha

DROP = 0x41D4490
RUSTC = "/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/"


def main():
    t = Target()
    print("node 115", sha(t.data))
    body = t.body(DROP)
    print("0x41d4490 body bytes", len(body))
    ops = sorted((o, i, va) for o, (i, va) in operands(t.disassemble(DROP, body), DROP, DROP + len(body)).items())
    windows = byte_progress.load_registry(ROOT)["windows"]
    for off, inst, va in ops:
        dest = t.relative.get(va)
        hit = [w["id"] for w in windows if dest is not None and w["start"] <= dest < w["end"]]
        print("  +%d %s %s %s -> %s %s" % (off, hex(inst.address), inst.mnemonic, hex(va), hex(dest) if dest else None, hit))
    writer = [va for _, i, va in ops if i.mnemonic == "mov"]
    require(writer == [0x64DF510] and t.relative[0x64DF510] == 0x160B3A0, writer)
    w, = [w for w in windows if w["start"] == 0x160B3A0]
    require(w["id"] == "node115-blake3-update-160b3a0", w["id"])
    print("writer GOT 0x64df510 -> 0x160b3a0 registered as", w["id"], w["component"])
    raw = t.read(0x64C34D0, 24)
    n, line, col = struct.unpack("<QII", raw[8:])
    path = t.read(t.relative[0x64C34D0], n).decode()
    require(path == RUSTC + "library/std/src/io/buffered/bufwriter.rs" and (line, col) == (211, 29), (path, line, col))
    print("slice location 0x64c34d0:", path, line, col)
    msg = t.read(0x64820E0, 24)
    _, n2, kind = struct.unpack("<QQBxxxxxxx", msg)
    p = t.relative[0x64820E0]
    text = t.read(p, n2).decode()
    require(text == "failed to write the buffered data", text)
    print("static SimpleMessage 0x64820e0:", repr(text), "kind byte", kind)
    print("buffer at +0 (Vec<u8>), panicked byte at +0x18 tested first, writer &inner at +0x20")
    require(body[0xE:0x12] == bytes.fromhex("807f1800"), body[0xE:0x12].hex())
    print("cmp byte ptr [rdi+0x18], 0 at +0xe confirmed")


if __name__ == "__main__":
    main()
