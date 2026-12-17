"""RE-010 #3924. Place the SystemBole frame records and audit cleanup coverage."""
from bisect import bisect_left
import json
from pathlib import Path
import struct
import subprocess
import tempfile

from verify import HERE, d, evm, inputs, require, verify


def record(blob, off):
    length, = struct.unpack_from("<I", blob, off)
    raw = blob[off:off + 4 + length]
    require(len(raw) == 4 + length, "short frame")
    return raw


def extract(obj, row):
    sym = row["symbol"]
    name = ".text." + sym
    code = obj.data[name]
    require(d.digest(code) == row["source_body_sha256"], "wrong Rust body")
    refs = list(obj.relocations(".eh_frame"))
    pc, = [pos for pos, k, label, add in refs if (k, label, add) == (2, name, 0)]
    blob = obj.data[".eh_frame"]
    pos = pc - 8
    frame = record(blob, pos)
    common = pos + 4 - struct.unpack_from("<I", frame, 4)[0]
    cie = record(blob, common)
    table = None
    if row["family"] == "central":
        section = ".gcc_except_table." + sym
        require((pc + 9, 2, section, 0) in refs, "LSDA binding")
        require((common + 19, 2, "DW.ref.rust_eh_personality", 0) in refs, "personality")
        table = obj.data[section]
    else:
        require(frame[16] == 0 and ".gcc_except_table." + sym not in obj.data, "inner LSDA")
    return cie, frame, table


def build(rows):
    # Reuse the locked release dependency set built by verify.py --rebuild.
    work = evm.ROOT / "work"
    deps = work / evm.HERE.name / "target/release/deps"
    args = ["rustc", "+1.95.0", *evm.FLAGS, "-L", f"dependency={deps}"]
    for name in ("eq_lib", "indexmap", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    result = {}
    for crate in evm.CRATES:
        with tempfile.TemporaryDirectory(dir=work) as tmp:
            out = Path(tmp)
            for name, raw in inputs().items():
                (out / name).write_bytes(raw)
            subprocess.run([*args, "--crate-name", crate, "main.rs"], cwd=out, check=True)
            for path in out.glob(f"{crate}.{crate}.*.rcgu.o"):
                obj = d.Object(path.read_bytes())
                for row in rows:
                    if row["crate"] == crate and ".text." + row["symbol"] in obj.data:
                        key = row["family"]
                        require(key not in result, "duplicate Rust section")
                        result[key] = extract(obj, row)
    require(set(result) == {"central", "direct", "timed"}, "incomplete frame set")
    return result


def compare(node, row, source):
    base = row["start"]
    header = node.named[".eh_frame_hdr"]["address"]
    hdr = node.offset(header)
    require(node.blob[hdr:hdr+4] == bytes.fromhex("011b033b"), "header encoding")
    slot = hdr + 12 + 8 * bisect_left(node.starts, base)
    key, delta = struct.unpack_from("<ii", node.blob, slot)
    require(header + key == base, "header key")
    fde = header + delta
    common = 0x103d604 if source[2] is not None else 0xca6ed8
    cie, frame = map(bytearray, source[:2])
    require(struct.unpack_from("<iI", frame, 8) == (0, row["length"]), "Rust frame extent")
    struct.pack_into("<Ii", frame, 4, fde + 4 - common, base - fde - 8)
    if source[2] is not None:
        require(cie[19:23] == bytes(4) and frame[16:21] == b"\x04" + bytes(4), "RELA fields")
        struct.pack_into("<i", cie, 19, 0x64efa28 - common - 19)
        struct.pack_into("<i", frame, 17, 0x26cdb4 - fde - 17)
        offset = node.offset(0x26cdb4)
        require(len(source[2]) == 40 and node.blob[offset:offset+40] == source[2], "LSDA")
    require(record(node.blob, node.offset(common)) == cie, "CIE")
    require(record(node.blob, node.offset(fde)) == frame, "FDE")
    return dict(cie=hex(common), fde=hex(fde), placed_frame=frame.hex(), placed_cie=cie.hex(),
                object_frame=source[1].hex(), object_cie=source[0].hex())


def audit(table, row):
    require(table[:5] == bytes.fromhex("ff9b21011c") and table[33:] == b"\x7f" + bytes(6),
            "action and type table")
    stream = iter(table[5:33])

    def uleb():
        n = 0
        for shift in range(0, 35, 7):
            byte = next(stream)
            n |= (byte & 127) << shift
            if byte < 128:
                return n
        raise ValueError("oversized ULEB")

    ranges = []
    for _ in range(5):
        a = uleb()
        ranges.append((a, a + uleb(), uleb(), uleb()))
    require(next(stream, None) is None and ranges == [
        (0, 0x28f, 0, 0), (0x28f, 0x2a7, 0x53e, 0), (0x2a7, 0x541, 0, 0),
        (0x541, 0x54e, 0x556, 1), (0x54e, 0x55c, 0, 0)], "coverage")
    code = bytes.fromhex((HERE / "rebuilt.hex").read_text())
    body = code[row["source_offset"]:][:row["length"]]
    ops = d.decode(body, 0)
    require({0x53e, 0x556} <= ops.keys(), "landing boundaries")
    protected = []
    for ins in ops.values():
        if ins.mnemonic != "call":
            continue
        end = ins.address + ins.size
        pad, = [p for a, b, p, _ in ranges if a <= ins.address and end <= b]
        if pad:
            ref, = [r for r in row["relocations"] if r["offset"] == end - 4]
            protected.append((ins.address, pad, ref["symbol"]))
    require([(pc, pad) for pc, pad, _ in protected] == [(0x2a2, 0x53e), (0x549, 0x556)]
            and "check1" in protected[0][2] and "4drop" in protected[1][2], "cleanup calls")
    return ranges


def main():
    verify(rebuild=True)
    rows = json.loads((HERE / "records.json").read_text())["records"]
    node = d.read_target(d.NODE.read_bytes())
    require(node.relative()[0x64efa28] == 0x5cad7b0, "personality slot")
    node.exact_fde(0x5cad7b0)
    built = build(rows)
    require(built == build(rows), "frame build drift")
    print("SystemBole", d.SHA, "two identical builds")
    for row in rows:
        key = row["family"]
        parts = built[key]
        print(key, json.dumps(compare(node, row, parts)))
        if parts[2]:
            print("LSDA", parts[2].hex(), audit(parts[2], row))
        for index, off in [(0, 8), (1, 21)] + ([(2, 12)] if parts[2] else []):
            bad = list(parts)
            changed = bytearray(bad[index])
            changed[off] ^= 1
            bad[index] = bytes(changed)
            try:
                compare(node, row, bad)
            except ValueError as err:
                require(str(err) == ("CIE", "FDE", "LSDA")[index], "wrong refusal")
            else:
                raise ValueError("corruption accepted")
    print("7 CIE, FDE and LSDA mutations rejected")


if __name__ == "__main__":
    main()
