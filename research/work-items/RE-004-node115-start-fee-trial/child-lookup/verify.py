"""Compare child lookup and table search in the fee-trial call chain."""
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
spec = importlib.util.spec_from_file_location(
    "unwind", HERE.parents[1] / "RE-010-node115-dispatch-unwind/verify.py")
u = importlib.util.module_from_spec(spec)
spec.loader.exec_module(u)
d, require = u.d, u.require
BOUNDS = (9, "panic_bounds_check", 0x64df620, 0x1680cbf)
ADD = (9, "panic_const_add_overflow", 0x64df520, 0x1681da0)
PLAN = {
    0x4716880: ("8children17", 205, [
        (4, "4hash17", 0x4717440, None), (4, "4find17", 0x3ee6c20, None),
        (2, ".data.rel.ro", 0x6493b30, None), BOUNDS]),
    0x3ee6c20: ("4find17", 300, [
        (2, ".data.rel.ro", 0x647a958, None), ADD,
        (2, ".data.rel.ro", 0x647a970, None), ADD,
        (2, ".data.rel.ro", 0x647a850, None), BOUNDS,
        (2, ".data.rel.ro", 0x647a940, None), ADD]),
}


def build(control=False):
    # Remap vendor roots only. The compiler supplies all file names and coordinates.
    vendor = ROOT / "src"
    prefix = "/home/ubuntu/hl/code_Mainnet/z_vendor"
    paths = {"node115-risk-spot-hold-release/vendor/indexmap-2.10.0": "indexmap",
             "node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2": "hashbrown-0.15.2"}
    if control:
        paths["node115-risk-spot-hold-release/vendor/hashbrown-0.15.4"] = paths.pop(
            "node115-risk-spot-hold-reserve/vendor/hashbrown-0.15.2")
    flags = " ".join(f"--remap-path-prefix={vendor / k}={prefix}/{v}" for k, v in paths.items())
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        cwd = HERE
        if control:
            cwd = Path(tmp) / "control"
            cwd.mkdir()
            manifest = (HERE / "Cargo.toml").read_text(encoding="utf-8").replace("../../../../src", str(vendor))
            manifest = manifest.replace("hold-reserve/vendor/hashbrown-0.15.2",
                                        "hold-release/vendor/hashbrown-0.15.4")
            (cwd / "Cargo.toml").write_text(manifest, encoding="utf-8")
            (cwd / "lookup.rs").write_bytes((HERE / "lookup.rs").read_bytes())
            subprocess.run(["cargo", "+1.95.0", "generate-lockfile", "--offline", "--quiet"],
                           cwd=cwd, check=True)
        subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                        "--quiet", "--target-dir", tmp, "--", "--emit=obj"],
                       cwd=cwd, env=dict(os.environ, RUSTFLAGS=flags), check=True)
        obj, = (Path(tmp) / "release/deps").glob("probe-*.o")
        return d.Object(obj.read_bytes())


def location(obj, section, dst, frames, relative):
    (pos, kind, path, addend), = obj.relocations(section)
    require((pos, kind) == (0, 1) and addend >= 0, "location pointer")
    native = frames.read(dst, 24)
    require(obj.data[section] == native, "location record")
    _, size, line, col = struct.unpack("<QQII", native)
    source = obj.data[path][addend:addend+size]
    require(len(source) == size and source == frames.read(relative[dst], size), "source file")
    return [hex(dst), hex(relative[dst]), d.digest(source), size, line, col]


def measure(obj, frames):
    relative = frames.image.relative()
    records = []
    for va, (pattern, size, plan) in PLAN.items():
        native = frames.get(va)
        require(native["size"] == size, "target FDE length")
        target = frames.read(va, size)
        (symbol, body, _, cie, cfi, lsda), = [
            row for row in u.object_frames(obj, {size}) if pattern in row[0]]
        pad = u.compare(native, frames.read, cie, cfi, lsda)
        placed = bytearray(body)
        fields, locations = [], []
        for (i, kind, name, a), (want, label, dst, held) in zip(
                obj.relocations(".text." + symbol), plan, strict=True):
            require(kind == want and label in name and a == -4, "unexpected relocation")
            require(body[i:i+4] == bytes(4), "object operand")
            if kind == 4:
                require(dst in frames.at and name in obj.data, "direct call")
                if dst == 0x3ee6c20:
                    require(len(obj.data[name]) == 300, "search body")
            elif kind == 9:
                require(relative[dst] == held, "panic slot")
            else:
                locations.append(location(obj, name, dst, frames, relative))
            struct.pack_into("<i", placed, i, dst - va - i + a)
            fields.append(dict(offset=i, width=4, kind=kind, symbol=name, addend=a, va=hex(dst)))
        require(placed == target, "placed body")
        result = d.compare(body, target, fields)
        require(result["relocation_qualified"], "raw comparison")
        for i in range(size):
            placed[i] ^= 1
            require(placed != target, "missed corruption")
            placed[i] ^= 1
        records.append(dict(start=hex(va), size=size, symbol=symbol, comparison=result,
                            source=body.hex(), target=target.hex(), source_sha256=d.digest(body),
                            target_sha256=d.digest(target), fields=fields, locations=locations,
                            cie=cie.hex(), cfi=cfi.hex(), padding_delta=pad,
                            lsda=lsda and lsda.hex(), rejected_byte_changes=size))
    require(records[0]["fields"][1]["symbol"] == ".text." + records[1]["symbol"], "callee")
    return records


def main():
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    print("RE-004 #3913 node115", d.SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
    obj = build()
    rows = measure(obj, frames)
    hash_section = rows[0]["fields"][0]["symbol"]
    print("hash helper extent (object, target)", len(obj.data[hash_section]),
          frames.get(0x4717440)["size"])
    wrong = build(control=True)
    try:
        measure(wrong, frames)
    except ValueError as error:
        require(str(error) == "location record", "unexpected version control failure")
        print("hashbrown 0.15.4 rejected at", error)
    else:
        raise ValueError("wrong version accepted")
    for row in rows:
        for field in row["fields"]:
            if field["kind"] == 2:
                loc = field["symbol"]
                data = obj.data[loc]
                obj.data[loc] = data[:16] + bytes([data[16] ^ 1]) + data[17:]
                try:
                    measure(obj, frames)
                except ValueError as error:
                    require(str(error) == "location record", "wrong failure")
                else:
                    raise ValueError("changed line accepted")
                obj.data[loc] = data
                print("line corruption rejected", field["va"])
    require(rows == measure(build(), frames), "independent rebuild")
    for row in rows:
        print(json.dumps(row, sort_keys=True))
    for call in (0x51335f7, 0x5133787):
        opcode, disp = struct.unpack("<Bi", frames.read(call, 5))
        require(opcode == 0xe8 and call + 5 + disp == 0x4716880, "trial caller")
        print(hex(call), frames.read(call, 5).hex(), "-> 0x4716880")


if __name__ == "__main__":
    main()
