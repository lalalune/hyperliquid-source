"""RE-009 #3923. Rebuild the worker's error drop and three nested bodies. MIT."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
BASE = HERE.parent / "RE-001-i3925-vaults-error-drop"
model = runpy.run_path(str(BASE / "verify.py"))
d, u, objlib = model["d"], model["u"], model["objlib"]
OUTER, INNER, T, IO = 0x2308120, 0x230d060, 0x2311590, 0x2308f50
FREE, RESUME = 0x64df4a0, 0x63f0a50
SIZES = {OUTER: 479, INNER: 379, T: 224, IO: 209}
TABLES = {OUTER: {31: (0x5e9d98, 156), 84: (0x5ea008, 26), 253: (0x5ea070, 7)},
          INNER: {21: (0x5ea3f0, 36)}}
EDGES = {OUTER: {278: IO, 401: INNER, 426: IO, 435: IO}, INNER: {76: T, 320: T}}
NAMES = {OUTER: "node115_error_drop..Error", INNER: "node115_error_drop..Inner",
         T: "node115_error_drop..tm..T", IO: "std..io..error..Error"}


def extract(files, control):
    result = {}
    for f in files:
        obj = objlib.Object(f.read_bytes())
        for sym, idx, off, size in obj.functions:
            hits = [a for a, name in NAMES.items() if "drop_in_place$LT$" + name + "$GT$17h" in sym]
            if not hits:
                continue
            a, = hits
            assert a not in result and off == 0
            if control:
                result[a] = size
                continue
            assert size == SIZES[a], (sym, size)
            section = obj.sections[idx]["name"]
            assert section == ".text." + sym
            (_, body, _, cie, cfi, lsda), = [r for r in u.object_frames(obj, {size}) if r[0] == sym]
            assert body == obj.data[section] and len(body) == size
            fields, tables = [], {}
            for pos, k, name, sec, offset, add in objlib.relocations(obj, section):
                fields.append(dict(offset=pos, kind=k, width=4, symbol=name, addend=add))
                assert body[pos:pos+4] == bytes(4) and offset == 0
                if k != 2:
                    continue
                assert name == ".rodata." + sym == obj.sections[sec]["name"]
                table, count = TABLES[a][pos]
                first = table - min(x[0] for x in TABLES[a].values())
                assert first == add + 4
                assert len(obj.data[name]) == sum(n*4 for _, n in TABLES[a].values())
                tables[pos] = model["copies"]["table"](obj, section, name, first, first + count*4)
            assert set(tables) == set(TABLES.get(a, {}))
            result[a] = dict(symbol=sym, body=body.hex(), relocations=fields, tables=tables,
                             cie=cie.hex(), cfi=cfi.hex(), lsda=lsda.hex())
    assert result.keys() == SIZES.keys()
    return result


def builds():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        package = root / "model"
        (package / "src").mkdir(parents=True)
        for name in ("Cargo.toml", "Cargo.lock", "src/tags.rs"):
            shutil.copyfile(BASE / name, package / name)
        (package / "src/lib.rs").write_text((BASE / "src/lib.rs").read_text() +
                                            "\n" + (HERE / "inner.rs").read_text())
        env = dict(os.environ, CARGO_TARGET_DIR=str(root/"out"), CARGO_HOME=str(root/"home"),
                   CFLAGS="-g0", CARGO_BUILD_JOBS="4")

        def cargo(*args):
            cmd = ["cargo", "+1.95.0", *args]
            print(*cmd, flush=True)
            r = subprocess.run(cmd, cwd=package, env=env, stderr=subprocess.PIPE)
            if r.returncode:
                print(r.stderr.decode()[-2000:])
                r.check_returncode()

        def compile_once(label, threshold):
            cargo("rustc", "--offline", "--locked", "--release", "--", "-Ccodegen-units=1",
                  f"-Cllvm-args=-inline-cold-callsite-threshold={threshold}")
            archive = root / "out/release/libnode115_error_drop.a"
            dest = root / label
            dest.mkdir()
            members = subprocess.check_output(["ar", "t", archive], text=True).splitlines()
            files = [s for s in members if s.startswith("node115_error_drop-") and ".node115_error_drop." in s]
            assert files
            subprocess.run(["ar", "x", archive, *files], check=True, cwd=dest)
            return extract([dest / s for s in files], threshold != 80)

        records = compile_once("first", 80)
        cargo("clean", "--offline", "--locked", "--release", "-p", "node115_error_drop")
        assert records == compile_once("second", 80)
        control = compile_once("control", 45)
        assert control == {OUTER: 479, INNER: 348, T: 193, IO: 173}
        return records, control


def place(frames, rows, a):
    row = rows[a]
    body = bytearray.fromhex(row["body"])
    destinations = {}
    for field in row["relocations"]:
        p, kind, name, add = [field[x] for x in ("offset", "kind", "symbol", "addend")]
        if kind == 2:
            dest, n = TABLES[a][p]
            symbol = dest - add - 4
            table = row["tables"][p]
            assert len(table) == n
            assert all(0 <= off < len(body) for off in table)
            assert frames.read(dest, 4*n) == struct.pack(f"<{n}i", *(a + off - dest for off in table))
        else:
            assert add == -4
            if kind == 9:
                assert name == "_rjem_sdallocx"
                dest = FREE
            elif name == "_Unwind_Resume":
                assert kind == 4
                dest = RESUME
            else:
                dest = EDGES[a][p]
                assert kind == 4 and name.removeprefix(".text.") == rows[dest]["symbol"]
            symbol = dest
        destinations[hex(p)] = hex(dest)
        struct.pack_into("<i", body, p, symbol + add - (a+p))
    assert len(destinations) == len(row["relocations"]) == {OUTER:12, INNER:8, T:4, IO:5}[a]
    return body, destinations


def callers(frames):
    assert frames.get(0x22ed900)["size"] == 2125
    for pc in [0x22edbd3, 0x22ee0d1]:
        op, displacement = struct.unpack("<Bi", frames.read(pc, 5))
        assert op == 232 and pc + 5 + displacement == OUTER
    assert frames.image.relative()[FREE] == 0x635de30
    elf = ELFFile(io.BytesIO(frames.image.blob))
    jmp = frames.read(RESUME, 6)
    assert jmp[:2] == b"\xff\x25"
    slot = RESUME + 6 + struct.unpack_from("<i", jmp, 2)[0]
    plt = elf.get_section_by_name(".rela.plt")
    ref, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
    assert slot == 0x64ee178 and ref["r_info_type"] == 7
    assert elf.get_section(plt["sh_link"]).get_symbol(ref["r_info_sym"]).name == "_Unwind_Resume"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", required=True, type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = d.read_target(args.target.read_bytes())
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    assert "release: 1.95.0\n" in version and "host: x86_64-unknown-linux-gnu\n" in version
    print("RE-009 #3923 Linux x86-64 node #115", sha256(node.blob).hexdigest(), "Capstone", capstone.__version__)
    print(version.strip())
    frames = u.Frames(node)
    callers(frames)
    rows, control = builds()
    result, blob = [], b""
    for a, size in SIZES.items():
        row = rows[a]
        meta = frames.get(a)
        assert meta["size"] == size
        target = frames.read(a, size)
        code = bytes.fromhex(row["body"])
        pad = u.compare(meta, frames.read, *[bytes.fromhex(row[k]) for k in ("cie", "cfi", "lsda")])
        assert pad == (4 if a == T else 0)
        metrics = model["compare"](code, target, row["relocations"])
        assert metrics["relocation_qualified"]
        bound, dests = place(frames, rows, a)
        assert bound == target
        for i in range(size):
            corrupt = bytearray(target)
            corrupt[i] ^= 1
            assert bound != corrupt
        candidates = [v for v in node.starts if node.fde_ends[v] - v == size]
        twins = [v for v in candidates if model["compare"](code, frames.read(v, size),
                                                          row["relocations"])["relocation_qualified"]]
        assert a in twins and len(twins) == {OUTER:1, INNER:1, T:2, IO:34}[a]
        result.append(dict(row, start=a, end=a+size, fde=meta["fde"], source_length=size,
                           source_offset=len(blob), source_body_sha256=sha256(code).hexdigest(),
                           target_body_sha256=sha256(target).hexdigest(), comparison=metrics,
                           cfi_padding=pad, lsda_address=meta["lsda"], destinations=dests,
                           same_size=len(candidates), qualifying=[hex(t) for t in twins]))
        print(hex(a), hex(meta["fde"]), size, "raw", metrics["raw_equal_bytes"], "outside",
              metrics["non_relocation_bytes"], "hits", len(twins), "of", len(candidates),
              "CFI padding", pad, "LSDA", len(row["lsda"])//2, "control", control[a])
        blob += code
    table = rows[OUTER]["tables"][31]
    assert table[149-61] == 0x154
    table[149-61] = table[62-61]
    try:
        place(frames, rows, OUTER)
    except AssertionError:
        table[149-61] = 0x154
    else:
        raise AssertionError("miss redirect accepted")
    print("0x22edbd3 and 0x22ee0d1 -> 0x2308120, tag 149 -> 0x2308274")
    print("225 table entries, redirect rejected, placed byte flips rejected", len(blob))
    inputs = {k: sha256((BASE/k).read_bytes()).hexdigest()
              for k in ("Cargo.toml", "Cargo.lock", "src/lib.rs", "src/tags.rs")}
    data = dict(target_sha256=sha256(node.blob).hexdigest(), model=inputs, records=result)
    for name, raw in [("compiled.json", (json.dumps(data, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", blob)]:
        if args.write:
            (HERE/name).write_bytes(raw)
        assert (HERE/name).read_bytes() == raw, name


if __name__ == "__main__":
    main()
