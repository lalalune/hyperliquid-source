"""RE-004 deployment error cleanup. Run from the repository root, static ELF only."""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent
BASE = Path("research/work-items/RE-001-i3925-vaults-error-drop")
helpers = runpy.run_path(str(BASE / "verify.py"))
copies, objlib = helpers["copies"], helpers["objlib"]
u, d, compare = helpers["u"], helpers["d"], helpers["compare"]
OUTER, IO, INNER, VAR = 0x50f0280, 0x50f0580, 0x50f1f40, 0x50f0ad0
SIZES = {OUTER: 755, IO: 206, INNER: 226, VAR: 74}
TABLES = {32: (0x91a410, 156), 83: (0x91a680, 26),
          367: (0x91a778, 7), 429: (0x91a6e8, 36)}
CALLS = {309: IO, 390: IO, 453: IO, 498: INNER, 574: VAR, 681: INNER}
FREE, RESUME = 0x64df4a0, 0x63f0a50


def extract(paths, control):
    rows = {}
    for path in paths:
        obj = objlib.Object(path.read_bytes())
        for row in copies["functions"](obj):
            assert OUTER not in rows
            del row["source"]
            rows[OUTER] = row
        if control:
            continue
        for sym, body, _, cie, cfi, lsda in u.object_frames(obj, {206, 226, 74}):
            a, = [key for key, n in SIZES.items() if n == len(body)]
            assert a not in rows and "drop_in_place" in sym
            fields = [dict(offset=p, kind=k, width=4, symbol=s, addend=add)
                      for p, k, s, _, _, add in objlib.relocations(obj, ".text." + sym)]
            rows[a] = dict(symbol=sym, body=body.hex(), relocations=fields,
                           cie=cie.hex(), cfi=cfi.hex(), lsda=None if lsda is None else lsda.hex())
    assert set(rows) == ({OUTER} if control else set(SIZES))
    return rows


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp).resolve()
        model = root / "model"
        (model / "src").mkdir(parents=True)
        for name in ("Cargo.toml", "Cargo.lock"):
            (model / name).write_bytes((BASE / name).read_bytes())
        tags = (BASE / "src/tags.rs").read_text()
        decl = "pub struct V34 { s: Option<String>, x: Option<X> }"
        assert tags.count(decl) == 1
        (model / "src/tags.rs").write_text(tags.replace(
            decl, "pub mod v { use super::*; " + decl + " } pub use v::V34;"))
        (model / "src/lib.rs").write_bytes((HERE / "probe.rs").read_bytes())
        env = dict(os.environ, CARGO_HOME=str(root / "home"), CARGO_TARGET_DIR=str(root / "out"),
                   CFLAGS="-g0", CARGO_BUILD_JOBS="4")
        flags = ["--release", "--offline", "--locked"]

        def cargo(cmd, *extra):
            args = ["cargo", "+1.95.0", cmd, *flags, *extra]
            print(*args, flush=True)
            result = subprocess.run(args, cwd=model, env=env, stderr=subprocess.PIPE)
            if result.returncode:
                print(result.stderr.decode()[-3000:])
                result.check_returncode()

        def objects(label, *opts):
            cargo("build", *opts)
            lib = root / "out/release/libnode115_error_drop.a"
            files = subprocess.check_output(["ar", "t", lib], text=True).splitlines()
            dest = root / label
            dest.mkdir()
            names = [s for s in files if s.startswith("node115_error_drop-") and ".node115_error_drop." in s]
            assert names
            subprocess.run(["ar", "x", lib, *names], cwd=dest, check=True)
            return extract(dest.glob("*.o"), label == "control")

        first = objects("first")
        cargo("clean", "-p", "node115_error_drop")
        assert first == objects("second")
        cargo("test")
        return first, objects("control", "--features", "control")


def bindings(frames):
    elf = ELFFile(io.BytesIO(frames.image.blob))
    assert frames.image.relative()[FREE] == 0x635de30
    branch = frames.read(RESUME, 6)
    assert branch[:2] == b"\xff\x25"
    slot = RESUME + 6 + struct.unpack_from("<i", branch, 2)[0]
    plt = elf.get_section_by_name(".rela.plt")
    jump, = [r for r in plt.iter_relocations() if r["r_offset"] == slot]
    assert slot == 0x64ee178 and jump["r_info_type"] == 7
    assert elf.get_section(plt["sh_link"]).get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume"
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for caller in (0x55cd180, 0x55cd510):
        assert frames.get(caller)["size"] == 897
        code = list(cs.disasm_lite(frames.read(caller, 897), caller))
        assert (caller + 0x336, 10, "cmp", "word ptr [rsp + 0xf0], 0x1a2") in code
        assert (caller + 0x340, 2, "je", hex(caller + 0x35f)) in code
        assert (caller + 0x342, 8, "lea", "rdi, [rsp + 0xf0]") in code
        assert (caller + 0x34a, 5, "call", hex(OUTER)) in code
        print(hex(caller + 0x34a), "drop [rsp+240] unless tag 418")


def destinations(frames, rows, a, target):
    row = rows[a]
    dests = {}
    for field in row["relocations"]:
        p, k, name = (field[key] for key in ("offset", "kind", "symbol"))
        assert 0 <= p <= len(target) - 4, "relocation field extent"
        dest = a + p + 4 + struct.unpack_from("<i", target, p)[0]
        if a == OUTER and p in TABLES:
            table, n = TABLES[p]
            assert k == 2 and dest == table
            assert field["addend"] + 4 == table - TABLES[32][0]
            assert name.startswith(".rodata." + row["symbol"] + "+")
            cells = struct.unpack(f"<{n}i", frames.read(table, n * 4))
            labels = row["data"][str(p)]["table"]
            assert labels == [table + c - a for c in cells]
            assert all(0 <= label < len(target) for label in labels)
        else:
            assert field["addend"] == -4
            if a == OUTER and p in CALLS:
                assert k == 4 and dest == CALLS[p]
                assert name.removeprefix(".text.") == rows[dest]["symbol"]
            elif name == "_Unwind_Resume":
                assert k == 4 and dest == RESUME
            else:
                assert (k, name, dest) == (9, "_rjem_sdallocx", FREE)
        dests[str(p)] = hex(dest)
    return dests


def report(rows, control):
    frames = u.Frames(d.read_target(d.NODE.read_bytes()))
    bindings(frames)
    blob = b""
    records = []
    for a, size in SIZES.items():
        row = rows[a]
        native = frames.get(a)
        target = frames.read(a, size)
        body = bytes.fromhex(row["body"])
        assert native["size"] == len(body) == size
        padding = u.compare(native, frames.read, bytes.fromhex(row["cie"]), bytes.fromhex(row["cfi"]),
                            None if row["lsda"] is None else bytes.fromhex(row["lsda"]))
        assert padding == (4 if a == INNER else 0)
        rels = row["relocations"]
        assert len(rels) == {OUTER: 16, IO: 5, INNER: 4, VAR: 2}[a]
        assert all(body[r["offset"]:r["offset"]+4] == bytes(4) for r in rels)
        result = compare(body, target, rels)
        assert result["relocation_qualified"]
        dests = destinations(frames, rows, a, target)
        for i in range(size):
            changed = bytearray(target)
            changed[i] ^= 1
            if compare(body, changed, rels)["relocation_qualified"]:
                try:
                    destinations(frames, rows, a, changed)
                except AssertionError:
                    continue
                raise AssertionError(("missed mutation", hex(a), i))
        records.append(dict(row, start=a, end=a+size, source_offset=len(blob),
                            source_body_sha256=sha256(body).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                            comparison=result, destinations=dests, fde=native["fde"], lsda_va=native["lsda"],
                            cfi_padding=padding, support_only=a != OUTER))
        print(hex(a), size, "raw", result["raw_equal_bytes"], "CFI padding delta", padding,
              "rejected", size, dests)
        blob += body
    labels = rows[OUTER]["data"]
    assert labels["83"]["table"][250 - 240] == 0x1ba
    assert labels["83"]["table"][261 - 240] == 0x60
    assert labels["429"]["table"][34] == 0x234
    assert rows[OUTER]["body"][2*0x1ba:2*0x1c0] == "5b415e415fc3"
    # A table redirection stays in bounds, but must still fail the label proof.
    labels["83"]["table"][10] = 0x60
    try:
        destinations(frames, rows, OUTER, frames.read(OUTER, SIZES[OUTER]))
    except AssertionError:
        labels["83"]["table"][10] = 0x1ba
    else:
        raise AssertionError("tag 250 redirected to tag 261")
    assert len(bytes.fromhex(control[OUTER]["body"])) == 842
    print("225 labels matched, control 842 vs 755")
    return blob, dict(target_sha256=d.SHA, records=records, control=control[OUTER])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    print("RE-004 #115", d.SHA, "capstone", capstone.__version__, flush=True)
    blob, doc = report(*build())
    for name, content in (("bodies.bin", blob), ("records.json", (json.dumps(doc, indent=2)+"\n").encode())):
        if args.write:
            (HERE / name).write_bytes(content)
        assert (HERE / name).read_bytes() == content
        print(name, sha256(content).hexdigest())
