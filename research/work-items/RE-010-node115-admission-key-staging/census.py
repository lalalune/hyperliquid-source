"""RE-010 #3924. Follow ten admission collectors through Vec to Map::try_fold."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress
import unwind_compare_115 as unwind
import x86_115

check = unwind.require
WINDOW_PREFIX = "node115-admission-key-staging-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SOURCE = HERE.parent / "RE-010-node115-asset-key-try-fold/keys.rs"
SETS = HERE.parent / "RE-001-i3917-bridge-selection-sets"
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=16",
         "-Clto=thin", "--crate-type=bin", "--crate-name=probe", "--emit=obj", "--cfg", "timed"]
# try_process, BTreeSet, Vec, Map, input stride (0 for array)
PATHS = [
    (0x50f9720, 0x5345f40, 0x5b96280, 0x54415b0, 0),
    (0x50fba80, 0x5346220, 0x5b6e290, 0x5441220, 0),
    (0x50f9480, 0x5346940, 0x5b85400, 0x543f600, 16),
    (0x50f9e10, 0x5346ee0, 0x5b73f30, 0x5440590, 56),
    (0x50fa0d0, 0x5345600, 0x5b9c710, 0x543f990, 56),
    (0x50fa240, 0x5347370, 0x5b7d530, 0x5440750, 80),
    (0x50fa3b0, 0x5347ce0, 0x5b73840, 0x5441060, 80),
    (0x50fae20, 0x5346320, 0x5b8d520, 0x543f2c0, 20),
    (0x50fb250, 0x53482d0, 0x5b77870, 0x5440910, 20),
    (0x50fb610, 0x5347860, 0x5b96100, 0x5441770, 16),
]
FREE = ("_rjem_sdallocx", 0x64df4a0, 0x635de30)
RESUME = ("_Unwind_Resume", None, 0x63f0a50)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def objects(files, markers):
    functions = {}
    for path in sorted(files):
        data = path.read_bytes()
        obj = unwind.Object(data)
        elf = ELFFile(io.BytesIO(data))
        for names, sec, off, size in obj.functions():
            for name in names:
                if not any(m in name for m in markers):
                    continue
                section = elf.get_section(sec)
                check(off == 0 and size == section.data_size, "function extent")
                rel = elf.get_section_by_name(".rela" + section.name)
                check(rel["sh_info"] == sec, "relocation section")
                syms = elf.get_section(rel["sh_link"])
                fields = [dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                               addend=r["r_addend"],
                               symbol=syms.get_symbol(r["r_info_sym"]).name.split(".llvm.")[0])
                          for r in rel.iter_relocations()]
                check(name not in functions, "duplicate rustc symbol")
                functions[name] = section.data(), fields, obj.frame(sec, off)
    return functions


def build(deps):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        subprocess.run(["rustc", "+1.95.0", *FLAGS, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), str(SOURCE)], cwd=out, check=True)
        vecs = objects(out.glob("probe.probe.*.rcgu.o"), ["8try_fold", "SpecFromIter"])
        # Adapt the existing four-word collection probe in a scratch copy only.
        probe = out / "probe"
        shutil.copytree(SETS / "probe", probe, ignore=shutil.ignore_patterns("target"))
        for file, pattern in [("main.rs", r"(key_[a-h]) 4"), ("sets.rs", r"(Key,) 4;")]:
            src = probe / "sets/src" / file
            text, count = re.subn(pattern, lambda m: m[0].replace(" 4", " 5"), src.read_text(encoding="utf-8"))
            check(count == 8, "iterator widths")
            src.write_text(text, encoding="utf-8")
        env = dict(os.environ, RUSTC_BOOTSTRAP="1", RUSTC_WRAPPER=str(SETS / "share-generics.sh"),
                   RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j", "4", "--quiet", "--release", "--offline",
                        "--locked", "--manifest-path", str(probe / "Cargo.toml"), "-p", "sets",
                        "--bin", "sets", "--target-dir", str(out), "--", "-Csave-temps",
                        "-Ccodegen-units=5"], env=env, cwd=ROOT, check=True)
        sets = objects(out.glob("release/deps/sets-*.sets.*.rcgu.o"), ["8BTreeSet"])
        return vecs, {n: f for n, f in sets.items() if "9from_iter" in n}


def specification(path, kind):
    outer, tree, vec, fold, stride = path
    if kind == "set":
        calls = [(0x31, "12SpecFromIter", None, vec),
                 (0x73, "27bulk_build_from_sorted_iter", None, 0x51d15f0),
                 (0x9f, *FREE), (0xbd, "25insertion_sort_shift_left", None, 0x53e8770),
                 (0xd0, "14driftsort_main", 0x64e4e10, 0x36ef540),
                 (0xf1, *FREE), (0xf9, *RESUME)]
        return tree, 253, calls, [(0, 195, 0, 0), (195, 17, 217, 0), (212, 41, 0, 0)]
    if kind == "fold":
        a = 0 if stride else 1
        return fold, 444+a, [(0x4f if a else 0x42, "resolve", 0x64e5b38, 0x46aac00),
                             (0xee+a, "drop_in_place", None, 0x5630000), (0x1b8+a, *RESUME)], None
    d = 0 if stride else 16
    calls = [(0x23, "8try_fold", None, fold), (0x60, "_rjem_malloc", 0x64df480, 0x6355830),
             (0xda+d, "8try_fold", None, fold), (0x114+d, "do_reserve_and_handle", None, 0x5963a10),
             (0x14e+d, "12handle_error", 0x64df498, 0x141e264), (0x16c+d, *FREE),
             (0x174+d, *RESUME)]
    return vec, 376+d, calls, [(0, 202+d, 0, 0), (202+d, 78, 338+d, 0), (280+d, 96, 0, 0)]


def compare(spec, raw, fields, target):
    start, size, calls, _ = spec
    check(len(raw) == len(target) == size and len(fields) == len(calls), "extent or count")
    for r, (i, name, slot, dest) in zip(fields, calls):
        check((r["offset"], r["width"], r["kind"], r["addend"]) ==
              (i, 4, 9 if slot else 4, -4), "field")
        check(name in r["symbol"] and raw[i:i+4] == bytes(4), "symbol or bytes")
        op = b"\xff\x15" if slot else b"\xe8"
        check(raw[i-len(op):i] == op, "call opcode")
        check(start + i + 4 + struct.unpack_from("<i", target, i)[0] == (slot or dest), "redirect")
    stats = byte_progress.compare(raw, target, fields)
    check(stats["relocation_qualified"], "non-relocation difference")
    return stats


def bindings(image):
    elf = ELFFile(io.BytesIO(image.data))
    dyn = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    for path in PATHS:
        for kind in ("set", "vec", "fold"):
            for _, _, slot, dest in specification(path, kind)[2]:
                if slot:
                    r = dyn[slot]
                    check((r["r_info_type"], r["r_info_sym"], r["r_addend"]) == (8, 0, dest), "GOT")
                if dest != RESUME[-1]:
                    check(image.frame(dest)["range"] > 0, "callee FDE")
    plt = RESUME[-1]
    stub = elf.get_section_by_name(".plt")
    pos = plt - stub["sh_addr"]
    check(0 <= pos < stub.data_size-5 and stub.data()[pos:pos+6] ==
          b"\xff\x25" + struct.pack("<i", 0x64ee178-plt-6), "resume stub")
    table = elf.get_section_by_name(".rela.plt")
    jump, = [r for r in table.iter_relocations() if r["r_offset"] == 0x64ee178]
    check(jump["r_info_type"] == 7 and elf.get_section(table["sh_link"]).get_symbol(
        jump["r_info_sym"]).name == "_Unwind_Resume", "resume symbol")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for outer, tree, vec, fold, stride in PATHS:
        body = image.body(fold, image.frame(fold)["range"])
        if stride:
            check(body[0x1a:0x1e] == bytes([0x48, 0x8d, 0x48, stride]), "slice advance")
        else:
            check(len(body) == 445, "array fold")
        for va, off, dst in [(outer, 0x3b, tree), (tree, 0x27 if stride else 0x30, vec)]:
            code = image.body(va, image.frame(va)["range"])
            ins = {a-va: (n, op, arg) for a, n, op, arg in decoder.disasm_lite(code, va)}
            check(ins[off] == (5, "call", hex(dst)), "caller")


def select(image, functions, path):
    # Resolve the otherwise indistinguishable Vec copies by their exact fold symbol.
    spec = specification(path, "fold")
    hits = []
    for name, (raw, fields, _) in functions.items():
        if "SpecFromIter" not in name or len(fields) != 7:
            continue
        fold = fields[0]["symbol"]
        check(fold == fields[2]["symbol"], "different first and loop folds")
        body, reloc, _ = functions[fold]
        try:
            stats = compare(spec, body, reloc, image.body(*spec[:2]))
        except ValueError:
            continue
        hits.append((name, dict(symbol=fold, comparison=stats, fields=reloc, bindings=spec[2])))
    hit, = hits
    return hit


def record(image, path, kind, offset, symbol, rebuilt, witness):
    spec = specification(path, kind)
    start, size, calls, sites = spec
    raw, fields, frame = rebuilt
    target = image.body(start, size)
    want = image.frame(start)
    result = unwind.cause(frame, want)
    check(want["range"] == size and result in ("equal", "padding"), "unwind")
    check(want["sites"] == sites, "landing pad")
    for key in ("cie", "cfa", "lsda"):
        bad = dict(want)
        bad[key] = bytes([want[key][0] ^ 1]) + want[key][1:]
        check(unwind.cause(frame, bad) not in ("equal", "padding"), "frame control")
    stats = compare(spec, raw, fields, target)
    for bad in (target[:-1], target + b"\0"):
        try:
            compare(spec, raw, fields, bad)
        except ValueError:
            continue
        raise ValueError("accepted wrong extent")
    for i in range(size):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            compare(spec, raw, fields, bad)
        except ValueError:
            continue
        raise ValueError("accepted mutation at " + hex(i))
    return dict(start=start, end=start+size, source_offset=offset, source_body_sha256=sha(raw),
                target_body_sha256=sha(target), target_hex=target.hex(), symbol=symbol, kind=kind,
                fold=witness, relocations=fields, bindings=calls, path=path, unwind=result,
                compiled_frame=frame, target_frame=want, comparison=stats)


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        # Keep the full comparison and the existing registrations on main.
        if start in {0x5b73840, 0x5b9c710}:
            continue
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="Admission key " + row["kind"] + " collection",
            component="foundation", dependency="rust-alloc", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, collector calls, rustc symbol and unwind",
            source_kind="Rust 1.95.0 alloc specialization", evidence=census,
            source=dict(path=bodies, encoding="binary", offset=row["source_offset"], length=end-start,
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=census, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={bodies: bodies_sha, census: census_sha})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    check(sha(image.data) == x86_115.SHA256, "node")
    target = ROOT / "work/RE-010-node115-evm-handlers/target"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--release", "--locked",
                    "-j", "4", "-p", "ad_val_ref"], cwd=HARNESS, check=True,
                   env=dict(os.environ, CARGO_TARGET_DIR=str(target)))
    deps = target / "release/deps"
    payload, records = b"", []
    functions, sets = build(deps)
    check((functions, sets) == build(deps), "repeat build")
    bindings(image)
    chosen = []
    for path in PATHS:
        name, witness = select(image, functions, path)
        chosen.append((path, "vec", name, functions[name], witness))
    check(len({r[2] for r in chosen}) == 10, "duplicate Vec")
    for path, key in zip(PATHS[:2], ("4KeyAKj5_", "4KeyBKj5_"), strict=True):
        name, = [n for n in sets if key in n]
        chosen.append((path, "set", name, sets[name], None))
    for path, kind, name, rebuilt, witness in sorted(chosen, key=lambda r: specification(*r[:2])[0]):
        records.append(record(image, path, kind, len(payload), name, rebuilt, witness))
        payload += rebuilt[0]
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    inputs = [SOURCE, HARNESS / "Cargo.lock", SETS / "share-generics.sh"]
    inputs.extend(p for p in sorted((SETS / "probe").rglob("*"))
                  if p.is_file() and p.suffix in (".rs", ".lock", ".toml") and "target" not in p.parts)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS,
               inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in inputs}, records=records)
    for name, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()),
                       ("bodies.bin", payload)]:
        if args.write:
            (HERE/name).write_bytes(data)
        check((HERE/name).read_bytes() == data, name)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    for row in records:
        start, end = row["start"], row["end"]
        print(" ".join(map(hex, row["path"][:4])), row["kind"], hex(start), hex(end),
              row["comparison"]["raw_equal_bytes"], "raw equal,", end-start-28,
              "equal outside seven fields, unwind", row["unwind"])
    print("Two identical builds,", len(payload), "byte mutations,", 2*len(records), "bad extents and", 3*len(records),
          "metadata mutations rejected")


if __name__ == "__main__":
    main()
