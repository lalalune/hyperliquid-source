"""RE-010 #3924. HIP3 two-key set, unplaced rustc code only."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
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

WINDOW_PREFIX = "node115-hip3-key-pair-"
HARNESS = HERE.parent / "RE-010-node115-action-dispatch-logic-byte-matches/harness"
SOURCE = HERE.parent / "RE-010-node115-asset-key-try-fold/keys.rs"
START = 0x5348180
DIRECT = 0x22bbd20
FLAGS = ["--edition=2021", "-O", "-Coverflow-checks=yes"]
TYPES = ["--crate-type=rlib", "-Zshare-generics=yes", "-Ccodegen-units=16", "-Cembed-bitcode=yes"]
PROBE = ["-Csymbol-mangling-version=v0", "--crate-type=bin", "--emit=obj", "--crate-name=probe", "--cfg", "timed", "-Clto=thin",
         "-Ccodegen-units=6", "-Cllvm-args=--inline-threshold=145", "--extern", "types=libtypes.rlib"]
CENTRAL = [x.replace("codegen-units=6", "codegen-units=2") for x in PROBE]
check = unwind.require


def sha(b):
    return hashlib.sha256(b).hexdigest()


def fields(elf, sc):
    rel = elf.get_section_by_name(".rela" + elf.get_section(sc).name)
    check(rel["sh_info"] == sc, "relocation owner")
    syms = elf.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        sym = syms.get_symbol(r["r_info_sym"])
        name = sym.name or elf.get_section(sym["st_shndx"]).name
        yield dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                   symbol=name.split(".llvm.")[0], addend=r["r_addend"])


def build(deps, count=2, central=False):
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    source = SOURCE.read_text(encoding="utf-8")
    first = source.index("#[derive")
    last = source.index("/// Stand-in", first)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        out = Path(tmp)
        (out/"types.rs").write_text(source[first:last] + "pub fn order(keys:&mut [Key]) { keys.sort() }\n", encoding="utf-8")
        probe = source[:first] + "use types::{Key, Market};\n" + source[last:]
        take = "black_box(BTreeSet::<Key>::from_iter::<std::array::IntoIter<Key," + str(count) + ">> as *const ());"
        if central:
            probe = probe[:probe.index("/// Stand-in")] + "fn main() {}\n"
            probe = probe.replace("{Key, Market}", "Key").replace("{BTreeMap, BTreeSet}", "BTreeSet")
        (out/"keys.rs").write_text(probe.replace("fn main() {", "fn main() {\n    " + take), encoding="utf-8")
        rustc = ["rustc", "+1.95.0", *FLAGS]
        subprocess.run([*rustc, *TYPES, "types.rs"], cwd=out, check=True,
                       env=dict(os.environ, RUSTC_BOOTSTRAP="1"))
        flags = CENTRAL if central else PROBE
        subprocess.run([*rustc, *flags, "-Ldependency=" + str(deps),
                        "--extern", "tikv_jemallocator=" + str(lib), "keys.rs"], cwd=out, check=True)
        found = {}
        for path in sorted(out.glob("probe.probe.*.rcgu.o")):
            data = path.read_bytes()
            obj = unwind.Object(data)
            elf = ELFFile(io.BytesIO(data))
            for names, sc, off, n in obj.functions():
                for name in names:
                    if not all(token in name for token in ("8BTreeSet", "9from_iterINt", "5array4iter8IntoIter", "Kj" + str(count) + "_")):
                        continue
                    if "11try_process" in name or "GenericShunt" in name:
                        continue
                    text = elf.get_section(sc)
                    check(off == 0 and n == text.data_size, "function extent")
                    rel = list(fields(elf, sc))
                    key = name.split(".llvm.")[0]
                    check(not found, "duplicate symbol")
                    found[key] = text.data(), rel, obj.frame(sc, off)
        (name, (body, rel, frame)), = found.items()
        return name, body, rel, frame


def word(b, i):
    return struct.unpack_from("<i", b, i)[0]


# Object operand offset, callee or slot, symbol fragment, slot referent.
CALLS = [
    (0x47, 0x64df498, "12handle_error", 0x141e264),
    (0x5d, 0x64df480, "_rjem_malloc", 0x6355830),
    (0xb0, 0x64df508, "memcpy", "memcpy@GLIBC_2.14"),
    (0xda, 0x51d15f0, "27bulk_build_from_sorted_iter", None),
    (0xfd, 0x53e8770, "25insertion_sort_shift_left", None),
    (0x10d, 0x64df498, "12handle_error", 0x141e264),
    (0x11e, 0x64e4e10, "14driftsort_main", 0x36ef540),
    (0x135, 0x64df4a0, "_rjem_sdallocx", 0x635de30),
    (0x13d, 0x63f0a50, "_Unwind_Resume", None),
]


CENTRAL_CALLS = [
    (offset, {0x51d15f0: 0x243c400, 0x53e8770: 0x26c9eb0}.get(dest, dest), token, slot)
    for offset, (_, dest, token, slot) in zip(
        (0x47, 0x5d, 0xa3, 0xe1, 0x111, 0x129, 0x13a, 0x152, 0x15a), CALLS, strict=True)
]


def compare(start, code, raw, rel, bindings):
    check(len(raw) == len(code) == (350 if start == DIRECT else 321), "extent")
    stats = byte_progress.compare(raw, code, rel)
    check(stats["relocation_qualified"], "text mismatch")
    for r, (offset, dest, token, slot) in zip(rel, bindings, strict=True):
        check((r["offset"], r["kind"], r["addend"]) == (offset, 9 if slot else 4, -4), "field")
        check(token in r["symbol"] and start+offset+4+word(code, offset) == dest, "callee")
    return stats


def caller(start, site, data):
    # Start at the indirect lookup. End just after the return tag store.
    check(len(data) == 0xfc - 0xa1 and data[:2] == b"\xff\x15", "lookup")
    check(site+0xa7+word(data, 2) == 0x64e6c48, "lookup slot")
    branch = "c1030000" if start == DIRECT else "a9030000"
    spill = "f6000000" if start == DIRECT else "86000000"
    check(data[6:0x51] == bytes.fromhex(
        f"0fb704243da20100000f85{branch}"  # success discriminant
        f"0f104424080f118424{spill}0f11442410"  # first key
        "410fb6466d48c704240000000048c744240802000000"  # flag, live range 0..2
        "48c74424200600000088442428"  # second key
        "488d7b084889e6"), "pair construction")
    check(data[0x51] == 0xe8 and site+0xf7+word(data, 0x52) == start, "set call")
    check(data[0x56:] == bytes.fromhex("66c703a201"), "return tag")


def mutations(checker, body):
    for i in range(len(body)+2):
        if i < len(body):
            bad = bytearray(body)
            bad[i] ^= 1
        else:
            bad = body[:-1] if i == len(body) else body + b"\0"
        try:
            checker(bad)
        except ValueError:
            continue
        raise ValueError("accepted mutation " + str(i))


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    bodies, census = base + "/bodies.bin", base + "/census.json"
    windows = []
    for i, row in enumerate(records):
        start, end = row["start"], row["end"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), label="HIP3 two-key array to BTreeSet",
            component="foundation", dependency="rust-alloc", target="node115",
            start=start, end=end, target_body_sha256=row["target_body_sha256"],
            boundary_basis="Complete #115 FDE, HIP3 callers, rustc symbol and unwind",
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
    bodies = bytearray()
    records, callers, controls = [], [], []
    for start, sites, bindings in [(DIRECT, (0x2947ff0,), CENTRAL_CALLS),
                                   (START, (0x52564e0, 0x5256bd0), CALLS)]:
        direct = start == DIRECT
        result = build(deps, central=direct)
        check(result == build(deps, central=direct), "repeat build")
        name, raw, rel, frame = result
        want = image.frame(start)
        check(unwind.cause(frame, want) == "equal", "unwind")
        code = image.body(start, want["range"])
        stats = compare(start, code, raw, rel, bindings)
        mutations(lambda b: compare(start, b, raw, rel, bindings), code)
        for _, dest, _, slot in bindings:
            if isinstance(slot, int):
                check(image.slots[dest] == hex(slot), "slot")
            elif slot:
                lines = subprocess.check_output(
                    ["readelf", "-rW", str(ROOT / unwind.TARGET)], text=True).splitlines()
                entry, = [line.split() for line in lines if line.startswith(f"{dest:016x} ")]
                check(entry[2] == "R_X86_64_GLOB_DAT" and entry[4:] == [slot, "+", "0"], "memcpy")
            elif dest != 0x63f0a50:
                check(image.frame(dest)["range"] > 0, "callee FDE")
        check(image.slots[0x64e6c48] == "0x434fae0", "lookup target")
        for site in sites:
            size = image.frame(site)["range"]
            check(size == (1801 if direct else 1775), "caller extent")
            part = image.body(site, size)[0xa1:0xfc]
            caller(start, site, part)
            mutations(lambda b: caller(start, site, b), part)
            callers.append(dict(start=site, end=site+size, call=site+0xf2, lookup=0x434fae0,
                                offset=0xa1, target_hex=part.hex()))
        for count in (1, 3):
            sym, body, fields, other = build(deps, count, direct)
            if count == 1:
                check(len(body) == (209 if direct else 204), "one-element control")
            else:
                check(body == raw and fields == rel and other == frame, "three-element ambiguity")
            controls.append(dict(start=start, array_length=count, symbol=sym, source_hex=body.hex(), relocations=fields,
                                 frame=other, same_code=body == raw))
        record = dict(start=start, end=start+len(raw), source_offset=len(bodies), source_body_sha256=sha(raw),
                      target_body_sha256=sha(code), target_hex=code.hex(), symbol=name, relocations=rel,
                      comparison=stats, compiled_frame=frame, target_frame=want, bindings=bindings)
        records.append(record)
        bodies.extend(raw)
    rust = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    doc = dict(target_sha256=x86_115.SHA256, rust=rust, flags=FLAGS, types=TYPES, probe=PROBE,
               source_sha256=sha(SOURCE.read_bytes()), lock_sha256=sha((HARNESS/"Cargo.lock").read_bytes()),
               central=CENTRAL, records=records, controls=controls, callers=callers)
    for file, data in [("census.json", (json.dumps(doc, indent=2, default=bytes.hex)+"\n").encode()),
                       ("bodies.bin", bodies)]:
        if args.write:
            (HERE/file).write_bytes(data)
        check((HERE/file).read_bytes() == data, file)
    print(HERE.name, x86_115.SHA256, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(rust.strip())
    for row in records:
        print(hex(row["start"]), hex(row["end"]), row["comparison"]["raw_equal_bytes"],
              "raw, all", row["comparison"]["non_relocation_bytes"], "outside nine fields")
    print("Repeat equal, frames equal. Rejected 671 body and 273 caller mutations plus ten extent errors")
    print("0x29480e2, 0x52565d2 and 0x5256cc2 pass 0..2. N=1 is 209/204 bytes. N=3 is indistinguishable.")


if __name__ == "__main__":
    main()
