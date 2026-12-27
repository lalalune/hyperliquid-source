"""Verify three independent unlinked pretty JSON array instances and their u64 writers."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
ROOT = Path.cwd()
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object, cause, load_target, require, same_code

TRIPLE = "x86_64-unknown-linux-gnu"
CASES = {
    0x22F7460: (0x2CACA90, 0x60EC25, 0x644DD98),
    0x22F7ED0: (0x2E06970, 0x616EED, 0x6451AA0),
    0x22F8440: (0x25FBA40, 0x5F1383, 0x6433598),
}
SITES = {
    **dict.fromkeys((141, 397, 553, 595, 637, 678, 715), (4, "21do_reserve_and_handle", 0x231E050)),
    **dict.fromkeys((186, 265, 330, 473), (9, "memcpy", 0x64DF508)),
    **dict.fromkeys((216, 422), (4, "4itoay", None)),
    506: (4, "14SerializeTuple3end", 0x2331920),
    739: (2, "rel.ro.", 0x642DC00),
    745: (9, "24panic_const_add_overflow", 0x64DF520),
}
HELPER = {
    **dict.fromkeys((37, 232, 262), (2, ".rodata.", None)),
    **dict.fromkeys((299, 312), (2, "rel.ro.", None)),
    305: (9, "24panic_const_sub_overflow", 0x64DF848),
    318: (9, "24panic_const_add_overflow", 0x64DF520),
}
DIGITS = "".join(f"{i:02}" for i in range(100)).encode()


def fields(sites):
    return tuple((p, 4) for p in sorted(sites))


def data(image, section, address, n):
    at = image._offset(section, address)
    return image.data[at:at+n]


def location(image, addr, pointer, suffix, line, col):
    name = b"/home/ubuntu/hl/code_Mainnet/z_vendor/" + suffix
    require(image.slots[addr] == hex(pointer), "location pointer")
    require(struct.unpack("<QQII", data(image, ".data.rel.ro", addr, 24)) == (0, len(name), line, col),
            "source coordinates")
    require(data(image, ".rodata", pointer, len(name)) == name, "source path")


def compare(image, va, body, sites, bindings):
    n = len(body)
    require(image.fdes[va]["end"] == va + n, "target FDE extent")
    target = image.body(va, n)
    require(same_code(body, fields(sites), target), "non-relocation mismatch")
    rows = []
    for p, (kind, name, fixed) in sorted(sites.items()):
        address = fixed if fixed else bindings[p]
        require(body[p:p+4] == bytes(4), "unlinked field")
        require(va + p + 4 + struct.unpack_from("<i", target, p)[0] == address, "wrong destination")
        if kind == 4:
            require(address in image.fdes, "no callee FDE")
        rows.append(dict(offset=p, width=4, kind=kind, addend=-4, symbol=name, target_va=address))
    return dict(start=va, end=va+n, bytes=n, relocations=rows,
                source_offset=0 if sites is SITES else 749, source_length=n,
                source_body_sha256=sha256(body).hexdigest(), target_body_sha256=sha256(target).hexdigest(),
                raw_equal_bytes=sum(x == y for x, y in zip(target, body)), non_relocation_bytes=n-4*len(sites))


def records(image, blob):
    require(len(blob) == 1071, "body lengths")
    syms = list(image._symtab(".dynsym", ".dynstr"))
    rel = image.secs[".rela.dyn"]
    dynamic = image.data[rel["offset"]:rel["offset"] + rel["size"]]
    slot, = [(syms[info >> 32][0], info & 0xffffffff, add)
             for at, info, add in struct.iter_unpack("<QQq", dynamic) if at == 0x64DF508]
    require(slot == ("memcpy", 6, 0), "memcpy GLOB_DAT")
    for addr, dest in [(0x64DF520, 0x1681DA0), (0x64DF848, 0x1681E40)]:
        require(image.slots[addr] == hex(dest) and dest in image.fdes, "overflow GOT")
    location(image, 0x642DC00, 0x449AD3, b"serde_json/src/ser.rs", 1979, 9)
    rows = []
    for va, (writer, table, loc) in CASES.items():
        row = compare(image, va, blob[:749], SITES, {216: writer, 422: writer})
        row["helper"] = compare(image, writer, blob[749:], HELPER,
                                {37: table, 232: table, 262: table, 299: loc, 312: loc})
        require(data(image, ".rodata", table, 200) == DIGITS, "digit table")
        location(image, loc, 0x43EB44, b"itoa/src/lib.rs", 224, 1)
        rows.append(row)
    return dict(records=rows)


def compiled(o, symbol, sites, image, addresses):
    (name, sec, offset, size), = [(name, sec, offset, size) for names, sec, offset, size in o.functions()
                                  for name in names if symbol in name]
    code, rels = o.body(sec, offset, size)
    require(offset == 0 and rels == fields(sites), "RELA geometry")
    for va in addresses:
        require(cause(o.frame(sec, offset), image.frame(va)) == "equal", "unwind")
    references = {}
    for p, (kind, symbol_id, add) in o.relocations(sec).items():
        expected, fragment, _ = sites[p]
        require((kind, add) == (expected, -4) and fragment in o.symbol(symbol_id), "RELA identity")
        references[p] = o.symbol(symbol_id)
        if kind != 2:
            continue
        _, _, ix, start, _ = o.syms[symbol_id]
        raw = o.section(ix)[start:]
        if p in (37, 232, 262):
            require(raw == DIGITS and not o.relocations(ix), "compiled digit table")
            continue
        (q, (k, j, a)), = o.relocations(ix).items()
        _, _, ref, base, _ = o.syms[j]
        zero, n, line, col = struct.unpack("<QQII", raw)
        path = o.section(ref)[base+a:base+a+n]
        suffix, y, x = ((b"/serde_json-1.0.154/src/ser.rs", 1979, 9) if p == 739
                        else (b"/itoa-1.0.11/src/lib.rs", 224, 1))
        require((q, k, zero, line, col) == (0, 1, 0, y, x) and len(path) == n and path.endswith(suffix),
                "compiled location")
    return name, code, references


def build(root, image, controls):
    for filename in ("main.rs", "Cargo.lock"):
        shutil.copyfile(HERE / filename, root / filename)
    manifest = (HERE / "Cargo.toml").read_text()
    (root / "Cargo.toml").write_text(manifest.replace("../../../src/", str(ROOT / "src") + "/"))
    env = dict(os.environ, CARGO_HOME=str(root / "home"), CARGO_TARGET_DIR=str(root / "target"),
               RUSTFLAGS="-Csymbol-mangling-version=v0 -Clinker=/usr/bin/true -Csave-temps -Awarnings")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
                   env=env, cwd=root, check=True)
    require(not (root / "home/registry").exists(), "registry access")
    deps = root / "target" / TRIPLE / "release/deps"
    args = ["rustc", "+1.95.0", "--crate-name=pretty_pair", "--target", TRIPLE, "--edition=2021",
            "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0", "-Awarnings",
            "-Ccodegen-units=1", "-Clto=fat", "--emit=obj", "-Ldependency=" + str(deps), "main.rs"]
    for dep in ("serde_core", "serde_json", "itoa"):
        lib, = deps.glob(f"lib{dep}-*.rlib")
        args += ["--extern", f"{dep}={lib}"]
    for control in (["", "plain", "narrow"] if controls else [""]):
        extra = ["--cfg", control] if control else []
        subprocess.run(args + extra, cwd=root, check=True)
        o = Object((root / "pretty_pair.o").read_bytes())
        if control:
            (b, r), = [o.body(sec, off, size) for names, sec, off, size in o.functions()
                       if "3ser5implsA" in names[0] and "9Serialize9serialize" in names[0]]
            require(all(not same_code(b, r, image.body(va, 749)) for va in CASES), "negative matched")
            print("NEGATIVE", control, len(b), "bytes, rejected")
            continue
        _, body, calls = compiled(o, "4CellyEj2_", SITES, image, CASES)
        name, helper, _ = compiled(o, "4itoayNt", HELPER, image, [v[0] for v in CASES.values()])
        require(name == calls[216] == calls[422], "different writer")
        blob = body + helper
        print("Unwind equal for all three arrays and three decimal writers")
    return blob


def run():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--rebuild", action="store_true")
    args = ap.parse_args()
    image = load_target()
    body = HERE / "bodies.bin"
    evidence = HERE / "records.json"
    if args.write or args.rebuild:
        for i in range(2):
            with tempfile.TemporaryDirectory() as tmp:
                blob = build(Path(tmp), image, i == 1)
                doc = records(image, blob)
                if args.write and i == 0:
                    body.write_bytes(blob)
                    evidence.write_text(json.dumps(doc, indent=2) + "\n")
                require(blob == body.read_bytes() and doc == json.loads(evidence.read_bytes()), "rebuild")
                print("Offline build matches the saved record")
    blob = body.read_bytes()
    require(records(image, blob) == json.loads(evidence.read_bytes()), "record")
    for p in (0, 24, 207, 301, 422-1, 748-4, 749, 1010):
        changed = bytearray(blob)
        changed[p] ^= 1
        try:
            records(image, changed)
        except ValueError:
            continue
        raise ValueError("bit control")
    for va in CASES:
        for writer, _, _ in CASES.values():
            if writer != CASES[va][0]:
                try:
                    compare(image, va, blob[:749], SITES, {216: writer, 422: writer})
                except ValueError:
                    continue
                raise ValueError("wrong callee accepted")
    print("3 complete arrays, 2247 bytes, 48 fields and 3 independent 322-byte helpers verified")
    print("8 code mutations and 6 incorrect writer assignments rejected")


if __name__ == "__main__":
    run()
