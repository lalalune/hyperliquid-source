"""Build a drop and follow its two calls within a single post-ThinLTO object."""
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u  # noqa: E402

PREVIOUS = HERE.parent / "RE-009-node115-btree-intoiter-drop"
SIGNED = HERE.parent / "RE-002-i11390-115-remaining-11390"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def location(obj, index):
    _, _, section, pos, _ = obj.syms[index]
    where = f"section {section}+{pos:#x}"
    data = obj.section(section)[pos:pos + 24]
    require(len(data) == 24 and not any(data[:8]), f"Location pointer at {where}")
    size, line, column = struct.unpack_from("<QII", data, 8)
    fields = obj.relocations(section)
    require(pos in fields, f"Location file relocation missing at {where}")
    kind, ref, addend = fields[pos]
    require(kind == u.R_64, f"Location file relocation kind {kind} at {where}")
    for at, (other, _, _) in fields.items():
        if at != pos and at < pos + 24 and at + (8 if other in u.WIDE else 4) > pos:
            raise ValueError(f"Location at {where} overlaps relocation at {at:#x}")
    require(0 <= ref < len(obj.syms), f"Location file symbol {ref} at {where}")
    _, _, file, offset, _ = obj.syms[ref]
    require(0 < file < len(obj.sh), f"Location file section {file} at {where}")
    start = offset + addend
    path = obj.section(file)[start:start + size]
    require(start >= 0 and len(path) == size, f"Location filename at {where}")
    return dict(path=path.decode(), line=line, column=column)


def section(obj, hit):
    names, sh, start, size = hit
    data, spans = obj.body(sh, start, size)
    fields = []
    for pos, (kind, symbol, addend) in sorted(obj.relocations(sh).items()):
        if not start <= pos < start + size:
            continue
        name = obj.symbol(symbol)
        field = dict(offset=pos-start, width=4, kind=kind, addend=addend, symbol=name)
        if kind == 2:
            field.update(location(obj, symbol))
        fields.append(field)
    require(spans == tuple((f["offset"], 4) for f in fields), "object fields")
    frame = obj.frame(sh, start)
    require(frame["range"] == size, "object FDE")
    metadata = {k: frame[k].hex() if isinstance(frame[k], bytes) else frame[k] for k in u.FIELDS}
    return data, dict(symbols=names, fields=fields, unwind=metadata, sha256=sha(data))


def pair(objects):
    # Select by the concrete iterator type, then by the relocation symbol.
    # Several 938-byte iterators coexist in this very same build.
    root = "drop_in_place$LT$alloc..collections..btree..map..IntoIter$LT$u64$C$alloc..vec..Vec$LT$main..Row"
    (obj, hit), = [(o, h) for o in objects for h in o.functions() if any(root in n for n in h[0])]
    drop, parent = section(obj, hit)
    calls = [f["symbol"] for f in parent["fields"] if f["kind"] == 4]
    require(len(calls) == 2 and calls[0] == calls[1] and "10dying_next" in calls[0], "iterator calls")
    helper, = [h for h in obj.functions() if calls[0] in h[0]]
    iterator, child = section(obj, helper)
    return drop + iterator, dict(drop=parent, iterator=child)


def allocator(out):
    # The original lock-name workspace has a stale path-dependency lock.
    # hl-node vendors the same allocator versions and can build with --locked.
    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_PROFILE_RELEASE_LTO="thin",
               CARGO_PROFILE_RELEASE_CODEGEN_UNITS="16")
    sp.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
            "--manifest-path", "src/hl-node/Cargo.toml", "--target-dir", out,
            "-p", "tikv-jemallocator"], cwd=ROOT, env=env, check=True)
    return out / "release/deps"


def compile_pair(deps):
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    lib = (PREVIOUS / "src/lib.rs").read_bytes()
    require(sha(lib) == "e662ed1173899f84902bf3551ddf48b506af76e11459eea410a61b1482c9dbfd", "row source")
    first = lib.index(b"#[repr(u32)]\npub enum In")
    stop = lib.index(b"#[repr(C)]", first)
    inner = (SIGNED / "inner.rs").read_bytes()
    require(sha(inner) == "5fd77915c02dad58d85838749d436a02e9514ddc47c8bd81d5fe702187c6ecc9", "signed drop")
    inner = inner.replace(b"    fn sdallocx(", b'    #[link_name = "_rjem_sdallocx"]\n    fn sdallocx(')
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "row.rs").write_bytes(lib[:first] + inner + lib[stop:])
        shutil.copyfile(HERE / "main.rs", root / "main.rs")
        shutil.copyfile(ROOT / "src/node115-base/src/l1_map.rs", root / "l1_map.rs")
        (root / "out").mkdir()
        sp.run(["rustc", "+1.95.0", "--edition=2024", "--target", "x86_64-unknown-linux-gnu",
                "-O", "-Coverflow-checks=on", "-Adead_code", "--crate-type=bin", "--crate-name", "main",
                "-Clto=thin", "-Clinker=true", "-Csave-temps", "-Ccodegen-units=2", "--out-dir", "out",
                "-L", f"dependency={deps}", "--extern", f"tikv_jemallocator={jem}", "main.rs"],
               cwd=root, check=True)
        objects = [u.Object(f.read_bytes()) for f in (root / "out").glob("main.main.*.rcgu.o")
                   if ".no-opt." not in f.name]
        return pair(objects)
