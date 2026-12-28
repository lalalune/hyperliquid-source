"""Compile listener coercions in the existing offline node-port harness. Never execute them."""
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent

MANIFEST_EXTERNAL = frozenset()


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith('#'):
            continue
        digest, sep, name = line.partition('  ')
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f'malformed MANIFEST line: {line!r}')
        if (name.startswith('/') or '..' in name.split('/')) and name not in external:
            raise ValueError(f'MANIFEST name escapes the packet: {name!r}')
        if name in entries:
            raise ValueError(f'duplicate MANIFEST entry: {name!r}')
        entries[name] = digest
    return entries


def check_manifest():
    from hashlib import sha256
    entries = manifest_entries((HERE / 'MANIFEST.sha256').read_text(),
                               MANIFEST_EXTERNAL)
    files = {p.relative_to(HERE).as_posix() for p in HERE.rglob('*')
             if p.is_file() and p.name != 'MANIFEST.sha256'
             and '__pycache__' not in p.parts}
    if set(entries) - MANIFEST_EXTERNAL != files:
        raise ValueError('manifest packet files')
    if set(entries) & MANIFEST_EXTERNAL != MANIFEST_EXTERNAL:
        raise ValueError('manifest external files')
    for name, digest in entries.items():
        if sha256((HERE / name).resolve().read_bytes()).hexdigest() != digest:
            raise ValueError(f'manifest hash {name}')
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import Object, require

PROBE = runpy.run_path(str(HERE.parent / "RE-012-i3927-thread-closure-tables/witness.py"))
HARNESS = HERE.parent / "RE-012-i3912-node-port-accept/harness"
RULES = (
    ("5spawn5spawn17", "alwaysinline", 2),
    ("PollEvented.*4drop17", "noinline", 2),
    ("ptr156drop_in_place.*spawn_inner.*node_port_accept..child", "alwaysinline", 2),
    ("13bind_new_task17|14current_thread6Handle5spawn17", "noinline", 8),
)


def stage(tmp):
    for part, source in (("", "main.rs"), ("transport", "lib.rs")):
        dest = tmp / part
        (dest / "src").mkdir(parents=True)
        manifest = (HARNESS / part / "Cargo.toml").read_text()
        manifest = manifest.replace("../../../../../src/net-utils", str(ROOT / "src/net-utils"))
        manifest = manifest.replace("[dependencies]", '[dependencies]\nparking_lot = "=0.12.3"')
        (dest / "Cargo.toml").write_text(manifest)
        src = (HARNESS / part / "src" / source).read_text()
        if not part:
            src = "#![allow(dead_code)]\n" + src.split("type Roots =")[0]
        addition = HERE / ("shared.rs" if part else "poll.rs")
        (dest / "src" / source).write_text(src + addition.read_text())
    # parking_lot is already locked via Tokio. Expose it to the two local crates.
    lock = (HARNESS / "Cargo.lock").read_text()
    for name, following in (("node_port_accept", "tikv-jemallocator"), ("transport", "tokio")):
        at = lock.index(f' "{following}",', lock.index(f'name = "{name}"'))
        lock = lock[:at] + ' "parking_lot",\n' + lock[at:]
    (tmp / "Cargo.lock").write_text(lock)


def compile_one(tmp, flags):
    env = dict(os.environ, CARGO_BUILD_JOBS="3", CARGO_INCREMENTAL="0",
               CARGO_TARGET_DIR=str(tmp / "target"), RUSTFLAGS="-Csave-temps")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--offline", "--locked",
                    "--release", "--manifest-path", tmp / "Cargo.toml", "--", *flags,
                    "-Ccodegen-units=3"], env=env, cwd=ROOT, check=True)
    release = tmp / "target/release"
    exe, = [p for p in (release / "deps").glob("node_port_accept-*")
            if "." not in p.name and p.samefile(release / "node_port_accept")]
    return sorted(exe.parent.glob(exe.name + ".node_port_accept*.rcgu.o"))


def attributes(objects):
    names = set()
    for obj in objects:
        bc = obj.with_suffix(".no-opt.bc")
        ir = subprocess.check_output(["llvm-dis", "-o", "-", bc], text=True)
        for ln in ir.splitlines():
            if ln.startswith("define "):
                names.add(ln.split("@", 1)[1].split("(", 1)[0].strip('"'))
    flags = []
    for pattern, attr, count in RULES:
        matches = sorted(n for n in names if re.search(pattern, n))
        require(len(matches) == count, "unexpected instantiations of " + pattern)
        flags.extend(f"-Cllvm-args=-force-attribute={n}:{attr}" for n in matches)
    return flags


def extract(files):
    tables = {}
    for path in files:
        obj = Object(path.read_bytes())
        funcs = list(obj.functions())
        for f in funcs:
            if "5serve17" not in f[0][0]:
                continue
            parent = PROBE["function"](obj, f)
            ref, = [r for r in parent["fields"] if r["kind"] == 2]
            kind, sym, addend = obj.relocations(f[1])[f[2] + ref["offset"]]
            _, _, sec, value, _ = obj.syms[sym]
            require(kind == 2 and value + addend + 4 == 0 and
                    obj.section_name(sec).startswith(".data.rel.ro"), "vtable base")
            methods = []
            for off, (kind, sym, addend) in sorted(obj.relocations(sec).items()):
                _, _, idx, where, _ = obj.syms[sym]
                method, = [m for m in funcs if m[1:3] == (idx, where)]
                methods.append(dict(offset=off, kind=kind, addend=addend,
                                    unwind=PROBE["unwind"](obj.frame(idx, where)),
                                    **PROBE["function"](obj, method)))
            label, = re.findall(r"serve\$LT\$([56])_usize", methods[0]["name"])
            require(label not in tables, "duplicate coercion")
            tables[label] = dict(parent=parent, body=obj.section(sec).hex(), methods=methods)
    require(set(tables) == {"5", "6"}, "both listeners")
    return dict(sorted(tables.items()))


def rebuild():
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as directory:
        tmp = Path(directory)
        stage(tmp)
        baseline = compile_one(tmp, [])
        flags = attributes(baseline)
        return dict(baseline=extract(baseline), tuned=extract(compile_one(tmp, flags)))


if __name__ == "__main__":
    check_manifest()
    print(json.dumps(rebuild(), indent=2))
