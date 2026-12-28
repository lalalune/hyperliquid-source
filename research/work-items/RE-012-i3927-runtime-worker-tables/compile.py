"""Read Future coercions and their actual relocation targets in post-ThinLTO objects."""
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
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

ITEMS = HERE.parent
ROOT = HERE.parents[2]
BASE = runpy.run_path(str(ITEMS / "RE-012-i3927-scheduled-task-tables/compile.py"))
Object, require = BASE["Object"], BASE["require"]
SOURCE = {
    "status": "RE-012-node115-child-peers-status",
    "forward": "RE-012-node115-channel-forwarder-inlined",
    "view": "RE-012-i3927-node-runtime-dec24-wave39",
    "server": "RE-012-node115-info-server-serve-poll",
    "listen": "RE-002-node115-connection-task-glue",
    "follow": "RE-002-node115-follow-task-glue",
}
# Restrict to saved machine objects of the producer crate in the final link.
PRODUCER = {
    "status": ("hl-*.node-*.rcgu.o", "16spawn_status_log17"),
    "forward": ("hl-*.node-*.rcgu.o", "7channel7delayed17"),
    "view": ("node_runtime_dec24_wave39-*.home-*.rcgu.o", "4home6follow17"),
    "server": ("infoweb-*.infoweb.*.rcgu.o", "7infoweb5boxed17"),
    "listen": ("task_drops-*.task_drops.*.rcgu.o", "6listen5boxed17"),
    "follow": ("task_drops-*.tasks-*.rcgu.o", "6follow5boxed17"),
}


def function(obj, entry):
    row = BASE["function"](obj, entry)
    for item, key in [(row, "name")] + [(r, "symbol") for r in row["fields"]]:
        item[key] = re.sub(r"\.llvm\.\d+", ".llvm", item[key])
    return row


def extract(folder, role):
    pattern, symbol = PRODUCER[role]
    hits = []
    for file in folder.glob("**/release/deps/" + pattern):
        data = file.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = Object(data)
        for f in obj.functions():
            if symbol not in f[0][0]:
                continue
            _, section, start, size = f
            refs = {}
            for pos, (kind, sym, add) in obj.relocations(section).items():
                if kind != 2 or not start <= pos < start + size:
                    continue
                _, _, idx, base, _ = obj.syms[sym]
                if not idx or not obj.section_name(idx).startswith(".data.rel.ro"):
                    continue
                if len(obj.section(idx)) == 32 and sorted(obj.relocations(idx)) == [0, 24]:
                    require(base + add == -4, "coercion base")
                    refs.setdefault(idx, []).append(pos - start)
            for idx, offsets in refs.items():
                methods = []
                for off, (kind, sym, add) in sorted(obj.relocations(idx).items()):
                    _, _, sec, value, _ = obj.syms[sym]
                    require(kind == 1 and add == 0 and sec > 0, "method symbol")
                    method, = [m for m in obj.functions() if m[1:3] == (sec, value)]
                    methods.append(dict(offset=off, kind=kind, addend=add, **function(obj, method)))
                hits.append(dict(parent=function(obj, f), fields=sorted(offsets),
                                 body=obj.section(idx).hex(), methods=methods))
    require(len(hits) == 1, f"{role} has {len(hits)} candidate sections")
    return hits[0]


def run(crate, out, *extra, **options):
    env = dict(os.environ, CARGO_BUILD_JOBS="3", CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(out), **options)
    command = "rustc" if extra else "build"
    subprocess.run(["cargo", "+1.95.0", command, "--release", "--offline", "--locked", *extra],
                   cwd=crate, check=True, env=env)


def serve(crate, out):
    shutil.copy(ITEMS/"RE-012-i3927-error-dispatch-tables/server.lock", crate/"Cargo.lock")
    memchr = ROOT/"src/global-constants/vendor/memchr-2.8.2"
    with (crate/"Cargo.toml").open("a") as f:
        f.write(f'\n[patch.crates-io]\nmemchr={{path="{memchr}"}}\n')
    file = crate / "src/main.rs"
    s = file.read_text().replace("tokio::spawn(infoweb::serve(r, ([0, 0, 0, 0], 3001).into())).await.unwrap()",
                                 "drop(std::hint::black_box(boxed(r, ([0, 0, 0, 0], 3001).into())));")
    file.write_text(s + """
#[inline(never)]
fn boxed(router: axum::Router, addr: std::net::SocketAddr)
    -> std::pin::Pin<Box<dyn std::future::Future<Output=()> + Send>> {
    Box::pin(infoweb::serve(router, addr))
}
""")
    run(crate, out, RUSTC_WRAPPER=str(ITEMS/"RE-001-node115-unit-sweep/units.sh"), SWEEP_UNITS="16")


def boxed(role, crate, out):
    listener = role == "listen"
    file = crate / ("src/listen.rs" if listener else "tasks/src/follow.rs")
    s = file.read_text().replace("pub fn users() {", "pub fn users() {\n    black_box(boxed as *const ());")
    params = s.split("fn " + role + "(", 1)[1].split(") -> impl", 1)[0]
    names = ", ".join(p.split(":")[0].strip() for p in params.split(",") if p.strip())
    s += f"""
#[inline(never)]
fn boxed({params}) -> std::pin::Pin<Box<dyn std::future::Future<Output=()> + Send>> {{
    Box::pin({role}({names}))
}}
"""
    flags = [] if listener else ["--config", "profile.release.package.tasks.codegen-units=2"]
    args = ["-p", "task_drops", *flags, "--", "-Csave-temps", "-Ccodegen-units=" + ("3" if listener else "1")]
    file.write_text(s)
    run(crate, out, *args)
    before = extract(out, role)
    # Work has a nine-word prefix. Size its opaque storage from the
    # observed begin/end of the suspended state, independently of drop.
    start, end, old, tag = (0x890, 0xA50, 24, 33) if listener else (0x1B8, 0x2D80, 30, 64)
    key = f"Work<{old}, {tag},"
    require(s.count(key) == 1, "work storage")
    file.write_text(s.replace(key, f"Work<{(end-start)//8-9}, {tag},"))
    run(crate, out, *args)
    return before


def rebuild():
    results = {}
    for role, name in SOURCE.items():
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
            tmp = Path(folder)
            out = tmp / "target"
            packet = ITEMS / name
            if role in ("status", "forward"):
                run(packet / "probe", out, RUSTFLAGS="-C save-temps")
            elif role == "view":
                runpy.run_path(str(packet / "verify.py"))["build"](out, (16, ""))
            else:
                crate = tmp / "probe"
                shutil.copytree(packet / "harness", crate)
                if role == "server":
                    serve(crate, out)
                else:
                    results[role + "_short"] = boxed(role, crate, out)
            results[role] = extract(out, role)
    return results


if __name__ == "__main__":
    check_manifest()
    print(json.dumps(rebuild(), indent=2))
