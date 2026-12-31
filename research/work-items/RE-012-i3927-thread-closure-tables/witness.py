"""Build the six #115 thread launch coercions with the existing offline probes."""
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
BASE = HERE.parent
ROOT = BASE.parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import FIELDS, Object, require

# Constructor symbol, size, PC32 field, table VA and constructor VA.
# Saver and client are inlined at both launch sites in #115.
CASES = {
    "client": ("boxed", 237, 172, 0x64471A0, None),
    "artifact": ("8artifact5start17h", 2119, 1287, 0x649DC38, 0x4EC71B0),
    "alerter": ("14spawn_alerters17h", 2005, 1529, 0x64B87E0, 0x5A69E60),
    "driver": ("15slow_abci_start5start17h", 999, 667, 0x64B8A00, 0x5A6CBC0),
    "saver": ("16save_visor_state17h", 115, 40, 0x64B8B18, None),
    "forward": ("5probe5start17h", 824, 569, 0x64B8DF8, 0x5A79040),
}
PROBES = {
    "artifact": "RE-012-i3927-artifact-start",
    "alerter": "RE-012-i3927-node-runtime-dec24-wave43",
    "saver": "RE-012-node115-visor-state-save-thread",
    "driver": "RE-012-node115-slow-abci-driver-start",
    "forward": "RE-012-i3911-forward-start",
}
PATTERNS = {
    "client": "clients.o",
    "alerter": "t/*/release/deps/*.home-*.rcgu.o",
    "saver": "t/release/deps/hl-*.node-*.rcgu.o",
    "driver": "t/release/deps/slow_abci_driver-*slow_abci_start-*.rcgu.o",
    "forward": "first/pair/probe.probe.*.rcgu.o",
}


def build(role, folder):
    if role == "client":
        subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
                        "--emit=obj", HERE/"clients.rs", "-o", folder/"clients.o"], check=True)
    elif role == "forward":
        subprocess.run(["bash", BASE/PROBES[role]/"build.sh", folder], cwd=ROOT, check=True)
    elif role in ("alerter", "artifact"):
        v = runpy.run_path(str(BASE/PROBES[role]/"verify.py"))
        if role == "artifact":
            obj, _ = v["compile_ir"](v["weight"](v["build"](folder)))
            return [obj]
        v["build"](folder, (16, ""))
    else:
        crate = BASE/PROBES[role]
        env = dict(os.environ, RUSTFLAGS="-Csave-temps", CARGO_TARGET_DIR=str(folder/"t"),
                   CARGO_BUILD_JOBS="3", CARGO_INCREMENTAL="0")
        if role == "saver":
            shutil.copytree(crate/"probe", folder/"probe")
            crate = folder/"probe"
            shutil.copytree(ROOT/"src/node115-base/vendor/anyhow-1.0.86", crate/"anyhow")
        else:
            env.update(CARGO_HOME=str(folder/"home"),
                       RUSTFLAGS="-Csave-temps -Clink-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "--quiet",
                        "--manifest-path", crate/"Cargo.toml"], env=env, check=True)
    return [Object(p.read_bytes()) for p in sorted(folder.glob(PATTERNS[role]))]


def function(obj, func):
    names, idx, start, size = func
    fields = []
    for at, (kind, sym, addend) in sorted(obj.relocations(idx).items()):
        if start <= at < start + size:
            name, _, section, _, _ = obj.syms[sym]
            fields.append(dict(offset=at-start, kind=kind, addend=addend,
                               symbol=obj.text(name) or obj.section_name(section)))
    return dict(name=names[0], body=obj.section(idx)[start:start+size].hex(), fields=fields)


def unwind(frame):
    return json.loads(json.dumps({key: frame[key] for key in FIELDS}, default=bytes.hex, sort_keys=True))


def extract(role, objects):
    name, size, field, _, _ = CASES[role]
    (obj, func), = [(o, r) for o in objects for r in o.functions()
                    if any(name in n for n in r[0]) and r[3] == size]
    _, idx, pos, _ = func
    kind, sym, addend = obj.relocations(idx)[pos+field]
    _, _, section, location, _ = obj.syms[sym]
    require(kind == 2 and obj.section_name(section).startswith(".data.rel.ro"), "table field")
    start = location + addend + 4
    data = obj.section(section)
    require((start, len(data)) == ((176, 304) if role == "artifact" else (0, 32)), "table extent")
    slots = []
    for at, (kind, sym, addend) in sorted(obj.relocations(section).items()):
        if start <= at < start + 32:
            _, _, dest, value, _ = obj.syms[sym]
            require(kind == 1 and addend == 0 and dest > 0, "absolute method")
            method, = [r for r in obj.functions() if r[1:3] == (dest, value)]
            slots.append(dict(offset=at-start, kind=kind, addend=addend, **function(obj, method)))
            if role == "client":
                slots[-1]["unwind"] = unwind(obj.frame(dest, value))
    return dict(parent=function(obj, func), start=start, extent=len(data),
                body=data[start:start+32].hex(), methods=slots)


def rebuild():
    tables = {}
    for role in CASES:
        with tempfile.TemporaryDirectory(dir=ROOT/"work") as temp:
            tables[role] = extract(role, build(role, Path(temp)))
    return dict(client_sha256=sha256((HERE/"clients.rs").read_bytes()).hexdigest(), tables=tables)
