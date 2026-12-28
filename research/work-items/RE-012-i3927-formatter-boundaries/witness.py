"""Extract the #115 formatter layout witnesses from Rust 1.95.0 ThinLTO objects."""
from hashlib import sha256
import os
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
VT = runpy.run_path(str(HERE.parent / "RE-012-i3927-debug-vtables/verify.py"))
EXTRACT = VT["EXTRACT"]
HEX_SHA = "d2c71ea56ff0aadc4f1426c0518c42e498da61193108828c994351d196893970"
ERROR = HERE.parent / "RE-012-node115-gossip-error-ownership/error.rs"
OVERFLOW = HERE.parent / "RE-012-i3927-node-runtime-first-party-logic-wave5/harness/dep/src/lib.rs"
JEM = HERE.parent / "RE-012-i3927-node-runtime-dec24-wave10/harness/src/jem_shim.rs"
FLAGS = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
         "-Cembed-bitcode=yes"]
THIN = ["-Clto=thin", "-Ccodegen-units=16", "-Clinker=true", "-Csave-temps"]


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    return sha256(path.read_bytes()).hexdigest()


def compile_objects(folder):
    # This library is already pinned in the workspace. Use a cached source
    # with the reviewed digest. No downloads, Cargo resolution or final link.
    home = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    source = next((p for p in sorted(home.glob("registry/src/*/rustc-hex-2.1.0/src/lib.rs"))
                   if digest(p) == HEX_SHA), None)
    require(source, "rebuild needs the pinned rustc-hex 2.1.0 in the Cargo source cache")
    for args in (["--crate-type=rlib", ERROR],
                 ["--crate-type=rlib", "--crate-name=rustc_hex", "--cfg", 'feature="std"', source],
                 [*THIN, "--extern", "error=liberror.rlib", "--extern", "rustc_hex=librustc_hex.rlib",
                  HERE / "probe.rs"]):
        subprocess.run([*FLAGS, *args], cwd=folder, check=True)
    paths = sorted(folder.glob("probe.probe.*.rcgu.o")) + sorted(folder.glob("probe.rustc_hex.*.rcgu.o"))
    return [EXTRACT["parse"](str(p)) for p in paths]


def target(objects, obj, symbol, addend):
    name, _, index, value, _ = obj["symbols"][symbol]
    if index == 0:
        require(name and not addend, "unresolved field")
        (obj, index, value), = [(o, s, v) for o in objects for nm, _, s, v, _ in o["symbols"]
                                if nm == name and s > 0]
    require(index > 0 and value + addend == 0, "not a section start")
    return obj, index


def data_ref(objects, obj, index, offset):
    (_, kind, sym, add), = [r for r in obj["relocations"][index] if r[0] == offset]
    require(kind == 2, "expected PC32 table reference")
    return target(objects, obj, sym, add+4)


def table(objects, obj, index):
    raw = obj["data"][index]
    require(obj["names"][index].startswith(".data.rel.ro") and len(raw) == 32, "table boundary")
    methods = []
    for pos, kind, sym, add in obj["relocations"][index]:
        require(kind == 1 and add == 0, "expected absolute function field")
        parent, section = target(objects, obj, sym, add)
        name = parent["names"][section]
        require(name.startswith(".text."), "non-code slot")
        body = parent["data"][section]
        fields = VT["fields"](parent["relocations"][section])
        methods.append(dict(offset=pos, section=name, body=body.hex(), fields=fields))
    return dict(body=raw.hex(), methods=methods)


def extract(folder):
    objects = compile_objects(folder)
    tables = {}
    for label in ("status", "node_error", "overflow", "hex_error", "indexed", "signed"):
        name = ".text." + label
        obj, = [o for o in objects if name in o["names"]]
        origin, index = data_ref(objects, obj, obj["names"].index(name), 6)
        tables[label] = table(objects, origin, index)
        if label == "status":
            # Follow the nested Debug operand in the actual 156-byte formatter.
            (pos, _, sym, add), = origin["relocations"][index]
            require(pos == 24, "status method slot")
            outer, method = target(objects, origin, sym, add)
            tables["hardfork"] = table(objects, *data_ref(objects, outer, method, 59))
    return dict(inputs={str(p.relative_to(HERE.parent)): digest(p)
                        for p in (HERE/"probe.rs", ERROR, OVERFLOW, JEM)},
                rustc_hex=HEX_SHA, flags=FLAGS+THIN, tables=tables)


def rebuild():
    with tempfile.TemporaryDirectory() as folder:
        return extract(Path(folder))
