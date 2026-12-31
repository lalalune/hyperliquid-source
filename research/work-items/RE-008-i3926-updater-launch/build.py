"""Build the launcher offline against the existing peer supervisor model."""
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "x86_64-unknown-linux-gnu"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def replace(text, old, new):
    need(text.count(old) == 1, f"source anchor: {old}")
    return text.replace(old, new)


def extract(obj):
    (sec, pos, size), = [(s, p, n) for names, s, p, n in obj.functions()
                         if any("13start_updater17" in name for name in names)]
    body = obj.section(sec)
    need(pos == 0 and len(body) == size, "whole symbol")
    refs = obj.relocations(sec)
    fields = []
    symbols = []
    for offset, (kind, index, addend) in sorted(refs.items()):
        fields.append(dict(offset=offset, kind=kind, addend=addend))
        symbols.append(obj.symbol(index))
    name = lambda at: obj.syms[refs[at][1]][2]
    need(obj.section(name(249)) == b"node_ip_updater", "spawn name")
    need(refs[238] == refs[327] and refs[256] == refs[381], "shared data")
    need(refs[417] != refs[434], "two Arc destructors")
    vt = name(256)
    need(struct.unpack_from("<QQ", obj.section(vt), 8) == (320, 8), "task layout")
    entries = obj.relocations(vt)
    need(sorted(entries) == [0, 24], "task entries")
    drop, poll = [obj.symbol(entries[o][1]) for o in (0, 24)]
    need("drop_in_place" in drop and "node_ip_updater" in drop and
         "node_ip_updater28" in poll, "task methods")
    need(struct.unpack_from("<QII", obj.section(name(363)), 8) == (90, 306, 46), "tree location")
    frame = json.loads(json.dumps(obj.frame(sec, pos), default=bytes.hex))
    return body, dict(fields=fields, symbols=symbols, frame=frame, drop=drop, poll=poll)


def build(uc, control=False):
    source = HERE.parent / "RE-008-node115-c3926-peer-supervisor/source"
    work = ROOT / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as folder:
        tmp = Path(folder)
        dst = tmp / "packet/source"  # preserve the depth of relative vendor references
        shutil.copytree(source, dst)
        config = dst / "Cargo.toml"
        config.write_text(replace(config.read_text(), "codegen-units = 3", "codegen-units = 1"))
        launch = (HERE / "launch.rs").read_text()
        if control:
            first = "        let home = server.home;\n"
            second = "        let sentries = server.sentries.clone();\n"
            launch = replace(launch, first + second, second + first)
        lib = dst / "node/lib.rs"
        text = replace(lib.read_text(), "pub mod server {", "pub mod server {\n" + launch)
        text = replace(text, "pub fn keep() {", "pub fn keep() { server::retain();")
        text = replace(text, "    pub fn node_ip_updater", "    #[inline(always)]\n    pub fn node_ip_updater")
        # Return the same async block. Its caller now boxes it.
        text = replace(text, "-> std::pin::Pin<Box<dyn Future<Output = ()> + Send>> {\n"
                       "        Box::pin(async move {\n            let mut until",
                       "-> impl Future<Output=()> + Send {\n        async move {\n            let mut until")
        text = replace(text, "lu::sleep(5.0).await;\n            }\n        })",
                       "lu::sleep(5.0).await;\n            }\n        }")
        lib.write_text(text)
        home, out = tmp / "home", tmp / "target"
        home.mkdir()
        env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out),
                   RUSTFLAGS="-Csave-temps -Clinker=true -Awarnings", CARGO_BUILD_JOBS="2")
        subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                        "--target", TARGET], cwd=dst, env=env, check=True)
        obj, = (out / TARGET / "release/deps").glob("probe-*.node-*.rcgu.o.rcgu.o")
        return extract(uc.Object(obj.read_bytes()))
