"""Optional sensitivity study using the smaller Hyper Body harness, without executing a probe."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess

from compare import field, vt, ITEMS

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("directory", type=Path)
parser.add_argument("--build", action="store_true")
args = parser.parse_args()
root = args.directory.resolve()
src = root/"A"
if args.build:
    assert not root.exists()
    shutil.copytree(ITEMS/"RE-002-node115-tokio-hyper-body-wake/harness", src)
for name, expected in {
    "Cargo.lock": "9aa1e284bcc31a9668ca853e9bfe659c4116a4746c21593681cf3581c263160a",
    "Cargo.toml": "6602cf1d0fffb3a78c38a80b1cd0cb354ca560b2b5988a24427f48f150459a98",
    "src/main.rs": "ce8d80def2d21e588bc0e86d067ca24ac3f4986c13b3bb9d33a6df34fd464069",
}.items():
    vt.get(src/name, expected)
for limit in (250,160,350,80,None):
    dest = root/(f"probe-{limit}" if limit else "cgu-256")
    if args.build:
        env = dict(os.environ, CARGO_TARGET_DIR=str(src/"target"))
        args0 = [] if limit else ["--config","profile.release.package.h2.codegen-units=256"]
        args1 = [f"-Cllvm-args=-import-instr-limit={limit}"] if limit else []
        subprocess.run(["cargo","+1.95.0",*args0,"rustc","--release","--locked","--offline","-j2","--",
                        "-Ccodegen-units=3","-Cllvm-args=-inline-cold-callsite-threshold=60",*args1],
                       cwd=src, env=env, check=True)
        shutil.copyfile(src/"target/release/hl_body_probe",dest)
    exe = vt.Image(dest)
    v, = [v for v,nn in exe.names.items() if any("ptr42drop_in_place$LT$h2..share..RecvStream$GT$" in n for n in nn)]
    body = exe.body(v)
    if limit:
        assert len(body)==109 and body[7:9]==b"\xff\x15"
        callee = exe.rel[field(body,v,9)]
        assert any("h2..share..RecvStream" in n and "Drop$GT$4drop" in n for n in exe.names[callee])
    else:
        assert len(body)==108 and body[7]==0xe8
        callee = field(body,v,8)
        assert any("OpaqueStreamRef17clear_recv_buffer" in n for n in exe.names[callee])
    assert len(exe.body(callee))==682
    print(dest.name, len(body), "extent mismatch" if limit else "same extent", "callee 682", exe.sha)
