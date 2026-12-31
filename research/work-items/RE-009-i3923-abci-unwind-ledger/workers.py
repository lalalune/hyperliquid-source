"""Rebuild the ABCI worker, decoder, cleanup, serializer and maintenance probes."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from ledger import HERE, ITEMS, ROOT, WORKERS, require, uc, worker_source
from orders import recover_object
from sequences import VENDORS


def quorum(folder, out):
    jem = ITEMS / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=tikv_jemallocator",
                    "-Copt-level=3", "-Cembed-bitcode=yes", "-Coverflow-checks=yes",
                    "-o", out / "libtikv_jemallocator-abi.rlib", jem], check=True)
    script = folder / "build.sh"
    text = script.read_text()
    require(text.count("d=work/locks10/release/deps") == 1, "quorum dependency path")
    code = text.replace("d=work/locks10/release/deps", "d=$3")
    subprocess.run(["bash", "-c", code, script, out / "obj", "selected", out], check=True)
    return out / "obj"


def decoder(folder, out):
    users = ("walk::<CValidator, Stake>(std::hint::black_box(Default::default())); "
             "walk_set::<CValidator>(std::hint::black_box(Default::default()));")
    dest = out / "staking"
    subprocess.run(["bash", folder / "build.sh", dest, "json,io-drop-value", users],
                   cwd=ROOT, check=True, stdout=sys.stderr)
    return dest / "objects"


def make(out, status):
    jem = ITEMS / "RE-002-node115-deps-wave-join/jem"
    if status:
        packet = ITEMS / "RE-009-abci-status-drop"
        model = (ITEMS / "RE-005-node115-error-drop-glue/candidate/src/tags.rs").read_text()
        require(model.count("E0([u64; 11])") == 1, "error model")
        (out / "src").mkdir()
        (out / "src/model.rs").write_text("#[repr(align(16))]\n" + model.replace("E0([u64; 11])", "E0([u64; 13])"))
        shutil.copyfile(packet / "main.rs", out / "src/main.rs")
        text = (ITEMS / "RE-012-info-error-cleanup-115/Cargo.toml").read_text().replace("1.0.105", "1.0.86")
        text = text.replace('tikv-jemallocator = "=0.6.0"', f'tikv-jemallocator = {{ package="jem_abi", path="{jem}" }}')
        text += "\n[workspace]\n"
    else:
        probe = ITEMS / "RE-009-node115-abci-rmp-u64-serialize-field/probe"
        shutil.copytree(probe / "fu", out / "fu")
        fu = out / "fu/Cargo.toml"
        fu.write_text(fu.read_text().replace("1.0.228", "1.0.229"))
        text = (probe / "Cargo.toml").read_text().replace("'fu','app'", "'fu','jem'")
        (out / "jem").mkdir()
        (out / "jem/Cargo.toml").write_text('[package]\nname="tikv-jemallocator"\nversion="0.6.0"\nedition="2021"\n[lib]\npath="lib.rs"\n')
        shutil.copyfile(ITEMS / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs", out / "jem/lib.rs")
    text += "\n[patch.crates-io]\n"
    for crate, packages in VENDORS.items():
        for package in packages:
            path = ROOT / "src" / crate / "vendor" / package
            text += f'{package.rsplit("-", 1)[0]} = {{ path = "{path}" }}\n'
    text += f'bytes = {{ path = "{ROOT}/src/node115-l1-block-number-precompile/vendor/bytes-1.11.1" }}\n'
    text += f'rmp-serde = {{ path = "{ROOT}/src/node-runtime/vendor/rmp-serde-1.3.0" }}\n'
    (out / "Cargo.toml").write_text(text)
    mode = ["rustc"] if status else ["build"]
    tail = ["--", "-Csave-temps"] if status else []
    subprocess.run(["cargo", "+1.95.0", *mode, "--release", "--offline", "--target-dir", out / "target", *tail],
                   cwd=out, check=True)
    deps = out / "target/release/deps"
    if status:
        return deps
    dest = out / "objects"
    dest.mkdir()
    args = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Clto=thin", "-Csave-temps", "-Ccodegen-units=8", "-L", f"dependency={deps}"]
    for name in ("serde", "tikv_jemallocator", "fu", "anyhow"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={lib}"])
    subprocess.run([*args, ITEMS / "RE-001-node115-abci-lthash-rmp/lt.rs", "--out-dir", dest], check=True)
    return dest


def maintain(folder, out):
    src = folder / "probe/src"
    jem = ITEMS / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
    (out / "jem").mkdir()
    (out / "jem/Cargo.toml").write_text('[package]\nname="tikv-jemallocator"\nversion="0.6.0"\nedition="2021"\n[lib]\npath="lib.rs"\n')
    shutil.copyfile(jem, out / "jem/lib.rs")
    manifest = (folder / "probe/Cargo.toml").read_text().replace('chrono="=0.4.38"', 'chrono={version="=0.4.38",default-features=false,features=["now"]}')
    manifest = manifest.replace("1.0.105", "1.0.86").replace('tikv-jemallocator="=0.6.0"', 'tikv-jemallocator={path="jem"}')
    manifest += '\n[patch.crates-io]\n'
    for name in ('node115-base/vendor/anyhow-1.0.86', 'node115-base/vendor/chrono-0.4.38',
                 'node-runtime/vendor/autocfg-1.5.1', 'node-runtime/vendor/num-traits-0.2.19'):
        path = ROOT / 'src' / name
        manifest += f'{path.name.rsplit("-", 1)[0]} = {{ path = "{path}" }}\n'
    (out / "Cargo.toml").write_text(manifest)
    (out / "src").mkdir()
    (out / "src/lib.rs").write_text("")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--lib", "--target-dir", out], cwd=out, check=True)
    deps = out / "release/deps"
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    report = out / "libreport.rlib"
    old = ITEMS / "RE-009-node115-abci-evm-filter-identity"
    subprocess.run([*rust, "--crate-name=report", "--crate-type=rlib", "-Ccodegen-units=1",
                    old / "checkpoint/report/src/lib.rs", "-o", report], check=True)
    jemalloc, = deps.glob("libtikv_jemallocator-*.rlib")
    split = out / "split"
    split.mkdir()
    subprocess.run([*rust, "--crate-name=checkpoint_probe", "-Csymbol-mangling-version=v0",
                    "--emit=obj", "-L", f"dependency={deps}", "--extern", f"report={report}",
                    "--extern", f"tikv_jemallocator={jemalloc}", "-Cllvm-args=-hoist-common-insts=false",
                    "-Ccodegen-units=2", "-Clto=thin", "-Cllvm-args=-inline-threshold=850",
                    "-Cllvm-args=-import-instr-limit=400", (folder / "collector.rs").relative_to(ROOT),
                    "--out-dir", split], check=True, cwd=ROOT)
    cmd = [*rust, "-Ccodegen-units=1", "-Clto=off", "-L", f"dependency={deps}"]
    for lib in ("tikv_jemallocator", "anyhow", "chrono"):
        path, = deps.glob(f"lib{lib}-*.rlib")
        cmd.extend(["--extern", f"{lib}={path}"])
    bridge = out / "libbridge.rlib"
    subprocess.run([*cmd, "-Zshare-generics=yes", "--crate-type=rlib", "--crate-name", "bridge",
                    "-Cembed-bitcode=yes", src / "lib.rs", "-o", bridge],
                   env={**os.environ, "RUSTC_BOOTSTRAP": "bridge"}, cwd=ROOT, check=True)
    dest = out / "dispatch"
    dest.mkdir()
    subprocess.run([*cmd, "--extern", f"bridge={bridge}", "--crate-name", "boundary", src / "main.rs",
                    "-Csave-temps", "--out-dir", dest, "-Clto=thin", "-Ccodegen-units=8",
                    "-Cllvm-args=-import-instr-limit=110"], cwd=ROOT, check=True)


def inspect(va, target, directory):
    source, _ = worker_source(va)
    row = recover_object(ITEMS / WORKERS[va][0], va, target, directory, source)
    require(row["target_body_sha256"] == source["target_body_sha256"], "worker body")
    print(hex(va), "reproduced", file=sys.stderr, flush=True)
    return row


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for va, build in ((0x5484670, quorum), (0x36C5FA0, decoder)):
        with tempfile.TemporaryDirectory() as tmp:
            dest = build(ITEMS / WORKERS[va][0], Path(tmp))
            records.append(inspect(va, target, dest))
    for va, status in ((0x5B1B250, True), (0x36C5B50, False)):
        with tempfile.TemporaryDirectory() as tmp:
            records.append(inspect(va, target, make(Path(tmp), status)))
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        maintain(ITEMS / WORKERS[0x3D5DCA0][0], out)
        records.append(inspect(0x3D5DCA0, target, out / "split"))
        records.append(inspect(0x4D98C40, target, out / "dispatch"))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "workers.json").read_text(), "worker replay")


if __name__ == "__main__":
    main()
