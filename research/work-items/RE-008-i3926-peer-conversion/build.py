"""Build the Linux object and the independent fixture runner with vendored dependencies."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = "x86_64-unknown-linux-gnu"


def dependencies(work, host):
    vendor = ROOT / "src/node115-l1-block-number-precompile/vendor"
    cargo = work / "deps"
    cargo.mkdir()
    shutil.copyfile(HERE / "Cargo.lock", cargo / "Cargo.lock")
    (cargo / "lib.rs").write_text("pub use tiny_keccak::Keccak;")
    (cargo / "Cargo.toml").write_text(f"""[workspace]
[package]
name="deps"
version="0.1.0"
edition="2021"
[lib]
path="lib.rs"
[dependencies]
tiny-keccak={{path={json.dumps(str(vendor / 'tiny-keccak-2.0.2'))}, features=["keccak"]}}
[patch.crates-io]
crunchy={{path={json.dumps(str(vendor / 'crunchy-0.2.4'))}}}
[profile.release]
lto="thin"
overflow-checks=true
""")
    out = work / "out"
    env = dict(os.environ, CARGO_HOME=str(work / "home"), CARGO_TARGET_DIR=str(out),
               CARGO_BUILD_JOBS="2", CARGO_NET_OFFLINE="true")
    cmd = ["cargo", "+1.95.0", "build", "--release", "--locked", "--offline"]
    if host:
        env.update(CARGO_PROFILE_RELEASE_LTO="off", RUSTFLAGS="-Awarnings")
    else:
        cmd.extend(["--target", TARGET])
        env.update(RUSTFLAGS="-Cembed-bitcode=yes -Awarnings -Clinker=true")
        out = out / TARGET
    subprocess.run(cmd, cwd=cargo, env=env, check=True)
    dep = out / "release/deps"
    lib, = dep.glob("libtiny_keccak-*.rlib")
    return ["-L", "dependency=" + str(dep), "--extern", "tiny_keccak=" + str(lib)]


def stage(work, control=False):
    types = (HERE / "types.rs").read_text()
    if control:
        old = "    pub hash: Hash,\n    pub txs: Vec<(Hash, Arc<T>)>,"
        if types.count(old) != 1:
            raise ValueError("field order control")
        types = types.replace(old, "    pub txs: Vec<(Hash, Arc<T>)>,\n    pub hash: Hash,")
    (work / "types.rs").write_text(types)
    shutil.copyfile(HERE / "probe.rs", work / "probe.rs")


def extract(obj, sec):
    fields, symbols, groups = [], [], {}
    for pos, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
        fields.append(dict(offset=pos, kind=kind, addend=addend))
        name = obj.symbol(idx)
        symbols.append([name.split("17h")[0], groups.setdefault(name, len(groups))])
    frame = json.loads(json.dumps(obj.frame(sec, 0), default=bytes.hex))
    return obj.section(sec), dict(fields=fields, symbols=symbols, frame=frame)


def objects(uc):
    with tempfile.TemporaryDirectory() as name:
        base = Path(name)
        deps = dependencies(base, False)
        flags = ["rustc", "+1.95.0", "--edition=2021", "--target=" + TARGET, "-O",
                 "-Coverflow-checks=yes", "-Cembed-bitcode=yes"]
        for control in (False, True):
            work = base / ("control" if control else "main")
            work.mkdir()
            stage(work, control)
            shutil.copyfile(ROOT / "research/work-items/RE-010-i3924-ad23-liquidate-handlers/allocator.rs",
                            work / "allocator.rs")
            subprocess.run([*flags, "--crate-type=rlib", "types.rs"], cwd=work, check=True)
            subprocess.run([*flags, "-Clto=thin", "-Csave-temps", "-Ccodegen-units=5", "--emit=link",
                            "-Clinker=true", "--crate-type=bin", *deps, "--extern", "types=libtypes.rlib",
                            "probe.rs"], cwd=work, check=True)
            matches = []
            for file in work.glob("probe.*.rcgu.o"):
                if ".probe." not in file.name:
                    continue
                obj = uc.Object(file.read_bytes())
                for names, sec, pos, size in obj.functions():
                    if not any(s.startswith("_ZN5probe7convert17") for s in names):
                        continue
                    if pos or size != len(obj.section(sec)):
                        raise ValueError("partial symbol")
                    matches.append(extract(obj, sec))
            result, = matches
            yield result


def test_model():
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        deps = dependencies(work, True)
        stage(work)
        shutil.copyfile(HERE / "tests.rs", work / "tests.rs")
        source = (ROOT / "src/net-utils/src/tcp/peer_response/replay_115.rs").read_text()
        helpers = source[source.index("fn h("):source.index("#[derive(Debug)]")]
        cases = source[source.index("#[derive(Clone)]\nstruct Spec"):source.index("/// Run one case")]
        (work / "cases.rs").write_text(helpers + cases)
        cmd = ["rustc", "+1.95.0", "--edition=2021"]
        vectors = ROOT / "research/work-items/RE-012-i3911-peer-response-conversion/vectors.tsv"
        subprocess.run([*cmd, "--crate-type=rlib", "types.rs"], cwd=work, check=True)
        subprocess.run([*cmd, "--test", "--extern", "types=libtypes.rlib", *deps, "probe.rs",
                        "-o", "synthetic"], cwd=work, env=dict(os.environ, VECTORS=str(vectors)), check=True)
        subprocess.run([work / "synthetic", "--test-threads=1"], cwd=work, check=True)
