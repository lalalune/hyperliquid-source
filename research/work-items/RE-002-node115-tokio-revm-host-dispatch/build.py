"""Build host-layout probes from Wave 6 dependencies and revm-context 41.0.0."""
import argparse
from hashlib import sha256
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib

if not __debug__:
    raise RuntimeError("Run without -O")

HERE = Path(__file__).resolve().parent
ITEMS = Path("research/work-items")
CONTROL = ITEMS/"RE-002-node115-tokio-revm-control-raw"
HARNESS = ITEMS/"RE-002-node115-rust-vendor-wave6-census/w6_alloy_revm_deep"
SHA = "86e48fc736d9542c082ea5305be44b6a14b53a615f0147ad57f62189fd813068"
RUST = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=lib", "-Copt-level=3", "-Coverflow-checks=yes"]
VARIANTS = {
    "cache": ("limit", "cache", "owned"),
    "owned": ("limit", "empty", "owned"),
    "borrowed": ("limit", "empty", "borrowed"),
    "inline": ("stock", "empty", "stock"),
    "unlimited": ("stock", "empty", "owned"),
    "dev": ("dev", "empty", "owned"),
}


def pinned(path, expected):
    content = path.read_bytes()
    assert sha256(content).hexdigest() == expected, path
    return content


def wave6(deps):
    """Follow the Cargo fingerprints of this build, including both cfg-if and serde profiles."""
    libs = {}
    prefix = deps.parent/".fingerprint"
    for crate in ("revm_context", "revm_database", "revm_interpreter"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        assert f"{crate.replace('_', '-')}-41.0.0/".encode() in lib.with_name(lib.name[3:-5]+".d").read_bytes()
        libs[crate] = lib
    tag = libs["revm_context"].stem.split("-")[-1]
    meta = json.loads((prefix/f"revm-context-{tag}/lib-revm_context.json").read_bytes())
    assert sorted(json.loads(meta["features"])) == ["serde", "std"]
    for _, alias, _, expected in meta["deps"]:
        crate = "revm_"+alias if alias in ("context_interface", "database_interface", "primitives", "bytecode", "state") else alias
        fp, = [p for p in prefix.glob(f"*/lib-{crate}")
               if int.from_bytes(bytes.fromhex(p.read_text(encoding="utf-8").strip()), "little") == expected]
        suffix = "so" if alias == "derive_where" else "rlib"
        tag = fp.parent.name.split("-")[-1]
        dep = deps/f"lib{crate}-{tag}.{suffix}"
        assert dep.is_file(), dep
        libs[alias] = dep
    assert len(libs) == 12
    return libs


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, required=True)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--target-dir", type=Path, required=True)
    args = parser.parse_args()
    rustc = subprocess.check_output(RUST[:2]+["-V"], text=True).strip()
    assert rustc == "rustc 1.95.0 (59807616e 2026-04-14)"
    probe = HERE/"probe.rs"
    pinned(probe, "99f18b0180db07e37ee230f25c0e4c15f4e7148997a70f7cad37e52258741ee1")
    pinned(HARNESS/"Cargo.toml", "716bbc80b8784c624d1832300bbaf59be7d59d9f8ddf0d787b55fdb9a52fe497")
    lock = pinned(HARNESS/"Cargo.lock", "f3ae26cd43496290a7963df751206c68a17dcd7e48528bca4a765122ba82a308")
    ctx, = [p for p in tomllib.loads(lock.decode())["package"] if p["name"] == "revm-context"]
    assert ctx["version"] == "41.0.0" and ctx["checksum"] == SHA
    deps = args.deps.resolve()
    out = args.target_dir.resolve()
    libs = wave6(deps)
    out.mkdir(parents=True)
    flags = RUST + ["-L", f"dependency={deps}"]
    inputs = {name: dict(file=p.name, sha256=sha256(p.read_bytes()).hexdigest()) for name,p in libs.items()}
    ext = []
    for name, p in sorted(libs.items()):
        if not name.startswith("revm_"):
            ext += ["--extern", f"{name}={p}"]
    contexts = {"stock":libs["revm_context"]}
    with tempfile.TemporaryDirectory(dir=out) as temp:
        with tarfile.open(fileobj=io.BytesIO(pinned(args.archive, SHA)), mode="r:gz") as src:
            src.extractall(temp, filter="data")
        root = Path(temp)/"revm-context-41.0.0"
        features = tomllib.loads((root/"Cargo.toml").read_text(encoding="utf-8"))["features"]
        assert features["memory_limit"] == []
        for key, extra in (("limit", ["memory_limit"]), ("dev", ["dev", *features["dev"]])):
            args = []
            for name in ["serde", "std", *extra]:
                args += ["--cfg", f'feature="{name}"']
            lib = out/f"librevm_context_{key}.rlib"
            subprocess.run([*flags, "--crate-name=revm_context", "-Clinker-plugin-lto",
                            f"--remap-path-prefix={temp}=src", *args, *ext, root/"src/lib.rs", "-o", lib], check=True)
            contexts[key] = lib
            inputs[key] = dict(features=extra, sha256=sha256(lib.read_bytes()).hexdigest())
    for tag, (ctx, db, host) in VARIANTS.items():
        obj = out/f"{tag}.o"
        subprocess.run([*flags, "--emit=obj", "-Ccodegen-units=1", "--cfg", db, "--cfg", host,
                        "--extern", f"revm_context={contexts[ctx]}",
                        "--extern", f"revm_interpreter={libs['revm_interpreter']}",
                        "--extern", f"revm_database={libs['revm_database']}", probe, "-o", obj], check=True)
        print(tag, ctx, db, host, sha256(obj.read_bytes()).hexdigest())
    (out/"inputs.json").write_text(json.dumps(inputs, sort_keys=True, indent=2)+"\n", encoding="utf-8")


if __name__ == "__main__":
    main()
