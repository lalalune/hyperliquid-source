"""Compile save, restore and periodic state probes. Inspect objects without running a binary."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from ledger import HERE, ITEMS, ROOT, STATE_BUILDS, require, state_source, uc
from orders import recover_object


def dependencies(out):
    jem = ITEMS / "RE-002-node115-deps-wave-join/jem"
    base = ROOT / "src/node115-base/vendor/anyhow-1.0.86"
    (out / "Cargo.toml").write_text(f"""[package]
name = "state_dependencies"
version = "0.1.0"
edition = "2024"
[lib]
path = "lib.rs"
[dependencies]
anyhow = {{ path = "{base}" }}
jem_abi = {{ path = "{jem}" }}
[profile.release]
overflow-checks = true
lto = "thin"
codegen-units = 256
[workspace]
""")
    (out / "lib.rs").write_text("")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--target-dir", out], cwd=out, check=True)
    return out / "release/deps"


def boundary(folder, out, deps, lib):
    out.mkdir()
    src = folder / "probe/src"
    args = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=1",
            "-Clto=off", "-L", f"dependency={deps}"]
    for crate, name in (("tikv_jemallocator", "jem_abi"), ("anyhow", "anyhow")):
        path, = deps.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{crate}={path}"])
    base = out / f"lib{lib}.rlib"
    subprocess.run([*args, "-Zshare-generics=yes", "--crate-type=rlib", "--crate-name", lib,
                    "-Cembed-bitcode=yes", src / "lib.rs", "-o", base],
                   env={**os.environ, "RUSTC_BOOTSTRAP": lib}, cwd=ROOT, check=True)
    subprocess.run([*args, "--extern", f"{lib}={base}", "--crate-name", "boundary", src / "main.rs",
                    "-Csave-temps", "--out-dir", out, "-Clto=thin", "-Ccodegen-units=1", "-Clinker=true"],
                   cwd=ROOT, check=True)


def build(folder, out, *, wide=False):
    h = out / "harness"
    shutil.copytree(folder / "harness", h, ignore=shutil.ignore_patterns("Cargo.lock"))
    glob = out / "constants"
    glob.mkdir()
    (glob / "Cargo.toml").write_text('[package]\nname="global_constants"\nversion="0.1.0"\nedition="2021"\n[lib]\npath="lib.rs"\n')
    src = ITEMS / "RE-015-node115-constants-cgu-order/harness/global_constants/src"
    config = (src / "static_config.rs").read_text().split("pub struct StaticConfig {")[1].split("}")[0]
    aws = (src / "aws_name.rs").read_text().split("#[repr(u8)]")[1].split("}")[0]
    (glob / "lib.rs").write_text("pub use static_config::STATIC_CONFIG;\npub mod static_config {\n"
                                 "use std::sync::LazyLock;\n#[repr(u8)]" + aws + "}\npub struct StaticConfig {" + config +
                                 "}\npub static STATIC_CONFIG: LazyLock<StaticConfig> = LazyLock::new(|| unreachable!());\n}\n")
    jem = ITEMS / "RE-002-node115-deps-wave-join/jem"
    for manifest in h.glob("*/Cargo.toml"):
        text = manifest.read_text().replace("../../../../../src/", str(ROOT / "src") + "/")
        text = text.replace("../../../RE-015-node115-constants-cgu-order/harness/global_constants", str(glob))
        text = text.replace('tikv-jemallocator = "=0.6.0"', f'tikv-jemallocator = {{ package="jem_abi", path="{jem}" }}')
        manifest.write_text(text)
    with (h / "Cargo.toml").open("a") as f:
        f.write("\n[patch.crates-io]\n")
        for name in ("autocfg-1.5.1", "num-traits-0.2.19"):
            path = ROOT / "src/node-runtime/vendor" / name
            f.write(f'{name.rsplit("-",1)[0]} = {{ path="{path}" }}\n')
    dest = out / "target"
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS="64") if wide else None
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--target-dir", dest, "-p", "app",
                    "--", "-Csave-temps", "-Clinker=true"], cwd=h, env=env, check=True)
    return dest / "release/deps"


def periodic(target, va, directory):
    source, expected = state_source(va)
    found = []
    for path in directory.glob("*.rcgu.o"):
        raw = path.read_bytes()
        if not raw.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(raw)
        for names, section, offset, size in obj.functions():
            if size != len(expected):
                continue
            body, fields = obj.body(section, offset, size)
            if body != expected:
                continue
            code = target.body(va, size)
            require(uc.same_code(body, fields, code) and obj.relaxed(section, offset, body, code),
                    "periodic code")
            rel = sorted([at - offset, kind, addend] for at, (kind, _, addend) in obj.relocations(section).items()
                         if offset <= at < offset + size)
            require(rel == [[r["offset"], r["kind"], -4] for r in source["relocations"]], "periodic fields")
            frame = obj.frame(section, offset)
            found.append(dict(start=va, end=va + size, packet=STATE_BUILDS[va], fields=rel,
                              source_body_sha256=hashlib.sha256(body).hexdigest(),
                              target_body_sha256=hashlib.sha256(code).hexdigest(),
                              compiled={k: frame[k] for k in ("start", *uc.FIELDS, "sites")}))
    require(bool(found) and all(r == found[0] for r in found), "missing or conflicting periodic build")
    return found[0]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        deps = dependencies(out)
        for va, lib in ((0x22ED1F0, "base_crate"), (0x3C12800, "bridge")):
            folder = ITEMS / STATE_BUILDS[va]
            boundary(folder, out / lib, deps, lib)
            source, _ = state_source(va)
            records.append(recover_object(folder, va, target, out / lib, source))
    with tempfile.TemporaryDirectory() as tmp:
        # The statuses build includes the path helper from the other packet.
        directory = build(ITEMS / STATE_BUILDS[0x38D8240], Path(tmp))
        for va in (0x38D8240, 0x38D8100):
            records.append(periodic(target, va, directory))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "state.json").read_text(), "state replay")


if __name__ == "__main__":
    main()
