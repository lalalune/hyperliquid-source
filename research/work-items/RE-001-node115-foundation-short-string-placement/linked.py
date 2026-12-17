"""Reproduce the full packer report from a post-ThinLTO object and test root sensitivity."""
import json
from pathlib import Path
import runpy
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
v = runpy.run_path(str(HERE / "verify.py"))
ROOT, require = v["ROOT"], v["require"]


def replay():
    target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    report = json.loads((HERE / "records.json").read_bytes())
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == v["RUST"],
            "compiler version")
    print(HERE.name, report["target_sha256"], v["RUST"])
    base = ROOT / "work/pack-replay"
    manifest = HERE.parent / "RE-001-node115-foundation-calendar-parse/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", manifest, "--target-dir", base], cwd=ROOT, check=True)
    deps = base / "release/deps"
    jem, = deps.glob("libtikv_jemallocator-*.rlib")
    rust = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3",
            "-Coverflow-checks=yes", "-Csave-temps", "-Cembed-bitcode=yes"]
    for wrapper in (True, False):
        with tempfile.TemporaryDirectory(dir=base) as tmp:
            out = Path(tmp)
            subprocess.run([*rust, "--out-dir", out, "--crate-type=rlib",
                            "--remap-path-prefix=src/node115-base=base", v["SRC"]],
                           cwd=ROOT, check=True)
            subprocess.run([*rust, "-Clto=thin", "-Ldependency=" + str(deps),
                            "--extern", "short_string=libshort_string.rlib",
                            "--extern", "tikv_jemallocator=" + str(jem),
                            *(["--cfg", "wrapper"] if wrapper else []), HERE / "linked.rs"],
                           cwd=out, check=True)
            path, = out.glob("linked.short_string*.rcgu.o")
            obj = path.read_bytes()
            meta = v["closure"]["metadata"](path)
            placed, fields = v["place"](obj, meta, target, v["relative_relocations"](target))
            require(placed.hex() == report["target_body"] and fields == report["fields"], "placement")
            if wrapper:
                result, _ = v["rebuild"](target, obj, meta)
                require(result == report, "post-ThinLTO report")
                print("Both roots: 89/89 placed bytes, identical report including 28-byte FDE")
            else:
                section, = (s for s in v["sections"](obj) if s["name"] == ".eh_frame")
                data = obj[section["offset"]:section["offset"] + section["size"]]
                cie = v["closure"]["record"](data, 0)
                frame = v["closure"]["record"](data, len(cie))
                expected = bytes.fromhex(report["source_fde"])
                require(len(frame) == 32 and int.from_bytes(frame[:4], "little") == 28
                        and frame[4:] == expected[4:] + bytes(4), "single-root FDE")
                print("Packer alone: 89/89 placed bytes, 32-byte FDE rejected", frame.hex())


if __name__ == "__main__":
    replay()
