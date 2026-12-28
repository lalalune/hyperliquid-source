"""Build serializer and state setup objects in temporary directories. Never run them."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from ledger import HERE, ITEMS, ROOT, require, uc

WRITERS = {
    "oracle-snapshot": ("stock", "oracle.rs", (0x2D181B0, 0x38B8760)),
    "spot-infos": ("stock", "spot.rs", (0x2925930, 0x3C438D0)),
    "spot-json": ("stock", "pretty.rs", (0x2925B40,)),
    "pretty-pairs": ("stock", "pretty.rs", (0x3C434C0,)),
    "user-evm-rows": ("isolated", "rows.rs", (0x2C6D280, 0x2C6D580, 0x3C2FEC0, 0x3C301C0)),
    "funding-guard": ("outlined", "guard.rs", (0x38DC2C0,)),
}
EXCHANGE = "RE-009-i3910-storage-exchange-abci-hash-wave3"


def edit(path, old, new):
    text = path.read_text(encoding="utf-8")
    require(text.count(old) == 1, f"expected one occurrence of {old!r} in {path.name}")
    path.write_text(text.replace(old, new), encoding="utf-8")


def dependencies(mode, work):
    """Use the probe build.sh profiles. Only compile the required libraries."""
    harness = work / "harness"
    shutil.copytree(ITEMS / "RE-006-node115-orderbook-twap-writers/harness", harness)
    manifest = harness / "Cargo.toml"
    text = manifest.read_text(encoding="utf-8").replace("../../RE-012-", "../../../../research/work-items/RE-012-")
    manifest.write_text(text, encoding="utf-8")
    if mode == "isolated":
        # RE-001-node115-residual-user-evm-rows/build.sh
        rmp = "src/node115-db/vendor/rmp-0.8.14"
        shutil.copytree(ROOT / rmp, work / "rmp")
        edit(manifest, "../../../../" + rmp, "../rmp")
        src = work / "rmp/src"
        edit(src / "marker.rs", "#[inline]\n    pub fn to_u8", "#[inline(always)]\n    pub fn to_u8")
        edit(src / "encode/mod.rs", "wr.write_u8(marker.to_u8())", "wr.write_u8(convert::<W>(marker))")
        with (src / "encode/mod.rs").open("a") as stream:
            stream.write("#[inline(never)]\nfn convert<W>(m: Marker) -> u8 { m.to_u8() }\n")
        edit(src / "encode/str.rs", "{write_marker, RmpWrite}", "RmpWrite")
        edit(src / "encode/str.rs", "write_marker(wr, marker)?;",
             "wr.write_u8(marker.to_u8()).map_err(ValueWriteError::InvalidMarkerWrite)?;")
    elif mode == "outlined":
        # RE-001-node115-residual-funding-guard/build.sh
        serde = "src/node-runtime/vendor/rmp-serde-1.3.0"
        shutil.copytree(ROOT / serde, work / "rmp-serde")
        edit(manifest, "../../../../" + serde, "../rmp-serde")
        edit(work / "rmp-serde/src/encode.rs", "    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {\n        encode::write_f64",
             "    #[inline(never)]\n    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {\n        encode::write_f64")
    else:
        require(mode == "stock", "writer profile")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j3",
                    "--manifest-path", manifest, "--target-dir", work / "target",
                    "-p", "serde", "-p", "chrono", "-p", "rmp", "-p", "rmp-serde", "-p", "serde_json"],
                   check=True)
    return work / "target/release/deps"


def writer(source, deps, out):
    flags = ["rustc", "+1.95.0", "-O", "--edition=2021", "-Coverflow-checks=yes"]
    libs = ["serde_json"] if source.name == "pretty.rs" else ["rmp", "rmp_serde"]
    args = []
    for name in [*libs, "chrono", "serde"]:
        path, = deps.glob(f"lib{name}-*.rlib")
        args.extend(["--extern", f"{name}={path}"])
    if source.parent.name.endswith("pretty-pairs"):
        subprocess.run([*flags, "-Cembed-bitcode=yes", "--crate-name=hex_text", "--crate-type=rlib",
                        "--out-dir", out, ITEMS / "RE-004-node115-order-record-writers/harness/u/src/lib.rs"],
                       check=True)
        args.extend(["--extern", f"hex_text={out}/libhex_text.rlib"])
    subprocess.run([*flags, "-Clto=thin", "-Cllvm-args=-threads=4", "-Csave-temps", "-Clinker=true",
                    f"-Ldependency={deps}", *args, "--crate-name=opt", "--out-dir", out,
                    "-Ccodegen-units=16", source], check=True)


def exchange(folder,out):
    flags = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=256"]
    for name, edition, file in [("jem_shim", "2024", "jem_shim.rs"), ("base_crate", "2021", "base_crate.rs"),
                                ("mid_crate", "2021", "exchange_abci_hash.rs")]:
        args = flags + ["--edition=" + edition, "--crate-type=rlib", "--crate-name=" + name]
        if name == "mid_crate":
            args += ["--extern", f"base_crate={out}/libbase_crate.rlib"]
        subprocess.run([*args, "-o", out / f"lib{name}.rlib", folder / file], check=True)
    subprocess.run([*flags, "--edition=2021", "--crate-type=bin", "--crate-name=app",
                    "-Clto=thin", "-Csave-temps", "-Clinker=true",
                    "--extern", f"jem_shim={out}/libjem_shim.rlib",
                    "--extern", f"mid_crate={out}/libmid_crate.rlib",
                    "-L", f"dependency={out}", "-o", out / "app", folder / "app.rs"], check=True)


def matches(folder, out, starts, target):
    name = "records.json" if folder.name == EXCHANGE else "comparison.json"
    doc = json.loads((folder / name).read_bytes())
    selected = {row["start"]: row for row in doc["records"] if row["start"] in starts}
    found = {}
    for path in sorted(out.glob("*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(data)
        for names, section, offset, length in obj.functions():
            for va, row in selected.items():
                if length != row["end"] - va:
                    continue
                if folder.name == EXCHANGE and row["symbol"] not in names:
                    continue
                body, fields = obj.body(section, offset, length)
                if hashlib.sha256(body).hexdigest() != row["source_body_sha256"]:
                    continue
                require(va not in found, "ambiguous compiler body")
                native = target.body(va, length)
                require(target.fdes[va]["end"] == va + length and uc.same_code(body, fields, native)
                        and obj.relaxed(section, offset, body, native), "function mismatch")
                frame = obj.frame(section, offset)
                found[va] = dict(start=va, end=va + length, packet=folder.name,
                                 source_body_sha256=row["source_body_sha256"],
                                 target_body_sha256=hashlib.sha256(native).hexdigest(),
                                 compiled={k: frame[k] for k in ("start", *uc.FIELDS, "sites")})
                print(hex(va), uc.cause(frame, target.frame(va)), file=sys.stderr, flush=True)
    require(set(found) == set(starts), f"{folder.name} missing {set(starts) - set(found)}")
    return list(found.values())


def exchange_frames(target, work):
    folder = ITEMS / EXCHANGE
    starts = (0x269A1B0, 0x4E34320, 0x4E34CE0)
    baseline = work / "exchange"
    baseline.mkdir()
    exchange(folder, baseline)
    original = matches(folder, baseline, starts, target)

    # Model a part with a destructor that can unwind. SlotInner is already
    # a String wrapper in this probe. Only the temporary copy is changed.
    variant = work / "parts-drop"
    variant.mkdir()
    for src in folder.glob("*.rs"):
        shutil.copyfile(src, variant / src.name)
    edit(variant / "base_crate.rs", "Parts(Vec<(String, String)>)", "Parts(Vec<(String, SlotInner)>)")
    exchange(variant, variant)
    updated = matches(folder, variant, starts, target)
    for old, new in zip(original, updated, strict=True):
        require(old["start"] == new["start"] and old["source_body_sha256"] == new["source_body_sha256"],
                "exchange body changed")
        new["original"] = old["compiled"]
    return updated


def rebuild(target, work):
    records, profiles = [], {}
    for key, (mode, file, starts) in WRITERS.items():
        if mode not in profiles:
            profiles[mode] = dependencies(mode, work / mode)
        out = work / key
        out.mkdir()
        folder = ITEMS / ("RE-001-node115-residual-" + key)
        writer(folder / file, profiles[mode], out)
        records.extend(matches(folder, out, starts, target))
    records.extend(exchange_frames(target, work))
    return sorted(records, key=lambda r: r["start"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        records = rebuild(uc.load_target(), Path(tmp))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "writers.json").read_text(encoding="utf-8"), "writer replay")
