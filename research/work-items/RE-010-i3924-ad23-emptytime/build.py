# SPDX-License-Identifier: MIT
"""Build only the independent preflight witness and the synthetic Linux tests."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as u
from unwind_compare_115 import require

SCRATCH = ROOT / "work/emptytime"
DEPS = SCRATCH / "target/release/deps"
MAP = ROOT / "src/node115-base/src/l1_map.rs"
SUPPORT = ROOT / "research/work-items/RE-010-node115-approve-agent-entry/probe"
ALLOC = ROOT / "src/node115-risk-spot-keyed-refresh"
VENDOR = (ROOT / "src/node115-l1-block-number-precompile/vendor/autocfg-1.5.2",
          ROOT / "src/node-runtime/vendor/num-traits-0.2.19")
RUSTC = ["rustc", "+1.95.0"]
CARGO = ["cargo", "+1.95.0"]
COMMIT = "59807616e1fa2540724bfbac14d7976d7e4a3860"
FLAGS = ["--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Ccodegen-units=16"]
BINARY = ["-Clto=thin", "--crate-type=bin", "--emit=link", "-Csave-temps"]
CRATES = ("base", "support", "chrono", "tikv_jemallocator")
# Baseline, the same source under rustfmt, and a later revision adding
# two uncalled methods. The actual build input digest is logged.
MAP_DIGESTS = [
    "92e1b4a9fc789ac6f75a1f50d034b079959c85fdbf2395e54ac895dcf24ac1e2",
    "8d2e146f13540406c2c427dae2e054d438546e941ca7fc513867ba26fe3a3e02",
    "58b0a77b87d5cbdcbfb3f8f8412b5c1dbb7eebf6d69278c8fc775e26cd9a41e4",
]


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def provenance():
    files = [HERE / name for name in ("details.rs", "preflight.rs", "cases.rs", "build.py", "verify.py")]
    files += [SUPPORT / name for name in ("Cargo.lock", "Cargo.toml", "base/Cargo.toml",
                                         "base/src/lib.rs", "support/Cargo.toml", "support/src/lib.rs")]
    files += [ALLOC / "Cargo.lock", ALLOC / "Cargo.toml", ROOT / "src/node115-base/vendor/chrono-0.4.38/Cargo.toml"]
    require(sha(MAP.read_bytes()) in MAP_DIGESTS, "unreviewed map source")
    return dict(rustc_commit=COMMIT, target="x86_64-unknown-linux-gnu", flags=FLAGS, binary=BINARY,
                crates=CRATES, l1_map_sha256=MAP_DIGESTS,
                sha256={file.relative_to(ROOT).as_posix(): sha(file.read_bytes()) for file in files})


def dependencies():
    provenance()
    print("L1Map SHA-256", sha(MAP.read_bytes()))
    compiler = subprocess.check_output(RUSTC + ["-vV"], text=True)
    require(f"commit-hash: {COMMIT}" in compiler and "host: x86_64-unknown-linux-gnu" in compiler, "toolchain")
    print(compiler.strip())
    print(subprocess.check_output(CARGO + ["--version"], text=True).strip())
    SCRATCH.mkdir(parents=True, exist_ok=True)
    # Cargo's directory source checks the repository's vendored package checksums.
    vendor = SCRATCH / "chrono_vendor"
    vendor.mkdir(exist_ok=True)
    for folder in VENDOR:
        link = vendor / folder.name
        if not link.is_symlink():
            link.symlink_to(folder, target_is_directory=True)
        require(link.resolve(strict=True) == folder.resolve(), f"vendor {folder.name}")
    env = dict(os.environ, CARGO_TARGET_DIR=str(DEPS.parents[1]), CARGO_BUILD_JOBS="1",
               CARGO_NET_OFFLINE="true", RUSTFLAGS="-Awarnings")
    for manifest, package in ((SUPPORT, "support"), (ALLOC, "tikv-jemallocator")):
        config = [] if manifest == ALLOC else [
            "--config", 'source.crates-io.replace-with="vendored-sources"',
            "--config", f'source.vendored-sources.directory="{vendor}"',
        ]
        subprocess.run(CARGO + config + ["build", "--release", "--locked", "--offline", "--quiet", "-p",
                       package, "--manifest-path", str(manifest / "Cargo.toml")], env=env, cwd=ROOT, check=True)


def replace_once(source, old, new):
    require(source.count(old) == 1, f"expected one source fragment {old!r}")
    return source.replace(old, new)


def prepare(tmp, trial):
    # Apply inlining attributes in the isolated build directory only.
    source = replace_once(MAP.read_text(encoding="utf-8"), "    pub fn entry(", "    #[inline(always)]\n    pub fn entry(")
    source = replace_once(source, "    pub fn or_default(", "    #[inline(never)]\n    pub fn or_default(")
    (tmp / "l1_map.rs").write_text(source, encoding="utf-8")
    source = (HERE / "preflight.rs").read_text(encoding="utf-8")
    if trial == "inline_key":
        source = replace_once(source, "let key = &req.effective;\n        touch(&mut checks.history, key,",
                              "touch(&mut checks.history, &req.effective,")
    elif trial == "different_fallback":
        source = replace_once(source, ".unwrap_or(0.4)", ".unwrap_or(0.5)")
    else:
        require(trial is None, "unknown trial")
    (tmp / "preflight.rs").write_text(source, encoding="utf-8")
    for name in ("details.rs", "cases.rs"):
        (tmp / name).write_bytes((HERE / name).read_bytes())
    subprocess.run(RUSTC + FLAGS + ["--crate-type=rlib", "details.rs"], cwd=tmp, check=True)
    args = RUSTC + FLAGS + ["-L", f"dependency={DEPS}"]
    for name in CRATES:
        lib, = DEPS.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    return args + ["--extern", "details=libdetails.rlib"]


def read_object(tmp):
    # The release build really links. Only the original relocatable objects
    # emitted by rustc after ThinLTO are candidates, never the linked bytes.
    bodies = []
    units = sorted(tmp.glob("*.rcgu.o"))
    for path in units:
        data = path.read_bytes()
        if b"9preflight9preflight17h" not in data:
            continue
        obj = u.Object(data)
        for names, section, pos, size in obj.functions():
            if any(n.startswith("_ZN9preflight9preflight17h") for n in names):
                bodies.append((obj, names, section, pos, size))
    (obj, names, section, pos, size), = bodies
    symbol, = names
    require(pos == 0 and obj.section_name(section) == ".text." + symbol
            and len(obj.section(section)) == size, "complete function section")
    body, fields = obj.body(section, pos, size)
    refs = [dict(offset=k, width=4, kind=kind, symbol=obj.symbol(si), addend=add)
            for k, (kind, si, add) in sorted(obj.relocations(section).items())]
    require(fields == tuple((r["offset"], 4) for r in refs), "unexpected field width or relaxation")
    frame = obj.frame(section, pos)
    require(frame is not None and frame["range"] == size, "compiler FDE")
    # The local 0.4 pool symbol is a zero-sized constant. Read all eight bytes.
    pools = [(k, si) for k, (kind, si, _) in obj.relocations(section).items()
             if kind == 2 and obj.symbol(si).startswith(".LCPI")]
    (_, si), = pools
    _, _, sec, at, _ = obj.syms[si]
    require(obj.section_name(sec).startswith(".rodata"), "fallback pool section")
    fallback = obj.section(sec)[at:at+8]
    # The MAX date symbol is defined by a separate post-LTO object. Keep
    # actual helper sizes to disambiguate the two distinct or_default calls.
    definitions = {}
    symbols = {row["symbol"] for row in refs}
    for path in units:
        data = path.read_bytes()
        if not any(name.encode() in data for name in symbols):
            continue
        unit = u.Object(data)
        for name, kind, sec, at, length in unit.syms:
            if not sec or not length or unit.text(name) not in symbols:
                continue
            symbol_name = unit.text(name)
            item = dict(size=length, type=kind)
            if kind == 1:
                require(unit.section_name(sec).startswith(".rodata"), "date data section")
                item["data"] = unit.section(sec)[at:at+length].hex()
            require(symbol_name not in definitions or definitions[symbol_name] == item, "ambiguous definition")
            definitions[symbol_name] = item
    return body, dict(symbol=symbol, size=size, frame=frame, relocations=refs, fallback=fallback.hex(),
                      definitions=definitions)


def build(trial=None, tests=False):
    with tempfile.TemporaryDirectory(dir=SCRATCH) as folder:
        tmp = Path(folder)
        args = prepare(tmp, trial)
        subprocess.run(args + BINARY + ["preflight.rs"], cwd=tmp, check=True)
        require((tmp / "preflight").is_file(), "link failed")
        result = read_object(tmp)
        if tests:
            subprocess.run(args + ["-Clto=thin", "--test", "preflight.rs", "-o", "cases"], cwd=tmp, check=True)
            subprocess.run(["./cases", "--test-threads=1"], cwd=tmp, check=True)
        return result
