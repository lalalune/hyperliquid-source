"""Offline clean-room Rust object compiler for RE-010 #3924 liquidation group selectors.

Compiles ELF relocatable objects (--emit=obj) only; no binary is linked or executed.
"""
from pathlib import Path
import re
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
GROUPS_SRC = HERE / "groups.rs"
LIB = ITEMS / "RE-010-node115-dispatch-low-asset-scopes/lib"
B19 = ITEMS / "RE-004-i3908-b19-wire-asset-and-scaled-product/harness/l1/src"
L1_MAP = ROOT / "src/node115-base/src/l1_map.rs"

LAYOUTS = ("timed", "recording")
RUSTC_BASE = [
    "rustc",
    "+1.95.0",
    "-O",
    "-Coverflow-checks=yes",
    "--target=x86_64-unknown-linux-gnu",
    "-Awarnings",
]
SELECTOR_FLAGS = [
    "--edition=2024",
    "--crate-name=groups",
    "-Ccodegen-units=16",
    "--crate-type=bin",
    "-Cembed-bitcode=yes",
    "-Clto=thin",
    "-Cllvm-args=-phi-node-folding-threshold=0",
    "--emit=obj",
]


def one(text, old, new):
    if text.count(old) != 1:
        raise ValueError("unexpected source anchor: " + old)
    return text.replace(old, new)


def write_opaque(td):
    err = one(
        (LIB / "err.rs").read_text(),
        "TooMany(*const ())",
        "TooMany(std::mem::MaybeUninit<*const ()>)",
    )
    (td / "opaque_err.rs").write_text(err)
    resolve = one(
        (B19 / "resolve.rs").read_text(),
        "black_box((id, meta.spot_infos.len()));",
        "black_box((id, meta));",
    )
    (td / "resolve.rs").write_text(resolve)
    lib_text = (LIB / "lib.rs").read_text().replace("../../", str(LIB) + "/../../")
    lib_text = one(lib_text, "pub mod err;", '#[path="opaque_err.rs"] pub mod err;')
    lib_text, count = re.subn(r'(?m)^#\[path = ".*/resolve\.rs"\]$', '#[path="resolve.rs"]', lib_text)
    if count != 1:
        raise ValueError("unexpected resolve.rs path attribute")
    (td / "opaque.rs").write_text(lib_text)


def selector_source():
    return one(
        GROUPS_SRC.read_text(),
        "../../../src/node115-base/src/l1_map.rs",
        str(L1_MAP),
    )


def _compile_pass(extract, extra_cfgs=(), drop_phi_flag=False):
    (ROOT / "work").mkdir(exist_ok=True)
    results = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work", prefix="re010-grp-") as name:
        td = Path(name)
        write_opaque(td)
        remap = [
            f"--remap-path-prefix={td}=/probe",
            f"--remap-path-prefix={ROOT}=/repository",
        ]
        subprocess.run(
            RUSTC_BASE
            + remap
            + [
                "--edition=2021",
                "--crate-type=rlib",
                "--crate-name=opaque",
                "-Ccodegen-units=256",
                "opaque.rs",
            ],
            cwd=td,
            check=True,
        )
        src_text = selector_source()
        flags = [f for f in SELECTOR_FLAGS if not (drop_phi_flag and "phi-node-folding" in f)]
        for layout in LAYOUTS:
            out = td / layout
            out.mkdir()
            src = out / "groups.rs"
            src.write_text(src_text)
            cfg_args = ["--cfg", layout]
            for c in extra_cfgs:
                cfg_args.extend(["--cfg", c])
            subprocess.run(
                RUSTC_BASE
                + remap
                + flags
                + ["--extern", "opaque=libopaque.rlib"]
                + cfg_args
                + [str(src), "--out-dir", str(out)],
                cwd=td,
                check=True,
            )
            results[layout] = extract(out)
    return results


def compile_dual(extract):
    """Run two independent clean offline compilation passes and assert byte-identical outputs."""
    pass_a = _compile_pass(extract)
    pass_b = _compile_pass(extract)
    if pass_a != pass_b:
        raise ValueError("dual offline compilation passes diverged")
    return pass_a


def compile_controls(extract_any):
    """Compile negative compiler controls: `>` comparison and default PHI folding threshold."""
    gt = _compile_pass(extract_any, extra_cfgs=("control_gt",), drop_phi_flag=False)
    default_phi = _compile_pass(extract_any, extra_cfgs=(), drop_phi_flag=True)
    return {"control_gt": gt, "control_default_phi": default_phi}


def rustc_version():
    out = subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip()
    return out
