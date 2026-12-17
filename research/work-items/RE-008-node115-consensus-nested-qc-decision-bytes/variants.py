"""Rebuild source variants of the nested certificate decision and compare each with #115.

Usage from the repository root: python3 -B research/work-items/RE-008-node115-consensus-nested-qc-decision-bytes/variants.py
Each variant applies text edits to the committed src/main.rs, builds it under work/ and prints
the byte_progress comparison (or the body length when it differs from 749).
"""
import importlib.util, os, shutil, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("qc_rebuild", HERE / "rebuild.py")
rb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rb)

P = 'panic!("observed qc for newer hardfork, crashing. current={}, observed={}, qc={self}", ctx.hardfork(), self.hardfork)'
IF = '                if self.verify(ctx).is_ok() {\n                    ' + P + ';\n                }'
ERR = 'let err = Err(QcError::HardforkMismatch { observed: self.hardfork, current: ctx.hardfork });'
PROBE_START = '    if std::env::args().count() > 1 {'
VARIANTS = {
    "ctrl": [],
    "err_local": [(ERR, 'let err = QcError::HardforkMismatch { observed: self.hardfork, current: ctx.hardfork };'),
                  ('            return err;', '            return Err(err);')],
    "bada_tuple": [("BadA { msg: String, n: u64 }", "BadA(String)")],
    "ctx_readonly": [("pub cache: std::sync::atomic::AtomicU64,", "pub cache: u64,"),
                     ("cache: std::sync::atomic::AtomicU64::new(0),", "cache: 0,")],
    "if_let_ok": [(IF, '                if let Ok(()) = self.verify(ctx) {\n                    ' + P + ';\n                }')],
    "match_verify": [(IF, '                match self.verify(ctx) {\n                    Ok(()) => ' + P + ',\n                    Err(_) => {}\n                }')],
    "no_layout_probe": [("PROBE", "")],
}


def apply(src, edits):
    for old, new in edits:
        if old == "PROBE":
            a = src.index(PROBE_START)
            b = src.index("        return;\n    }\n", a) + len("        return;\n    }\n")
            src = src[:a] + src[b:]
            continue
        if src.count(old) != 1:
            raise ValueError("edit anchor not unique: %r" % old[:60])
        src = src.replace(old, new)
    return src


def main():
    base = (HERE / "src/main.rs").read_text()
    tgt = rb.target_body()
    for name, edits in VARIANTS.items():
        d = ROOT / "work/re008-nested-qc-variants" / name
        (d / "src").mkdir(parents=True, exist_ok=True)
        shutil.copy(HERE / "Cargo.toml", d / "Cargo.toml")
        shutil.copy(HERE / "Cargo.lock", d / "Cargo.lock")
        (d / "src/main.rs").write_text(apply(base, edits))
        env = {**os.environ, "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
               "RUSTFLAGS": "-C link-arg=-Wl,--emit-relocs", "CARGO_TARGET_DIR": str(d / "target")}
        r = subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"],
                           cwd=d, env=env, capture_output=True, text=True)
        if r.returncode:
            print(name, "build failed", r.stderr[-200:])
            continue
        _, _, body, relocs = rb.function_and_relocations((d / "target/release/qc-decide").read_bytes())
        if len(body) != len(tgt):
            print(name, "length", len(body), "target", len(tgt))
            continue
        c = rb.byte_progress.compare(body, tgt, relocs)
        print(name, "length", len(body), "equal_non_relocation", c["equal_non_relocation_bytes"], "/", c["non_relocation_bytes"])


if __name__ == "__main__":
    sys.exit(main())
