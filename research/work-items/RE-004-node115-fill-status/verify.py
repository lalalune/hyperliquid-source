"""Compare the rebuilt order status functions with node 115 0x5a22c10 (perp) and 0x5a22910 (spot). Static; runs no node code.

The model is two rustc invocations: the rlib harness/l1 (one codegen unit), then the executable harness/status.rs with
-C lto=thin -C save-temps, whose post-LTO objects are compared. Nothing is linked: the linker is the command "true".
rustc runs on any host that has the target x86_64-unknown-linux-gnu installed.
"""
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Object, Spec, main, require  # noqa: E402

FLAGS = ["--target", "x86_64-unknown-linux-gnu", "--edition=2021", "-O", "-C", "overflow-checks=yes"]


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        return [["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=1", "--crate-type=rlib", "--crate-name=l1",
                                                     h + "/l1/src/lib.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=16", "-C", "lto=thin", "-C", "save-temps",
                                                     "-C", "linker=true", "--extern", "l1", h + "/status.rs"]]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(sorted(target_dir.iterdir())), "the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    lib, top = spec.build
    subprocess.run(lib + ["--out-dir", str(out)], cwd=ROOT, check=True)
    top = ["l1=%s" % (out / "libl1.rlib") if a == "l1" else a for a in top]
    subprocess.run(top + ["--out-dir", str(out)], cwd=ROOT, check=True)
    # Constants of the rlib (panic Locations, the power table) are defined in its own post-LTO objects: attach them by name.
    known = {}
    for path in sorted(out.glob("status.l1.*.rcgu.o")):
        obj = Object(path.read_bytes())
        for i, sym in enumerate(obj.symbols):
            if sym[0] and 0 < sym[3] < len(obj.head):
                known[obj.name(i)] = obj.constant(i, 0)
    found = []
    for path in sorted(out.glob("status.status.*.rcgu.o")):
        for name, code, rows in Object(path.read_bytes()).functions():
            for row in rows:
                if row["kind"] == 2 and row["constant"] is None and row["addend"] == -4:
                    row["constant"] = known.get(row["symbol"])
                # The promotion suffix of ThinLTO depends on the build directory.
                row["symbol"] = re.sub(r"[.]llvm[.][0-9]+$", "", row["symbol"])
            found.append((name, code, rows))
    return found


rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="status",
    targets=[(0x5A22910, r"^spot_status$"), (0x5A22C10, r"^perp_status$")],
)

if __name__ == "__main__":
    sys.exit(main(SPEC))
