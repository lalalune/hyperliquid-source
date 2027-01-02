"""Compare the rebuilt fee payer choice with node 115 0x54e46c0 and 0x54e50b0. Static; runs no node code.

The model is two rustc invocations: the rlib harness/l1, then the executable harness/top.rs with -C lto=thin -C save-temps,
whose post-LTO objects for l1 are compared. Nothing is linked: the linker is the command "true". harness/jemalloc.rs is the
allocator interface. rustc runs on any host that has the target x86_64-unknown-linux-gnu installed.
"""
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Node, Object, Spec, main, require  # noqa: E402

FLAGS = ["--target", "x86_64-unknown-linux-gnu", "--edition=2021", "-O", "-C", "overflow-checks=yes", "-C", "codegen-units=16"]


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        return [["rustc", self.toolchain] + FLAGS + ["-C", "linker-plugin-lto", "--crate-type=rlib", "--crate-name=l1",
                                                     h + "/l1/src/lib.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "lto=thin", "-C", "save-temps", "-C", "linker=true",
                                                     "--crate-name=m", "--extern", "l1", h + "/top.rs"]]


def compile_functions(spec, out):
    require(not out.exists() or not any(sorted(out.iterdir())), "the build directory must be empty")
    out.mkdir(parents=True, exist_ok=True)
    for unit in spec.build:
        unit = ["l1=%s" % (out / "libl1.rlib") if unit[i - 1] == "--extern" else a for i, a in enumerate(unit)]
        subprocess.run(unit + ["--out-dir", str(out)], cwd=ROOT, check=True)
    # A constant that ThinLTO promoted is defined in the object of another unit: attach it by name.
    known, found = {}, []
    objects = [Object(p.read_bytes()) for p in sorted(out.glob("m.*.rcgu.o")) if p.read_bytes()[:4] == b"\x7fELF"]
    for obj in objects:
        for i, sym in enumerate(obj.symbols):
            if sym[0] and 0 < sym[3] < len(obj.head):
                known[obj.name(i)] = obj.constant(i, 0)
    for path in sorted(out.glob("m.l1.*.rcgu.o")):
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
    package="l1",
    targets=[(0x54E46C0, r"3fee11fee_payer_a17h"), (0x54E50B0, r"3fee11fee_payer_b17h")],
    anchors={r"7convert17h": 0x4217E60, r"16binary_search_by17h": 0x4556D70, r"9from_iter17h": 0x3D71740,
             r"3ptr\d+drop_in_place": 0x5630000, r"^_Unwind_Resume$": 0x63F0A50, r"20usdc_wei_per_base_sz17h": 0x64E7168,
             r"8can_hold17h": 0x64E64A0, r"9available17h": 0x64E5078, r"8grow_one17h": 0x64E64D8,
             r"^_rjem_malloc$": 0x64DF480, r"^_rjem_sdallocx$": 0x64DF4A0},
)

# Calls through the global offset table: slot -> function in the relocations of the node.
SLOTS = {0x64E7168: 0x3C49360, 0x64E64A0: 0x3BF4FA0, 0x64E5078: 0x446BDD0, 0x64E64D8: 0x43BBBF0, 0x64DF480: 0x6355830,
         0x64DF4A0: 0x635DE30}

if __name__ == "__main__":
    pointers = Node().pointers
    require(all(pointers.get(slot) == at for slot, at in SLOTS.items()), "global offset table")
    sys.exit(main(SPEC))
