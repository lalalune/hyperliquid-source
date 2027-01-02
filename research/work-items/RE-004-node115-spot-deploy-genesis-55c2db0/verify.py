"""Compare the rebuilt genesis of a deployed spot token with node 115 0x55c2db0. Static; runs no node code.

The model is three rustc invocations: the rlib harness/books, the rlib harness/l1 (4 codegen units), then the executable
harness/top.rs with -C lto=thin -C save-temps, whose post-LTO objects for l1 are compared. Nothing is linked: the linker is
the command "true". indexmap 2.7.1 comes from the locked offline cargo build of harness/Cargo.toml (vendored source in the
repository); harness/jemalloc.rs is the allocator interface. rustc runs on any host that has the target
x86_64-unknown-linux-gnu installed.
"""
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Node, Object, Spec, main, require  # noqa: E402

TRIPLE = "x86_64-unknown-linux-gnu"
FLAGS = ["--target", TRIPLE, "--edition=2021", "-O", "-C", "overflow-checks=yes"]


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        rlib = ["rustc", self.toolchain] + FLAGS + ["-C", "linker-plugin-lto", "--crate-type=rlib"]
        return [["cargo", self.toolchain, "build", "-q", "-p", "indexmap", "--offline", "--locked", "--release", "-j4",
                 "--target", TRIPLE, "--manifest-path", h + "/Cargo.toml"],
                rlib + ["-C", "codegen-units=16", "--crate-name=books", h + "/books/src/books.rs"],
                rlib + ["-C", "codegen-units=4", "--crate-name=l1", "--extern", "books", "--extern", "indexmap",
                        h + "/l1/src/lib.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=16", "-C", "lto=thin", "-C", "save-temps",
                                                     "-C", "linker=true", "--crate-name=m", "--extern", "l1", h + "/top.rs"]]


def compile_functions(spec, target_dir):
    require(not target_dir.exists() or not any(target_dir.iterdir()), "the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    cargo, *units = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps" / TRIPLE / "release/deps"
    path = {"books": out / "libbooks.rlib", "l1": out / "libl1.rlib"}
    rlibs = sorted(deps.glob("libindexmap-*.rlib"))
    require(len(rlibs) == 1, "exactly one indexmap rlib")
    path["indexmap"] = rlibs[0]
    for unit in units:
        unit = ["%s=%s" % (a, path[a]) if unit[i - 1] == "--extern" else a for i, a in enumerate(unit)]
        subprocess.run(unit + ["--out-dir", str(out), "-L", "dependency=%s" % deps, "-L", "dependency=%s" % out],
                       cwd=ROOT, check=True)
    # Constants of other crates (the panic Location of books) are defined in their own post-LTO objects: attach them by name.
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
                # The promotion suffix of ThinLTO and the hashes of the indexmap crates depend on the build directory.
                row["symbol"] = re.sub(r"[.]llvm[.][0-9]+$", "", row["symbol"])
                if re.search("indexmap|hashbrown", row["symbol"]):
                    row["symbol"] = re.sub(r"17h[0-9a-f]{16}E$", "E", row["symbol"])
            found.append((name, code, rows))
    return found


rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="l1",
    targets=[(0x55C2DB0, r"7genesis7genesis17h")],
    anchors={r"14ledger_genesis17h": 0x64E7CC0, r"10token_name17h": 0x64E5050, r"10event_hash17h": 0x421DC00,
             r"3Log4send17h": 0x64EBC18, r"^_rjem_malloc$": 0x64DF480, r"^_rjem_sdallocx$": 0x64DF4A0,
             r"^_Unwind_Resume$": 0x63F0A50},
)

# Calls through the global offset table: slot -> function in the relocations of the node.
SLOTS = {0x64E7CC0: 0x3BF5120, 0x64E5050: 0x421B2E0, 0x64EBC18: 0x51FB310, 0x64DF480: 0x6355830, 0x64DF4A0: 0x635DE30}

if __name__ == "__main__":
    pointers = Node().pointers
    require(all(pointers.get(slot) == at for slot, at in SLOTS.items()), "global offset table")
    sys.exit(main(SPEC))
