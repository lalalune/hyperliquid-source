"""Compare the rebuilt spot-deploy gas-auction reply builder with node 115 0x2f055b0. Static; runs no node code.

The model is two rustc invocations, as in RE-012-i3921-spot-event-record-2f145c0: an rlib with 8 codegen units, then an
executable linked with -C lto=thin (5 codegen units, -C save-temps) whose post-LTO objects for the rlib are compared;
unresolved externals are ignored at link time. chrono 0.4.38, anyhow, bytes, rmp-serde, serde_json (the shared l1 Error
model of RE-001-i3925-vaults-error-drop, harness/src/tags.rs) and tikv-jemallocator come from the locked offline cargo
build of harness/Cargo.toml (vendored sources in the repository). The model source is harness/src/spot_meta.rs.
"""
from pathlib import Path
import copy
import json
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import rebuild_match  # noqa: E402
from rebuild_match import ROOT, Object, Spec, main  # noqa: E402

DEPS = str((HERE / "harness/Cargo.toml").relative_to(ROOT))
FLAGS = ["--edition=2021", "-O", "-C", "overflow-checks=yes"]
LIBS = ("chrono", "anyhow", "bytes", "rmp_serde", "serde_json")


def _strict_object_pairs_223_0204(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


class RustcSpec(Spec):
    @property
    def build(self):
        h = str((HERE / "harness").relative_to(ROOT))
        lib = ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=8", "--crate-type=rlib", "--crate-name=state"]
        for name in LIBS:
            lib += ["--extern", name]
        return [["cargo", self.toolchain, "build", "--offline", "--locked", "--release", "-j5",
                 "--manifest-path", DEPS],
                lib + [h + "/src/spot_meta.rs"],
                ["rustc", self.toolchain] + FLAGS + ["-C", "codegen-units=5", "-C", "lto=thin", "-C", "save-temps",
                 "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all", "--crate-type=bin", "--crate-name=m",
                 "--extern", "tikv_jemallocator", "--extern", "state", h + "/top.rs"]]


def rlib(deps, name):
    found = sorted(deps.glob("lib%s-*.rlib" % name))
    if len(found) != 1:
        raise ValueError("expected one %s rlib, found %d" % (name, len(found)))
    return found[0]


def compile_functions(spec, target_dir):
    if target_dir.exists() and any(target_dir.iterdir()):
        raise ValueError("the build directory must be empty")
    out = target_dir / "out"
    out.mkdir(parents=True)
    cargo, lib, top = spec.build
    subprocess.run(cargo + ["--target-dir", str(target_dir / "deps")], cwd=ROOT, check=True)
    deps = target_dir / "deps/release/deps"
    common = ["--out-dir", str(out), "-L", "dependency=%s" % deps]
    lib = ["%s=%s" % (a, rlib(deps, a)) if a in LIBS else a for a in lib]
    subprocess.run(lib + common, cwd=ROOT, check=True)
    alloc = rlib(deps, "tikv_jemallocator")
    top = ["tikv_jemallocator=%s" % alloc if a == "tikv_jemallocator" else
           "state=%s" % (out / "libstate.rlib") if a == "state" else a for a in top]
    subprocess.run(top + common, cwd=ROOT, check=True)
    for path in sorted(out.glob("m.state.*.rcgu.o")):
        yield from Object(path.read_bytes()).functions()



# Jump tables. The switch over the l1 Error tag uses four relative jump tables in .rodata.gas_info. Their entries are
# R_X86_64_PC32 relocations against the function section (.text.gas_info), so Object.constant cannot read them as data.
# jump_constant records each entry's addend; jump_table_matches resolves the node table entries (target = table base +
# signed entry) and requires every one to land on the same function offset as the rebuilt entry (addend - entry offset).
FUNCTION = 0x2F055B0
_constant = Object.constant
_matches = rebuild_match.constant_matches


def jump_constant(self, i, skip):
    sym = self.symbols[i]
    if 0 < sym[3] < len(self.head) and self.text(self.names + self.head[sym[3]][0]) == ".rodata.gas_info":
        head = self.head[sym[3]]
        start, size = sym[4] + skip, head[5] - sym[4] - skip
        rows = self.relocations(sym[3], start, size)
        entries = []
        for offset, kind, target, addend in rows:
            name = self.text(self.names + self.head[self.symbols[target][3]][0])
            if kind != 2 or name != ".text.gas_info":
                raise ValueError("unexpected jump table relocation %s %d" % (name, kind))
            entries.append([offset, addend - offset])
        return {"bytes": self.raw[head[4] + start:head[4] + start + size].hex(), "pointers": [], "jump_table": entries}
    return _constant(self, i, skip)


def jump_table_matches(node, constant, at):
    entries = constant.get("jump_table")
    if entries is None:
        return _matches(node, constant, at)
    if not entries or len(entries) * 4 != len(bytes.fromhex(constant["bytes"])):
        return False
    for offset, target in entries:
        value, = struct.unpack("<i", node.read(at + offset, 4))
        if at + value != FUNCTION + target:
            return False
    return True


Object.constant = jump_constant
rebuild_match.constant_matches = jump_table_matches

rebuild_match.compile_functions = compile_functions
SPEC = RustcSpec(
    packet=HERE,
    package="state",
    targets=[(0x2F055B0, r"^gas_info$")],
    anchors={r"^last_bucket_start_time$": 0x64DFFE8, r"^current_gas$": 0x64E6AC8},
    callers={0x2F055B0: []},
)



def jump_table_control():
    """Moving one jump-table entry by one byte, or dropping one, must fail the check."""
    node = rebuild_match.Node()
    doc = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_223_0204)
    blob = (HERE / "bodies.bin").read_bytes()
    rebuild_match.check(SPEC, node, doc, blob)
    rows = [r for r in doc["records"][0]["relocations"] if r["constant"] and "jump_table" in r["constant"]]
    rejected = 0
    for change in ("move", "drop"):
        for index in range(len(rows)):
            bad = copy.deepcopy(doc)
            table = [r for r in bad["records"][0]["relocations"] if r["constant"] and "jump_table" in r["constant"]]
            entries = table[index]["constant"]["jump_table"]
            if change == "move":
                entries[len(entries) // 2][1] += 1
            else:
                entries.pop()
            try:
                rebuild_match.check(SPEC, node, bad, blob)
            except ValueError:
                rejected += 1
    print("jump tables: %d relocations, %d entries; %d of %d edited copies rejected" % (
        len(rows), sum(len(r["constant"]["jump_table"]) for r in rows), rejected, 2 * len(rows)))
    return 0 if rejected == 2 * len(rows) else 1


if __name__ == "__main__":
    if sys.argv[1:] == ["--jump-table-control"]:
        sys.exit(jump_table_control())
    sys.exit(main(SPEC))
