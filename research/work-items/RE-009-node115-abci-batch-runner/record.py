"""Static RE-009 comparison of the #115 apply_block batch runner and the collect and drop code it instantiates."""
import argparse
import importlib.util
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = Path(__file__).resolve().parents[3] / "research/work-items"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ITEMS / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


conv = load("conversions", "RE-009-node115-abci-outcome-map-conversions/record.py")
base, require = conv.base, conv.require
PROBE = HERE / "probe"

DROP = "drop_in_place$LT$"
CHECKED = "$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$run..Checked$GT$$RP$"
PRIOR = "$LP$$RF$run..Batch$C$alloc..vec..Vec$LT$core..result..Result$LT$$LP$$RP$$C$run..Status$GT$$GT$$RP$"
REPLY = "$LP$run..Outcome$C$usize$RP$"
REPLIES = "alloc..vec..Vec$LT$run..Outcome$GT$"
IN_PLACE = "alloc..vec..in_place_drop..InPlaceDstDataSrcBufDrop$LT$"
conv.HERE, conv.PROBE = HERE, PROBE
conv.ROLES = {
    "run": ("run", ("3run23Engine$LT$_$C$_$C$_$GT$3run17h",), (0x5486610, 0x54864A0)),
    "batch_collect": ("run", ("16in_place_collect18from_iter_in_place17h",), (0x5961480, 0x59618E0)),
    "reply_collect": ("run", ("16in_place_collect18from_iter_in_place17h",), (0x5961310,)),
    "row_collect": ("run", ("SpecFromIter$LT$T$C$I$GT$$u20$for$u20$alloc..vec..Vec$LT$T$GT$$GT$9from_iter17h",),
                    (0x5B31FC0, 0x5B324B0)),
    "checked_slice_drop": ("run", (DROP + "$u5b$" + CHECKED + "$u5d$$GT$17h",), (0x5951050,)),
    "checked_batch_drop": ("run", (DROP + CHECKED + "$GT$17h",), (0x5950F40,)),
    "checked_iterator_drop": ("run", (DROP + "core..iter..adapters..map..Map$LT$alloc..vec..into_iter..IntoIter$LT$" + CHECKED,), (0x5953400,)),
    "batch_collect_guard": ("run", (DROP + IN_PLACE + CHECKED,), (0x59515A0,)),
    "reply_slice_drop": ("run", (DROP + "$u5b$" + REPLIES + "$u5d$$GT$17h",), (0x59598A0,)),
    "checked_rows_drop": ("run", ("vec..into_iter..IntoIter$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",), (0x59D2E10,)),
    "indexed_reply_vec_drop": ("run", (DROP + "alloc..vec..Vec$LT$" + REPLY + "$GT$$GT$17h",), (0x5B0A2D0,)),
    "reply_collect_guard": ("run", (DROP + IN_PLACE + REPLY,), (0x594DC60,)),
    "indexed_reply_iterator_drop": ("run", (DROP + "alloc..vec..into_iter..IntoIter$LT$" + REPLY + "$GT$$GT$17h",), (0x5947F00,)),
    "vec_drain_drop": ("splice", ("vec..drain..Drain$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",), (0x5820A90,)),
    "rayon_drain_drop": ("run", (DROP + "rayon..vec..Drain$LT$",), (0x5B17360,)),
}
FOLD, TRY_FOLD = "iterator..Iterator$GT$4fold17h", "iterator..Iterator$GT$8try_fold17h"
STATUS, OUTCOME = DROP + "run..Status$GT$17h", DROP + "run..Outcome$GT$17h"
conv.CODE = {
    0x5867480: (FOLD,), 0x5865D80: (FOLD,), 0x58679A0: (TRY_FOLD,), 0x5868030: (TRY_FOLD,),
    0x5951270: (STATUS,), 0x5B1B250: (STATUS,), 0x59557A0: (OUTCOME,), 0x5B232A0: (OUTCOME,),
    0x5958150: (DROP + REPLIES + "$GT$17h",),
    0x564B5F0: ("5rayon", "rayon.."), 0x564BAB0: ("5rayon", "rayon.."), 0x5B2A130: ("3run7observe17h",),
    0x5C842E0: ("8Timespec3now",), 0x5247710: ("btree..map..BTreeMap$LT$", "5btree3map8BTreeMap"),
    **{a: (DROP + "alloc..vec..Vec$LT$" + CHECKED + "$GT$$GT$17h",) for a in (0x5B1A890, 0x562F3B0)},
    0x57DB900: (DROP + PRIOR + "$GT$17h",), 0x5B0C670: (DROP + PRIOR + "$GT$17h",),
    0x57E1310: ("core..ops..drop..Drop$GT$..drop..DropGuard$LT$" + PRIOR,),
    0x562C6E0: (DROP + "alloc..vec..Vec$LT$" + PRIOR + "$GT$$GT$17h",),
}
OPEN, STAND_IN = "open, the compiled copy differs", "stand-in"
conv.DIFFERS = {
    **{a: OPEN for a in (0x564B5F0, 0x564BAB0, 0x58679A0, 0x5868030, 0x5867480, 0x5865D80)},
    0x5820A90: "matched by the sixteen-unit build only",
    **{a: STAND_IN for a in (0x5951270, 0x5B1B250, 0x59557A0, 0x5B232A0, 0x5B2A130)},
}
SOURCE = {}
conv.GOT = {**conv.GOT, 0x64DF588: (0x635A7A0, "realloc"), 0x64DF520: (0x1681DA0, "panic_const_add_overflow"),
            0x64DF570: (0x16817E0, "16slice_index_fail")}


def dependencies(out):
    """rayon 1.10.0 and rayon-core 1.12.1 from sources vendored in this repository. The cargo home is empty."""
    shutil.rmtree(out, ignore_errors=True)
    with tempfile.TemporaryDirectory() as home:
        subprocess.run(["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked", "--target-dir", out,
                        "--manifest-path", base.ROOT / "src/node115-risk-spot-keyed-refresh/Cargo.toml"],
                       cwd=base.ROOT, check=True, env={**os.environ, "CARGO_HOME": home}, stderr=subprocess.DEVNULL)


def rustc(out, sources=PROBE, only=("run", "splice")):
    """A linked static library: the standard library then keeps its own calling conventions."""
    deps = conv.OUT / "deps/release/deps"
    extern = []
    for name in ("rayon", "tikv_jemallocator"):
        path, = deps.glob("lib%s-*.rlib" % name)
        extern += ["--extern", "%s=%s" % (name, path)]
    for folder, count in (("run", 5), ("splice", 16)):
        shutil.rmtree(out / folder, ignore_errors=True)
        (out / folder).mkdir(parents=True)
        if folder in only:
            subprocess.run([*base.BASE, "-Clto=thin", "-Ccodegen-units=%d" % count, "-Csave-temps", "--crate-type=staticlib",
                            "-L", "dependency=%s" % deps, *extern, "--out-dir", out / folder, sources / "run.rs"],
                           cwd=base.ROOT, check=True)


def units(out, role):
    """Name the constants ThinLTO promoted: they are undefined in the function's object and defined in a sibling."""
    SOURCE["now"] = conv.ROLES[role][0]
    return [(*u[:3], [(r, ref, (ref, place[1]) if ref.startswith("anon.") and not place[0] else place) for r, ref, place in u[3]])
            for u in conv_units(out, role)]


def constant(obj, index, value, target, va):
    """A panic Location by content. The vendored rayon of #115 lives in another directory, so compare below rayon/."""
    found = [(obj, index, value)]
    if isinstance(index, str):
        found = []
        for file in sorted((conv.OUT / SOURCE["now"]).glob("*.o")):
            other = base.LocalData(file.read_bytes())
            names = other.read(other.links(other.symtab)[0])
            found += [(other, i, v + value) for o, _, _, i, v, _ in other.symbols
                      if 0 < i < len(other.secs) and names[o:names.index(0, o)].decode() == index]
    require(len(found) == 1, (hex(va), index))
    obj, index, value = found[0]
    (at, info, add), = [r for i, s in enumerate(obj.secs) if s["type"] == 4 and obj.links(i) == (obj.symtab, index)
                        for r in struct.iter_unpack("<QQq", obj.read(i)) if r[0] == value]
    _, _, _, text, start, _ = obj.symbols[info >> 32]
    size, *place = struct.unpack("<QII", obj.read(index)[value + 8:value + 24])
    path = obj.read(text)[start + add:start + add + size].decode()
    other, *native = struct.unpack("<QII", target.read(va + 8, 16))
    full = target.read(target.relative[va], other).decode()
    tail = path.split("/src/")[-1] if "/rayon-1.10.0/" in path else path
    require(place == native and full == path or "/rayon/src/" + tail == full[-len("/rayon/src/" + tail):] and place == native, (path, full))
    return "%s:%d:%d" % (full, *native)


def controls(out, target):
    rows = []
    for label, old, new, role, start in (
            ("no histogram call in the second copy", "observe(hook, false, &start)", "", "run", 0x54864A0),
            ("histogram after the refused set exists", "let mut refused: BTreeSet<User> = BTreeSet::new();\n", "", "run", 0x54864A0),
            ("no start time", "let start = Instant::now();", "let start: Instant = unsafe { std::mem::zeroed() };", "run", 0x5486610),
            ("refused users in a vector", "BTreeSet<User> = BTreeSet::new()", "Refused = Refused(Vec::new())", "run", 0x5486610),
            ("success tag one lower", "Nested { detail: Vec<Status> } = 0x1a1", "Nested { detail: Vec<Status> } = 0x1a0", "checked_rows_drop", 0x59D2E10),
            ("sixteen-byte index", "let mut done: Vec<(Outcome, usize)>", "let mut done: Vec<(Outcome, u128)>", "row_collect", 0x5B31FC0)):
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        (folder / "probe").mkdir(parents=True)
        text = (PROBE / "run.rs").read_text()
        require(old in text, label)
        text = text.replace(old, new)
        if label.startswith("histogram"):
            text = text.replace("        if A == SECOND {", "        " + old + "        refused.insert([0; 20]);\n        if A == SECOND {")
        if "vector" in label:
            text += "struct Refused(Vec<User>);\nimpl Refused { fn insert(&mut self, user: User) { self.0.push(user) } }\n"
        if "index" in label:
            text = text.replace("(Outcome { reply, user }, index)", "(Outcome { reply, user }, index as u128)")
        (folder / "probe/run.rs").write_text(text)
        rustc(folder / "out", folder / "probe", ("run",))
        native, token = target.body(start), conv.ROLES[role][1][0]
        # An empty list would mean the function was inlined away, so the control would prove nothing.
        found = list(base.functions(folder / "out/run", token))
        require(found and not any(conv.qualifies(u[2], native, u[3]) for u in found), label)
        rows.append(dict(control=label, start=hex(start), native_bytes=len(native),
                         body_bytes=sorted(len(u[2]) for u in found)))
        print("rejected", rows[-1])
    return rows


conv_units, conv.units = conv.units, units
conv.constant, conv.controls = constant, controls

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    conv.OUT = args.out.resolve()
    conv.OUT.mkdir(parents=True, exist_ok=True)
    dependencies(conv.OUT / "deps")
    rustc(conv.OUT)
    conv.audit(conv.OUT, args.write)
