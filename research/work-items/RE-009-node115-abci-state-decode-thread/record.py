"""Static RE-009 comparison of the state decoding thread of #115 and of three other thread starts."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parents[2] / "research/work-items"
SPEC = importlib.util.spec_from_file_location("maintenance", ITEMS / "RE-009-node115-abci-maintenance-thread/record.py")
prior = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(prior)
base, require, sha = prior.base, prior.require, prior.sha

PROBE = HERE / "probe"
ERROR = ITEMS / "RE-012-node115-gossip-error-ownership/error.rs"
SPAWN = "3std6thread9lifecycle15spawn_unchecked17h"
MAIN = "FnOnce40call_once$u7b$$u7b$vtable.shim$u7d$$u7d$17h"
CLOSURE = "drop_in_place$LT$std..thread..lifecycle..spawn_unchecked$LT$"
PACKET = "drop_in_place$LT$alloc..sync..ArcInner$LT$std..thread..lifecycle..Packet$LT$"
LOADED = "$LP$core..result..Result$LT$up..AbciState$C$error..NodeError$GT$$C$alloc..vec..Vec$LT$u8$GT$$RP$"
SLOT = "drop_in_place$LT$core..option..Option$LT$core..result..Result$LT$" + LOADED
# variant: (cfg, units of `up`, units of `engine`, {role: (symbol token, #115 bodies)})
VARIANTS = {
    "load": ("load", 5, 2, {
        "decode": ("9backtrace28__rust_begin_short_backtrace17h", (0x4D99190,)),
        "decode_spawn": (SPAWN, (0x2D46F90, 0x5613A70)),
        "decode_main": (MAIN, (0x2DD68B0, 0x561FCC0)),
        "decode_result_drop": (PACKET + LOADED, (0x2DEB7E0, 0x562C3E0))}),
    "slot": ("load", 4, 2, {"decode_slot_drop": (SLOT, (0x562ED30,))}),
    "upload": ("upload", 16, 2, {"upload_spawn": (SPAWN, (0x5614960,))}),
    "copy": ("copy", 16, 3, {
        "copy_spawn": (SPAWN, (0x15B80E0,)), "copy_main": (MAIN, (0x15B8FD0,)),
        "copy_closure_drop": (CLOSURE + "engine..spawn..s_copy", (0x15BB300,))}),
    "forever": ("forever", 16, 2, {
        "forever_spawn": (SPAWN, (0x2D47710,)), "forever_main": (MAIN, (0x2DD5F80,)),
        "forever_result_drop": (PACKET + "$u21$", (0x2E04FD0,)),
        "forever_call": ("AssertUnwindSafe$LT$F$GT$$u20$as$u20$core..ops..function..FnOnce", (0x2CF8EF0,))}),
}
NEW = CLOSURE + "engine..spawn..s_"
UNIT_DROP = PACKET + "$LP$$RP$$GT$"
# Direct callees without a record here: #115 address and symbol token.
CODE = {
    0x4BACEE0: "9rmp_serde6decode25Deserializer$LT$R$C$C$GT$9any_inner", 0x4DF4820: "drop_in_place$LT$std..io..error..Error$GT$17h",
    0x2DF6070: NEW + "load", 0x562F740: NEW + "load", 0x562ABD0: NEW + "upload", 0x2DF41C0: NEW + "forever",
    0x2DF1E80: SLOT, 0x565BFC0: "Packet$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h",
    0x5634BF0: "drop_in_place$LT$alloc..boxed..Box$LT$up..Exchange$GT$$GT$17h", 0x56309C0: "drop_in_place$LT$error..NodeError$GT$17h",
    0x56438E0: UNIT_DROP, 0x15C0400: UNIT_DROP, 0x15BEFA0: "drop_in_place$LT$std..thread..lifecycle..ThreadInit$GT$17h",
    0x15BF200: "drop_in_place$LT$std..thread..spawnhook..ChildSpawnHooks$GT$17h", 0x15BFAB0: "drop_in_place$LT$engine..spawn..s_copy..",
    0x2DDB600: "drop_in_place$LT$core..cell..UnsafeCell$LT$core..option..Option$LT$core..result..Result$LT$$u21$",
    0x2D47E30: "15spawn_unchecked28_$u7b$$u7b$closure$u7d$$u7d$28_$u7b$$u7b$closure$u7d$$u7d$17h",
}
GOT = {
    0x64E7228: (0x5A8EA90, prior.ARC), 0x64E86A8: (0x4D99160, prior.MAIN), 0x64E86B0: (0x4D99190, prior.MAIN), 0x64E1318: (0x155F9E0, prior.MAIN),
    0x64E1190: (0x155FA10, prior.MAIN), 0x64E7708: (0x5C826E0, "24___rust_foreign_exception"),
}
# vtable: (closure drop, its symbol, entry point, closure size)
VTABLES = {
    0x64512A0: (0x2DF6070, CLOSURE + "engine..spawn..s_load", 0x2DD68B0, 0x40),
    0x64AA768: (0x562F740, CLOSURE + "engine..spawn..s_load", 0x561FCC0, 0x40),
    0x64AA7A8: (0x562ABD0, CLOSURE + "engine..spawn..s_upload", 0x561FED0, 0x50),
    0x6400530: (0x15BB300, CLOSURE + "engine..spawn..s_copy", 0x15B8FD0, 0x58),
    0x64512C0: (0x2DF41C0, CLOSURE + "engine..spawn..s_forever", 0x2DD5F80, 0x30),
}
constant = prior.bind_constant


def bind_constant(target, objects, unit, field, va):
    if va not in VTABLES:
        return constant(target, objects, unit, field, va)
    drop, token, main, size = VTABLES[va]
    obj, index, value = prior.data(objects, unit[0], *field[3:])
    inner = {p - value: f for p, *f in prior.fields(obj, index) if p >= value}
    require(obj.read(index)[value:value + 32] == target.read(va, 32) == struct.pack("<QQQQ", 0, size, 8, 0), hex(va))
    require(token in inner[0][2] and MAIN in inner[24][2], inner)
    require((target.relative[va], target.relative[va + 24]) == (drop, main), hex(va))
    return dict(vtable=[hex(drop), hex(main)])


def configure():
    prior.ROLES = {role: spec for *_, roles in VARIANTS.values() for role, spec in roles.items()}
    prior.CODE, prior.GOT = {**prior.CODE, **CODE}, {**prior.GOT, **GOT}
    prior.IMPORTED = prior.IMPORTED | {"_Unwind_DeleteException"}
    prior.bind_constant = bind_constant


def dependencies(out):
    """rmp-serde 1.3.0 and serde from the sources vendored in this repository. The cargo home is empty."""
    shutil.rmtree(out, ignore_errors=True)
    profile = dict(PANIC="unwind", LTO="thin", CODEGEN_UNITS="16", OPT_LEVEL="3", OVERFLOW_CHECKS="true", STRIP="none", DEBUG="0")
    with tempfile.TemporaryDirectory() as home:
        env = {**os.environ, "CARGO_HOME": home, **{"CARGO_PROFILE_RELEASE_" + k: v for k, v in profile.items()}}
        subprocess.run(["cargo", "+1.95.0", "build", "-q", "--release", "--offline", "--locked", "--target-dir", out, "--manifest-path",
                        base.ROOT / "src/node-runtime/Cargo.toml", "-p", "rmp-serde", "-p", "serde"],
                       cwd=base.ROOT, check=True, env=env, stderr=subprocess.DEVNULL)


def rustc(out, variant, deps, sources=PROBE):
    """Three libraries, then a linked static library for a position-independent executable."""
    cfg, up, engine, _ = VARIANTS[variant]
    shutil.rmtree(out, ignore_errors=True)
    (out / "thread").mkdir(parents=True)
    found = ["-L", "dependency=%s" % deps, "-L", "dependency=%s" % out]
    crates = []
    for name in ("serde", "rmp_serde"):
        path, = deps.glob("lib%s-*.rlib" % name)
        crates += ["--extern", "%s=%s" % (name, path)]

    def link(name):
        return ["--extern", "%s=%s" % (name, out / ("lib%s.rlib" % name))]
    for name, source, flags in (
            ("error", ERROR, ["-Ccodegen-units=16"]),
            ("up", sources / "up.rs", ["-Ccodegen-units=%d" % up, *crates, *link("error")]),
            ("engine", sources / "engine.rs", ["-Ccodegen-units=%d" % engine, *link("up")])):
        subprocess.run([*base.BASE, "--cfg", cfg, *found, "--crate-type=rlib", "--crate-name", name, *flags,
                        "-o", out / ("lib%s.rlib" % name), source], cwd=base.ROOT, check=True)
    subprocess.run([*base.BASE, "--cfg", cfg, *found, "-Clto=thin", "-Ccodegen-units=4", "-Crelocation-model=pie", "-Csave-temps",
                    "--crate-type=staticlib", *link("engine"), "--out-dir", out / "thread", sources / "thread.rs"], cwd=base.ROOT, check=True)


def controls(out, deps, target):
    made = []
    for label, old, new, variant, role in CONTROLS:
        folder = out / "control"
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(PROBE, folder / "probe")
        path = folder / "probe/up.rs"
        text = path.read_text()
        for was, now in zip(old, new, strict=True):
            require(text.count(was) == 1, label)
            text = text.replace(was, now)
        path.write_text(text)
        rustc(folder / "out", variant, deps, folder / "probe")
        token, starts = VARIANTS[variant][3][role]
        every = list(prior.functions(prior.load(folder / "out")))
        sizes = sorted({len(u[2]) for u in every if token in u[1]})
        native = target.body(starts[0])
        require(sizes and not any(prior.qualifies(u[2], native, u[3]) for u in every), label)
        made.append(dict(control=label, start=hex(starts[0]), native_bytes=len(native), body_bytes=sizes))
        print("rejected", made[-1])
    return made


DECODE = "(from_slice(&bytes).map_err(|_| NodeError::AbciStateDeserialize), bytes)"
CONTROLS = (
    ("another error variant", [DECODE], [DECODE.replace("AbciStateDeserialize", "NvStreamClientBlockSend")], "load", "decode"),
    ("default nesting limit", ["    de.set_max_depth(32);\n"], [""], "load", "decode"),
    ("input not returned", [DECODE], [DECODE.replace(", bytes)", ", Vec::new())")], "load", "decode"),
    ("result in a struct", ["pub type Loaded = (Result<AbciState, NodeError>, Vec<u8>);", DECODE, "(Err(NodeError::ThreadJoin), bytes)"],
     ["pub struct Loaded(pub Result<AbciState, NodeError>, pub Vec<u8>);", "Loaded" + DECODE, "Loaded(Err(NodeError::ThreadJoin), bytes)"],
     "load", "decode_spawn"),
    ("thread that returns", ["pub fn forever(s: Arc<Shared>) -> ! { loop { unsafe { opaque(&*s as *const Shared as *const u8, true) } } }"],
     ["pub fn forever(s: Arc<Shared>) { unsafe { opaque(&*s as *const Shared as *const u8, true) } }"], "forever", "forever_spawn"),
)


def audit(out, deps, write):
    target = prior.Target()
    print("node #115", sha(target.data))
    plt, glob, found = prior.imports(target), base.globs(target), base.callers(target)
    blob, records = bytearray(), []
    for variant, (*_, roles) in VARIANTS.items():
        rustc(out / variant, variant, deps)
        objects = prior.load(out / variant)
        every = list(prior.functions(objects))
        for role, (token, starts) in roles.items():
            for start in starts:
                native = target.body(start)
                hits = {u[2]: u for u in every if token in u[1] and prior.qualifies(u[2], native, u[3])}
                require(len(hits) == 1, (role, hex(start), len(hits)))
                unit, = hits.values()
                body, relocs = unit[2], prior.rows(unit[3])
                result = prior.compare(body, native, relocs)
                links = prior.bind(target, plt, glob, objects, start, unit)
                at = blob.find(body)
                if at < 0:
                    at = len(blob)
                    blob += body
                records.append(dict(role=role, variant=variant, symbol=prior.stable(unit[1]), start=start, end=start + len(native),
                                    target_body_sha256=sha(native), source_offset=at, source_length=len(body), source_body_sha256=sha(body),
                                    relocations=relocs, links=links, comparison=result,
                                    direct_callers=[hex(c) for c in sorted(found.get(start, ()))]))
                print(role, hex(start), len(native), "%d/%d" % (result["equal_non_relocation_bytes"], result["non_relocation_bytes"]),
                      len(links), "bound", "callers", records[-1]["direct_callers"])
    print(len(records), "bodies", sum(r["end"] - r["start"] for r in records), "bytes")
    result = dict(target_sha256=sha(target.data), records=records, controls=controls(out, deps, target))
    for name, content in (("bodies.bin", bytes(blob)), ("compiled.json", (json.dumps(result, indent=1) + "\n").encode())):
        if write:
            (HERE / name).write_bytes(content)
        require((HERE / name).read_bytes() == content, name)
        print(name, sha(content))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    dest = args.out.resolve()
    configure()
    dependencies(dest / "deps")
    audit(dest, dest / "deps/release/deps", args.write)
