"""RE-008 #3926. Rebuild the two consensus connection admission functions and compare whole #115 FDEs."""
from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location(
    "spawner", HERE.parent / "RE-008-node115-consensus-identity-batch-19/verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)
from verify import Object, Target, SHA, ROOT, check, sha

PLT32, GOTPCREL, COPY, RESUME, CLEANUP, data = (
    base.PLT32, base.GOTPCREL, base.COPY, base.RESUME, base.CLEANUP, base.data)
FLAGS = base.FLAGS+["-Lcrate=DEPS", "--extern=parking_lot", "--out-dir=out"]
base.HERE = HERE
base.MANIFEST = base.MANIFEST.replace("[dependencies]\n", '[dependencies]\nparking_lot = "=0.12.3"\n')
base.BUILDS = {"out": [
    FLAGS+["-Cembed-bitcode=yes", "-Ccodegen-units=4", "--crate-type=rlib", "--crate-name=server", "server.rs"],
    FLAGS+["-Ccodegen-units=1", "-Clto=thin", "--crate-type=bin", "--crate-name=main", "-Csave-temps",
           "--extern=server=out/libserver.rlib", "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "main.rs"]]}
SDALLOCX, LOCK, UNLOCK = 0x64df4a0, 0x64e01f8, 0x64e0f38
COUNTS, PEER, STATS = 0x64e6f38, 0x64e6f40, 0x64e6f20
base.SLOTS = {SDALLOCX: 0x635de30, 0x64df4c0: 0x1680cab, LOCK: 0x5bb59d0, UNLOCK: 0x5bb5650,
              COUNTS: 0x5a8df90, PEER: 0x5a8ddb0, STATS: 0x5a8ca60}
SITE = 0x6443ff0
base.LOCATIONS = {SITE: ("node/src/consensus/server.rs", 605, 5)}


def drops(kind, dest):
    return f"drop_in_place$LT$server..{kind}", PLT32, dest


def slow(slot):
    return "Arc$LT$T$C$A$GT$9drop_slow", GOTPCREL, slot


ENTRY = ("L1Map$LT$K$C$V$GT$5entry", PLT32, 0x2db50f0)
DEFAULT = ("Entry$LT$K$C$V$GT$10or_default", PLT32, 0x2423f70)
CONN, HANDLES, NAMED = drops("Conn$GT$", 0x29eeed0), drops("Handles$GT$", 0x29f2ba0), drops("Named$GT$", 0x29f52d0)
TASKS, TEXTS = drops("Counted$LT$$u5b$u64", 0x29f2a90), drops("Counted$LT$alloc..string..String", 0x29f2580)
WAIT, WAKE = ("RawMutex9lock_slow", GOTPCREL, LOCK), ("RawMutex11unlock_slow", GOTPCREL, UNLOCK)
FREE = ("_rjem_sdallocx", GOTPCREL, SDALLOCX)


def spawn(dest):
    return "server4task5spawn", PLT32, dest


base.FUNCTIONS = [
    ("out", "admit a consensus connection", r"Accepted.*5admit17h", 0x29f7280, 1280, [
        COPY, ENTRY, DEFAULT, slow(COUNTS), slow(PEER), FREE, slow(STATS), HANDLES, TASKS, CONN, COPY, data(SITE),
        spawn(0x2b13a30), WAIT, WAKE, WAKE, HANDLES, CLEANUP, slow(COUNTS), slow(PEER), NAMED, TASKS, CONN, RESUME,
        WAKE, CLEANUP]),
    ("out", "admit an external transaction connection", r"Accepted.*5admit17h", 0x29f7780, 1166, [
        COPY, ENTRY, DEFAULT, slow(COUNTS), slow(PEER), HANDLES, TEXTS, CONN, COPY, data(SITE), spawn(0x2b13c40),
        WAIT, WAKE, WAKE, slow(COUNTS), slow(PEER), HANDLES, TEXTS, CONN, RESUME, WAKE, CLEANUP]),
]
# Source edits that must break the match.
TEST = "!C::exempt(ip) && *count >= 2"
CONTROLS = {
    "loopback test in place": (TEST, "ip != IpAddr::V4(Ipv4Addr::LOCALHOST) && *count >= 2"),
    "limit of three": (TEST, "!C::exempt(ip) && *count >= 3"),
    "no loopback exemption": (TEST, "*count >= 2"),
    "sender dropped before context": ("let Self { conn, sender, ctx,", "let Self { conn, ctx, sender,"),
}


def distinct_slots(target, blobs):
    """The three `Arc::drop_slow` slots are used by distinct instances, the same way in both functions."""
    seen = {}
    for _, role, pattern, _, size, edges in base.FUNCTIONS:
        (obj, index), = [(obj, index) for obj in map(Object, blobs) for name, kind, index, value, found in obj.syms
                         if kind == 2 and index and value == 0 and found == size and base.re.search(pattern, name)]
        for (_, _, dest), (_, _, _, symbol, *_) in zip(edges, obj.relocs(index), strict=True):
            check(seen.setdefault(dest, symbol) == symbol, (role, hex(dest), symbol))
    check(len(set(seen.values())) == len(seen), "one symbol per destination")


def dependencies(tmp):
    """Build tokio and parking_lot from the vendored trees in an empty directory, offline."""
    for tree in reversed(base.VENDORS):
        shutil.copytree(ROOT / tree, tmp / "vendor", dirs_exist_ok=True)
    crates = {}
    for crate in sorted(d.name for d in (tmp / "vendor").iterdir()):
        crates.setdefault(crate.rsplit("-", 1)[0], []).append(crate)
    (tmp / "src").mkdir()
    (tmp / "src/lib.rs").write_text("")
    (tmp / "Cargo.toml").write_text(
        base.MANIFEST+"".join(f'{name} = {{ path = "vendor/{found[0]}" }}\n' for name, found in crates.items()))
    subprocess.run(["cargo", "+1.95.0", "build", "--quiet", "--release", "--offline", "--target-dir=target"],
                   check=True, cwd=tmp, stderr=subprocess.DEVNULL)


def compile_model(tmp, edit=None):
    """Compile the model, or one source edit of it, against built dependencies."""
    deps = tmp / "target/release/deps"
    tokio, = deps.glob("libtokio-*.rlib")
    source = (HERE / "source/server.rs").read_text()
    if edit:
        check(source.count(edit[0]) == 1, edit[0])
        source = source.replace(*edit)
    with tempfile.TemporaryDirectory(dir=tmp) as work:
        (Path(work) / "server.rs").write_text(source)
        shutil.copy(HERE / "source/main.rs", work)
        for args in base.BUILDS["out"]:
            subprocess.run([a.replace("DEPS", str(deps)).replace("TOKIO", str(tokio)) for a in args],
                           check=True, cwd=work)
        return [f.read_bytes() for f in sorted((Path(work) / "out").glob("*.rcgu.o"))]


def control(target, blobs, edit):
    """No rebuilt function may equal either target function after a source edit."""
    bodies = [(obj.body(index), {i for off, *_ in obj.relocs(index) for i in range(off, off+4)})
              for obj in map(Object, blobs) for name, kind, index, value, _ in obj.syms
              if kind == 2 and index and value == 0 and base.re.search(r"Accepted.*5admit17h", name)]
    check(len(bodies) == 2, "both functions")
    for body, masked in bodies:
        for _, _, _, start, size, _ in base.FUNCTIONS:
            actual = target.body(start)
            check(len(body) != size or any(a != b for i, (a, b) in enumerate(zip(actual, body)) if i not in masked),
                  "control still matches")
    return dict(edit=list(edit), sizes=sorted(len(body) for body, _ in bodies))


def main():
    (ROOT / "work").mkdir(exist_ok=True)
    target = Target()
    known = base.facts(target)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as one, tempfile.TemporaryDirectory(dir=ROOT / "work") as two, \
            ThreadPoolExecutor(3) as pool:
        one, two = Path(one), Path(two)
        list(pool.map(dependencies, (one, two)))
        first, second, *edited = pool.map(
            compile_model, (one, two, *[one]*len(CONTROLS)), (None, None, *CONTROLS.values()))
    base.build = lambda: {"out": first}
    records, code = base.rebuild(target)
    base.build = lambda: {"out": second}
    check((records, code) == base.rebuild(target), "two fresh builds")
    distinct_slots(target, first)
    controls = {name: control(target, blobs, edit) for (name, edit), blobs in zip(CONTROLS.items(), edited)}
    result = dict(target_sha256=SHA, vendors=base.VENDORS, manifest=base.MANIFEST, builds=base.BUILDS,
                  source_sha256={p.name: sha(p.read_bytes()) for p in sorted((HERE / "source").iterdir())},
                  **known, controls=controls, records=records)
    for name, text in (("records.json", json.dumps(result, indent=1, sort_keys=True)), ("rebuilt.hex", code.hex())):
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_text(text+"\n")
        check((HERE / name).read_text() == text+"\n", name)
    for r in records:
        c = r["comparison"]
        print(hex(r["start"]), r["role"], c["bytes"], "bytes,", c["raw_equal_bytes"], "raw,",
              len(r["relocations"]), "edges")
    for name, found in result["controls"].items():
        print("control:", name, found["sizes"])
    total = sum(r["end"]-r["start"] for r in records)
    print(f"PASS #115 connection admission, {len(records)} FDEs, {total} bytes, "
          f"{total} corruption controls, two builds, {len(CONTROLS)} source controls")


if __name__ == "__main__":
    main()
