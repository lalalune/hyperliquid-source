"""RE-005 #3907. Recover whole compiler exception tables from the original Rust probes."""
import os
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
WI, ROOT = HERE.parent, HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as elf  # noqa: E402
from byte_progress import require  # noqa: E402

DISPATCH = runpy.run_path(str(WI / "RE-005-i3907-serialization-dispatch-tables/objects.py"))
load, keep = DISPATCH["load"], DISPATCH["keep"]
# All 57 additions to the earlier snapshot, plus seven earlier functions
# sharing a compiler body or a short exception record with this set.
JOBS = {
    "vec-writer-twins/0": [0x2A01300], "vec-writer-twins/1": [0x5B3E0B0],
    "vec-writer-twins/2": [0x4E09FE0], "vec-writer-twins/3": [0x2CD6DE0], "vec-writer-twins/4": [0x5820410],
    "encode-to-vec": [0x5823210, 0x5823BC0], "octet": [0x58235D0],
    "pending": [0x4F353A0], "tcp": [0x2CD8270],
    "heartbeat-bindings": [0x2702800, 0x2CF04A0, 0x2707930],
    "greeting-maps": [0x27392F0, 0x2DD25F0, 0x2DD27C0], "proof-block": [0x282DAA0, 0x2831880],
    "client-specialization": [0x27073E0], "client-owners": [0x4FBAD90, 0x5AB7F10],
    "paired-maps": [0x5AD0AA0, 0x4DE6040], "signed-bundle": [0x5B56660], "codec-wave6": [0x4FBB010, 0x4FB7760],
    "timeout-inline-votes/0": [0x2E3C6C0], "timeout-inline-votes/1": [0x5968F10],
    "client": [0x4EFF5F0],
    "clock/lower": [0x2CDC130, 0x26E2C30], "clock/upper": [0x59D5EA0],
    "peer-chain/lower": [0x2DD2980],
    "drops1": [0x2AC2F30, 0x22FAA70, 0x2A95010],
    "drops2": [0x2AA0EC0, 0x4F2F630],
    "abci-greeting-decode-from-slice": [0x5821AA0],
    "vec-key32-arc-decode": [0x232DD30],
    "signed-heartbeat": [0x2706B60], "signed-pair": [0x2706FA0], "msg": [0x2B6AEA0],
    "greeting-hash/lower": [0x2CE1DC0], "greeting-hash/upper": [0x582B520],
    "greeting-signature": [0x2E3C0F0], "qc-inline-votes": [0x2E3C2E0],
    "grouped-records": [0x2E41660, 0x2E41AE0, 0x5968D20], "rpc-response": [0x2E466B0],
    "qc-outlined-votes": [0x4DE6470], "shared-blob": [0x4E05F10], "tree": [0x5200490],
    "vote-triples": [0x542BFD0, 0x542C290, 0x542EFE0], "envelope12-vec": [0x542CC40],
    "body9": [0x581D360], "address20-reader": [0x581FEC0, 0x5820C70, 0x5820E50], "batch-cleanup": [0x5861E30],
    "deque": [0x24E8860],
}


def packet(name):
    return WI / ("RE-005-node115-serialization-" + name)


def linux_rustc(cmd, **options):
    # The recorded recipes ran on a Linux x86-64 host. Name that target so another host emits the same objects.
    require(cmd[:2] == ["rustc", "+1.95.0"], "unexpected compiler")
    return subprocess.run(cmd[:2] + ["--target", "x86_64-unknown-linux-gnu"] + cmd[2:], **options)


def octet(out):
    # Same two compiler invocations as the octet packet's build.sh, without
    # a shared output directory or the independent Rust test link.
    src = packet("encode-to-vec") / "harness/jem_shim.rs"
    code = src.read_text().replace("JemShim", "Jemalloc")
    code = code.replace("fn malloc(sz", "fn _rjem_malloc(sz").replace("{ malloc(", "{ _rjem_malloc(")
    (out / "allocator.rs").write_text(code)
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes"]
    linux_rustc(cmd + ["--crate-name=tikv_jemallocator", "--crate-type=rlib", "-Cembed-bitcode=yes",
                       "allocator.rs"], cwd=out, check=True)
    wire = WI / "RE-005-node115-resolve-serialization-58235d0-proof/wire.rs"
    linux_rustc(cmd + ["-Clto=thin", "-Csave-temps", "-Ldependency=.",
                       "--extern", "tikv_jemallocator=libtikv_jemallocator.rlib",
                       "--emit=obj", wire], cwd=out, check=True)


def build(name, out):
    key, _, variant = name.partition("/")
    cache = ROOT / "work/i3907-dispatch-tables"
    if key == "octet":
        octet(out)
    elif key == "pending":
        probe = load(WI / "RE-005-i3907-serialization-call-bindings/probes.py")
        probe.pending(out, ROOT / "work/i3907-call-bindings/allocator")
    elif key == "tcp":
        load(WI / "RE-005-i3907-tcp-greeting-writer/verify.py").build(out)
    elif key == "heartbeat-bindings":
        m = load(packet(key) / "join.py")
        m.subprocess = SimpleNamespace(run=linux_rustc)
        m.build(out, 5)
    elif key == "client":
        (out / "work").mkdir()
        src = packet("codec-wave6") / "harness"
        shutil.copytree(src, out / src.relative_to(ROOT))
        script = WI / "RE-005-node115-resolve-serialization-4eff5f0-proof/build.sh"
        subprocess.run(["bash", script], cwd=out, check=True, capture_output=True)
    elif key in ("peer-chain", "body9"):
        DISPATCH["compile_owner"](name, out, cache)
    elif key == "clock":
        m = load(packet("header-clock") / "headers.py")
        upper = variant == "upper"
        reader = m.placement(upper)
        m.build(out / "target", reader.chrono(out), reader, upper)
    elif key == "tree":
        m = load(packet("three-codecs") / "rebuild.py")
        m.build(m.MAP, WI / ("RE-005-" + m.PACKETS[m.MAP][0]), out)
    elif key == "deque":
        m = load(WI / "RE-005-ser-a-deque-size/verify.py")
        keep(m, out)
        m.build()
    elif key == "drops1":
        m = load(WI / "RE-005-i3907-serialization-drop-and-vec-decode-wave1/rebuild.py")
        m.compile_templates(target_dir=out / "out")
    elif key == "drops2":
        m = load(WI / "RE-005-i3907-serialization-drops-and-decoders-wave2/rebuild.py")
        m.compile_objects(out / "out")
    else:
        m = load(packet(key) / "rebuild.py")
        keep(m, out)
        if key == "vec-writer-twins":
            keep(m.fde_packet, out)
            window, = [w for w in m.WINDOWS if w["va"] in JOBS[name]]
            m.fde_packet.build_thin(m.HERE / "harness", window)
        elif key == "encode-to-vec":
            m.build(m.HERE / "harness", m.SEQ)
        elif key == "timeout-inline-votes":
            m.build(variant == "1")
        elif key == "codec-wave6":
            m.build("commit_block_wire", 16)
        elif key == "vec-key32-arc-decode":
            m.build_variant()
        elif key == "greeting-hash":
            m.compile_one(JOBS[name][0])
        elif key == "grouped-records":
            m.compile_records()
        elif key == "address20-reader":
            m.build((m.HERE / "address.rs").read_text())
        elif key == "shared-blob":
            m.build(m.allocator(cache / "batch-cargo"))
        elif key in ("batch-cleanup", "client-owners", "client-specialization"):
            m.build(m.shared["allocator"](cache / "batch-cargo"))
        else:
            m.build()


def extract(obj, i, start, size):
    body, _ = obj.body(i, start, size)
    rels = [[at-start, kind, add] for at, (kind, _, add) in sorted(obj.relocations(i).items())
            if start <= at < start + size]
    frame = obj.frame(i, start)
    eh, _, end, *_ = obj._sites[i, start]
    if elf.trimmed(frame["cfa"]) != frame["cfa"]:
        require(end == len(obj.section(eh)), "extra CFA padding before end of object")
    raw = b""
    if frame["lsda"] is not None:
        # Keep the entire input section. In particular, do not stop at
        # the type-table base when the action is an exception specification.
        sec, pos, *_ = obj._sites[i, start]
        table, off = obj.place(obj.relocations(sec)[pos+17])
        require(off == 0 and not obj.relocations(table), "not a standalone table")
        raw = obj.section(table)
        require(raw.startswith(frame["lsda"]), "unresolved LSDA field")
    return dict(body=body.hex(), fields=rels, size=frame["range"], cie=frame["cie"].hex(),
                personality=frame["personality"], cfa=frame["cfa"].hex(), section=raw.hex())


def collect(image, job, folder):
    found = {}
    lengths = {a: image.frame(a)["range"] for a in JOBS[job]}
    for path in sorted(folder.rglob("*.o")):
        data = path.read_bytes()
        if data[:6] != b"\x7fELF\x02\x01" or data[16:20] != b"\x01\x00\x3e\x00":
            continue
        obj = elf.Object(data)
        for _, sec, start, size in obj.functions():
            if size not in lengths.values():
                continue
            body, fields = obj.body(sec, start, size)
            for va, n in lengths.items():
                if n != size or not elf.same_code(body, fields, image.body(va, n)):
                    continue
                if not obj.frame(sec, start):
                    continue
                item = dict(recipe=job, **extract(obj, sec, start, size))
                require(found.setdefault(va, item) == item, f"ambiguous compiler records {va:#x}")
    require(found.keys() == lengths.keys(), f"unbound functions in {job}")
    return found


def rebuild(image):
    os.chdir(ROOT)
    (ROOT / "work").mkdir(exist_ok=True)
    out = {}
    for name in JOBS:
        print("building", name, file=sys.stderr, flush=True)
        with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
            folder = Path(tmp)
            build(name, folder)
            for a, item in collect(image, name, folder).items():
                require(a not in out, "duplicate owner")
                out[a] = item
    return {hex(a): out[a] for a in sorted(out)}
