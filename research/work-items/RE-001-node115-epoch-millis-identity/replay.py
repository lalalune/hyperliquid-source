"""RE-001 #3906: byte identity of three node #115 epoch-millisecond FDEs.

Static reads of the pinned node and a local cargo build of src/node115-base
only; the captured binary is never executed. Run from the repository root:
    python3 research/work-items/RE-001-node115-epoch-millis-identity/replay.py [--write]
--write regenerates bodies.bin and windows.json; without it they are checked.
WINDOWS rows: target start, end, GOT slot, symbol pattern, label.
"""
from hashlib import sha256
from pathlib import Path
import json, os, re, subprocess, sys

HERE = Path(__file__).resolve().parent
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_DELTA = 0x1000
image = NODE.read_bytes()
if not (sha256(image).hexdigest() == SHA):
    raise AssertionError()
print("RE-001 #3906 Linux x86-64 #115", SHA)

def run(*args, **kw):
    return subprocess.check_output([str(a) for a in args], text=True, **kw)

print(run("rustc", "-V").strip(), "|", run("cargo", "-V").strip())
frames = run("readelf", "-wf", NODE)
rela = run("readelf", "-rW", NODE)
WINDOWS = [
    (0x1567990, 0x1567a38, 0x64e1268, "4time11unix_millis", "time::unix_millis"),
    (0x3d4f3e0, 0x3d4f488, 0x64e8100, "4time11unix_millis", "time::unix_millis (second copy)"),
    (0x469b7e0, 0x469b8b9, 0x64e6b70, "11BucketGuard7restart", "bucket_guard::BucketGuard::restart"),
]
text = image[0x1419300 - TEXT_DELTA:0x1419300 - TEXT_DELTA + 83719936]
for start, end, slot, _, label in WINDOWS:
    row, = [r for r in frames.splitlines() if f"pc={start:016x}..{end:016x}" in r]
    print(label, row.strip())
    got, = re.findall(rf"^{slot:016x} .*?R_X86_64_RELATIVE +{start:x}$", rela, re.M)
    print("  GOT", got.split()[0], "->", hex(start))
    sites = []
    for m in re.finditer(rb"\xff\x15", text):
        va = 0x1419300 + m.start()
        if va + 6 + int.from_bytes(text[m.start() + 2:m.start() + 6], "little", signed=True) == slot:
            sites.append(hex(va))
    print("  call [GOT] sites", len(sites), " ".join(sites))
    if not (sites):
        raise AssertionError()

work = Path("work/re001-epoch-millis"); work.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, CARGO_TARGET_DIR=str(work.resolve() / "target"),
           CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS="true",
           CARGO_PROFILE_RELEASE_CODEGEN_UNITS="1")
obj = work.resolve() / "base.o"
for src in ("src/node115-base/src/time.rs", "src/node115-base/src/bucket_guard.rs"):
    print(src, sha256(Path(src).read_bytes()).hexdigest())
print("cargo rustc --release --offline --lib (overflow-checks=true, codegen-units=1) -- --emit=obj")
subprocess.check_call(["cargo", "rustc", "--release", "--offline", "--lib", "--quiet", "--",
                       f"--emit=obj={obj}"], cwd="src/node115-base", env=env,
                      stderr=subprocess.DEVNULL)
nm = run("nm", "-S", obj)
bodies, records = b"", []
for start, end, _, pat, label in WINDOWS:
    sym, = {l.split()[-1] for l in nm.splitlines() if pat in l and " T " in l}
    section = ".text." + sym
    raw_path = work / "raw.bin"
    run("objcopy", "-O", "binary", "-j", section, obj, raw_path)
    raw = raw_path.read_bytes()
    relocs = run("objdump", "-r", "-j", section, obj)
    if not ("R_X86_64" not in relocs):
        raise AssertionError(relocs)
    target = image[start - TEXT_DELTA:end - TEXT_DELTA]
    dis = run("objdump", "-dw", "-Mintel", f"--start-address={start:#x}", f"--stop-address={end:#x}", NODE)
    if not (target == bytes.fromhex("".join(re.findall(r"^ +[0-9a-f]+:\t([0-9a-f ]+)\t", dis, re.M)))):
        raise AssertionError()
    equal = sum(a == b for a, b in zip(raw, target))
    print(label, sym, "source", len(raw), "target", len(target), "raw equal", equal, "relocations 0")
    if not (raw == target):
        raise AssertionError()
    for i in range(len(raw)):
        for bit in range(8):
            bad = bytearray(raw); bad[i] ^= 1 << bit
            if not (bytes(bad) != target):
                raise AssertionError()
    print("  all", 8 * len(raw), "single-bit source mutations rejected")
    if label.endswith("(second copy)"):
        offset = next(r["source_offset"] for r in records if r["source_body_sha256"] == sha256(raw).hexdigest())
    else:
        offset = len(bodies); bodies += raw
    records.append({"label": label, "symbol": re.sub(r"17h[0-9a-f]{16}E$", "", sym), "start": start, "end": end,
                    "source_offset": offset, "source_body_sha256": sha256(raw).hexdigest(),
                    "target_body_sha256": sha256(target).hexdigest(), "relocations": []})
    print("  sha256", sha256(target).hexdigest())

doc = {"target_sha256": SHA, "rustc": run("rustc", "-V").strip(),
       "build": "cargo rustc --release --offline --lib in src/node115-base, "
                "CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1, "
                "chrono path dependency src/node115-base/vendor/chrono-0.4.38",
       "records": records}
text_doc = json.dumps(doc, indent=1) + "\n"
if "--write" in sys.argv:
    (HERE / "bodies.bin").write_bytes(bodies)
    (HERE / "windows.json").write_text(text_doc)
if not ((HERE / "bodies.bin").read_bytes() == bodies and (HERE / "windows.json").read_text() == text_doc):
    raise AssertionError()
print("bodies.bin", sha256(bodies).hexdigest(), "windows.json", sha256(text_doc.encode()).hexdigest())
print("3 FDEs, 553 target bytes, 553 raw equal, 0 relocations, 0 masks")
