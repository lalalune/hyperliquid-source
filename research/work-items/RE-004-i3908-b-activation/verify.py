"""Static RE-004 comparison. No executable produced or inspected here is run."""
import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, sections

NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUST = ROOT / "src/node115-assets/src/perp_admission/activation.rs"
SHARD = ROOT / "research/byte-windows/assets-b-activation.json"
BUILD = ROOT / "work/activation-build"
PROBE = "assets-activation-probe"
# Each tuple binds one distinct monomorphization to its caller and FDE.
CASES = (
    ("extended_activation", 0x55ff970, 0x517b760, 0x517beb5),
    ("compact_activation", 0x55ff9e0, 0x517a670, 0x517adc5),
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def text_offset(image):
    rows = [row for row in sections(image) if row["name"] == ".text"]
    require(len(rows) == 1, "exactly one .text section")
    text = rows[0]
    return text["offset"] - text["address"]


def build():
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    require(version == "rustc 1.95.0 (59807616e 2026-04-14)", "wrong compiler")
    cargo = ["cargo", "+1.95.0"]
    args = ["--offline", "--locked", "--release", "--target-dir", str(BUILD)]
    # Force relinking even on the repeat. Leave the allocator cache intact.
    subprocess.run(cargo + ["clean", "-p", PROBE] + args, cwd=HERE, check=True)
    subprocess.run(cargo + ["build", "-j4"] + args, cwd=HERE, check=True)
    binary = BUILD / "release" / PROBE
    image = binary.read_bytes()
    delta = text_offset(image)
    symbols = subprocess.check_output(["readelf", "-Ws", binary], text=True).splitlines()
    bodies = []
    for name, *_ in CASES:
        sym, = (s.split() for s in symbols if s.split()[-1:] == [name])
        require(sym[3] == "FUNC" and int(sym[2]) == 100, "unexpected symbol extent")
        offset = int(sym[1], 16) + delta
        bodies.append(image[offset:offset + int(sym[2])])
    print(version, "post-ThinLTO STT_FUNC SHA-256", *map(sha, bodies))
    return b"".join(bodies)


def compare(target, source):
    require(len(target) == len(source) == 100, "incomplete extent")
    differences = [i for i, (x, y) in enumerate(zip(target, source)) if x != y]
    require(not differences, f"raw differences at {differences}")
    return differences


def caller_target(call, site):
    require(len(call) == 5 and call[0] == 0xe8, "expected direct call")
    return site + 5 + struct.unpack_from("<i", call, 1)[0]


def measure(bodies):
    image = NODE.read_bytes()
    require(sha(image) == SHA and len(image) == 105896032, "wrong #115")
    require(len(bodies) == 200, "bad compilation bundle")
    delta = text_offset(image)
    _, frames = eh_frame_records(image)
    rows, windows = [], []
    for index, (name, start, caller, site) in enumerate(CASES):
        fde, = (f for f in frames if f["start"] == start)
        parent, = (f for f in frames if f["start"] == caller)
        require(fde["end"] == start + 100 and site + 5 <= parent["end"], "FDE bounds")
        call = image[site + delta:site + delta + 5]
        require(caller_target(call, site) == start, "wrong callee")
        offset = index * 100
        source = bodies[offset:offset + 100]
        target = image[start + delta:fde["end"] + delta]
        differences = compare(target, source)
        rows.append(dict(symbol=name, fde=fde, caller=parent, call_site=site,
                         file_offset=start + delta, source_offset=offset,
                         target_body_sha256=sha(target), source_body_sha256=sha(source),
                         raw_equal_bytes=len(source), raw_difference_offsets=differences,
                         relocations=[], callees=[], static_data=[]))
        windows.append(dict(
            id=f"assets-b-activation-{start:x}", component="assets", target="node115",
            label=f"Perp admission {name} tuple and counter check ({start:#x})",
            start=start, end=fde["end"], target_body_sha256=sha(target),
            evidence=str((HERE / "records.json").relative_to(ROOT)),
            source_kind="first-party clean-room rebuild",
            boundary_basis="Complete #115 .eh_frame FDE through ret and full linked rustc 1.95.0 ThinLTO STT_FUNC, no masks",
            source=dict(path=str((HERE / "bodies.bin").relative_to(ROOT)), encoding="binary",
                        offset=offset, length=len(source), body_sha256=sha(source))))
    return (dict(target_sha256=SHA, rust_sha256=sha(RUST.read_bytes()), records=rows),
            dict(schema_version=1, windows=windows))


def verify(bodies):
    records, shard = measure(bodies)
    require(records == json.loads((HERE / "records.json").read_text()), "records mismatch")
    require(shard == json.loads(SHARD.read_text()), "shard mismatch")
    index = json.loads((ROOT / "research/byte-windows.json").read_text())
    require(str(SHARD.relative_to(ROOT)) in index["shards"], "unregistered shard")
    for file in ("records.json", "bodies.bin"):
        path = HERE / file
        require(index["evidence_sha256"][str(path.relative_to(ROOT))] == sha(path.read_bytes()),
                "evidence pin mismatch")
    print(HERE.name, SHA, "two FDEs, 200/200 raw equal, zero masks")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    saved = (HERE / "bodies.bin").read_bytes()
    if args.rebuild:
        for _ in range(2):
            require(build() == saved, "linked bodies changed")
    verify(saved)
