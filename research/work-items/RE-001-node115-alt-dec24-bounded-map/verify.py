#!/usr/bin/env python3
"""Bounded-map insertion of Linux x86-64 node #115 (foundation-alt, Dec 24).

  verify.py [--self-test]           check the committed bodies against the target
  verify.py --rebuild [DIR]         also compile the harness twice, each with a new empty CARGO_HOME, and require
                                    identical bodies that reproduce the census
  verify.py --rebuild DIR --write   write census.json, bodies.bin and the shard from the rebuild
Nothing from the node and no compiled harness is executed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from packet_files import packet_row  # noqa: E402
from elftools.elf.elffile import ELFFile  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "seqmap_verify", HERE.parent / "RE-001-node115-alt-dec24-seqmap-visitors/verify.py")
sm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(sm)
dk = sm.dk
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-foundation-alt-dec24-bounded-map.json"
# start -> value type of the harness map
VALUES = {0x57E6750: "()", 0x57E69B0: "Arc<Vec<u8>>", 0x57E6D40: "a 376-byte record"}
# core::panic::Location of the inlined ring access
LOCATION, LOCATION_FILE, LOCATION_POS = 0x649CC08, b"base/src/l1_map/entry.rs", (64, 17)


def location(path):
    """File name, line and column of the Location at LOCATION, through its RELATIVE relocation."""
    with path.open("rb") as f:
        elf = ELFFile(f)

        def read(va, n):
            for s in elf.iter_segments():
                if s["p_type"] == "PT_LOAD" and s["p_vaddr"] <= va and va + n <= s["p_vaddr"] + s["p_filesz"]:
                    f.seek(s["p_offset"] + va - s["p_vaddr"])
                    return f.read(n)
            raise ValueError(f"{va:#x} is not mapped")

        pointer = None
        for s in elf.iter_sections():
            if s["sh_type"] == "SHT_RELA":
                data = s.data()
                at = data.find(struct.pack("<QQ", LOCATION, 8))
                if at >= 0 and at % 24 == 0:
                    pointer = struct.unpack_from("<q", data, at + 16)[0]
        bp.require(pointer is not None, "Location has no RELATIVE relocation")
        _, length, line, column = struct.unpack("<QQII", read(LOCATION, 24))
        return read(pointer, length), (line, column)


def check(node, bodies, w):
    """Exact extent, relocation-qualified equality, direct call targets, and the first-party panic location."""
    raw, text_addr, text_off, plt, fdes = node
    result = dk.check_window(raw, text_addr, text_off, plt, fdes, bodies, dict(w, dependency="checked below"))
    at = text_off + w["start"] - text_addr
    body = raw[at:at + w["end"] - w["start"]]
    hits = [r["offset"] for r in w["relocations"] if r["kind"] == 2 and
            body[r["offset"] - 3:r["offset"]] == b"\x48\x8d\x15" and
            w["start"] + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0] == LOCATION]
    bp.require(bool(hits), f"{w['id']}: no reference to the l1_map panic location")
    return result


def controls(node, bodies, windows):
    """Every damaged input must be refused."""
    raw, text_addr, text_off, plt, fdes = node
    w = windows[0]
    size, at = w["end"] - w["start"], text_off + w["start"] - text_addr
    masked = {k for r in w["relocations"] for k in range(r["offset"], r["offset"] + r["width"])}
    free = next(i for i in range(size) if i not in masked)

    def source(index, bit):
        b = bytearray(bodies)
        b[w["body_offset"] + index] ^= bit
        return bytes(b), dict(w, body_sha256=hashlib.sha256(b[w["body_offset"]:w["body_offset"] + size]).hexdigest())

    def target(index, bit):
        t = bytearray(raw)
        t[at + index] ^= bit
        return (bytes(t), *node[1:]), dict(w, target_body_sha256=hashlib.sha256(t[at:at + size]).hexdigest())

    call = next(r["offset"] for r in w["relocations"] if raw[at + r["offset"] - 1] == 0xE8)
    lea = [r["offset"] for r in w["relocations"] if raw[at + r["offset"] - 3:at + r["offset"]] == b"\x48\x8d\x15"][0]
    cases = {
        "source bit": lambda: check(node, *source(free, 1)),
        "target bit": lambda: (lambda n, x: check(n, bodies, x))(*target(free, 1)),
        "short extent": lambda: check(node, bodies, dict(w, end=w["end"] - 1)),
        "missing relocation": lambda: check(node, bodies, dict(w, relocations=w["relocations"][1:])),
        "target digest": lambda: check(node, bodies, dict(w, target_body_sha256="0" * 64)),
        "call off a function start": lambda: (lambda n, x: check(n, bodies, x))(*target(call, 1)),
        "other panic location": lambda: (lambda n, x: check(n, bodies, x))(*target(lea, 8)),
    }
    for name, case in cases.items():
        try:
            case()
        except ValueError:
            continue
        raise AssertionError(f"control not refused: {name}")
    return len(cases)


def verify_packet(self_test=False):
    census = json.loads((HERE / "census.json").read_bytes())
    bodies = (HERE / "bodies.bin").read_bytes()
    bp.require(hashlib.sha256(bodies).hexdigest() == census["bodies_sha256"], "bodies.bin digest")
    bp.require("registry+" not in (HERE / "harness/Cargo.lock").read_text(), "registry dependency")
    check_shard(census)
    bp.require([w["start"] for w in census["windows"]] == sorted(VALUES), "window set")
    name, pos = location(ROOT / dk.TARGET_REL)
    bp.require(name.endswith(LOCATION_FILE) and pos == LOCATION_POS, f"panic location is {name!r} {pos}")
    node = sm.node_index(ROOT / dk.TARGET_REL)
    results = [check(node, bodies, w) for w in census["windows"]]
    return dict(windows=len(results), bytes=sum(r["bytes"] for r in results),
                raw_equal_bytes=sum(r["raw_equal_bytes"] for r in results),
                controls_rejected=controls(node, bodies, census["windows"]) if self_test else 0)


def compile_harness(out):
    """Post-ThinLTO BoundedMap::insert bodies of one build: digest, relocations -> symbol, body."""
    with tempfile.TemporaryDirectory() as home:
        env = dict(os.environ, CARGO_HOME=home, CARGO_INCREMENTAL="0", RUSTFLAGS="-Csave-temps")
        subprocess.run(["cargo", "+1.95.0", "rustc", "-j4", "-p", "probe", "--release", "--offline", "--locked", "--quiet",
                        "--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", str(out), "--",
                        "-Clinker=true"], env=env, check=True)
    found = {}
    for p in sorted(out.glob("release/deps/probe-*.rcgu.o")):
        with p.open("rb") as f:
            if "no-opt" in p.name or f.read(4) != b"\x7fELF":
                continue
            elf = ELFFile(f)
            for s in elf.iter_sections():
                if s.name.startswith(".text.") and "BoundedMap" in s.name and "insert" in s.name:
                    rel = elf.get_section_by_name(".rela" + s.name)
                    rows = sorted((dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"])
                                   for r in rel.iter_relocations()), key=lambda r: r["offset"])
                    found[hashlib.sha256(s.data()).hexdigest(), json.dumps(rows)] = (s.name[6:], s.data())
    return found


def census_from(found):
    raw, text_addr, text_off, _plt, fdes = sm.node_index(ROOT / dk.TARGET_REL)
    blob, windows = bytearray(), []
    for start, value in sorted(VALUES.items()):
        at = text_off + start - text_addr
        body = raw[at:at + fdes[start]]
        for (digest, rows), (symbol, source) in sorted(found.items()):
            rows = json.loads(rows)
            if len(source) == len(body) and bp.compare(source, body, rows)["relocation_qualified"]:
                windows.append(dict(
                    id=f"node115-fa-dec24-bounded-map-{start:x}",
                    label=f"Bounded L1Map insertion, 32-byte key and value {value} [stand-in types] ({start:#x})",
                    start=start, end=start + len(body), body_offset=len(blob), body_sha256=digest,
                    target_body_sha256=hashlib.sha256(body).hexdigest(),
                    raw_equal_bytes=bp.compare(source, body, rows)["raw_equal_bytes"], relocations=rows,
                    compiled_symbol=symbol))
                blob += source
                break
        else:
            raise ValueError(f"no compiled body for {start:#x}")
    return dict(schema_version=1, target="node115", target_path=dk.TARGET_REL, target_sha256=dk.TARGET_SHA256,
                bodies_sha256=hashlib.sha256(blob).hexdigest(), windows=windows), bytes(blob)


def check_shard(census):
    # Validate later placements before comparing the original rows in registration order.
    live = bp.loads_evidence(SHARD.read_bytes())
    live["windows"] = [packet_row(row, HERE.name) for row in live["windows"]]
    bp.require(live == shard(census), "shard drift")


def shard(census):
    return dict(schema_version=1, windows=[dict(
        id=w["id"], label=w["label"], component="foundation", target="node115", start=w["start"], end=w["end"],
        target_body_sha256=w["target_body_sha256"],
        source=dict(path=f"{REL}/bodies.bin", encoding="binary", offset=w["body_offset"],
                    length=w["end"] - w["start"], body_sha256=w["body_sha256"]),
        source_kind="Independent Rust 1.95.0 rebuild, ThinLTO, 16 codegen units",
        boundary_basis="Complete #115 .eh_frame FDE and post-ThinLTO function section of equal length",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["windows", i, "relocations"]))
        for i, w in enumerate(census["windows"])])


def write(census, blob):
    (HERE / "census.json").write_text(json.dumps(census, indent=1) + "\n")
    (HERE / "bodies.bin").write_bytes(blob)
    SHARD.write_text(json.dumps(shard(census), separators=(",", ":")) + "\n")
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_bytes())
    index["shards"] = sorted(set(index["shards"]) | {SHARD.relative_to(ROOT).as_posix()})
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    index["evidence_sha256"] = dict(sorted(index["evidence_sha256"].items()))
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")


EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B verify.py --self-test --rebuild', 'two rebuilds identical', 'RE-001-node115-alt-dec24-bounded-map windows 3 bytes 2460 raw equal 2285 controls rejected 7']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--rebuild", nargs="?", const=ROOT / "work", type=Path)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    if a.rebuild:
        a.rebuild.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=a.rebuild) as d, ThreadPoolExecutor(2) as pool:
            one, two = pool.map(compile_harness, [Path(d) / "a", Path(d) / "b"])
        bp.require(bool(one) and one == two, "the two builds differ")
        census, blob = census_from(one)
        if a.write:
            write(census, blob)
        bp.require((HERE / "bodies.bin").read_bytes() == blob and
                   json.loads((HERE / "census.json").read_bytes()) == census, "rebuild does not reproduce the census")
        print("two rebuilds identical")
    r = verify_packet(a.self_test)
    print(HERE.name, "windows", r["windows"], "bytes", r["bytes"], "raw equal", r["raw_equal_bytes"],
          "controls rejected", r["controls_rejected"])


if __name__ == "__main__":
    main()
