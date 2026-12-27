#!/usr/bin/env python3
"""Duplicate-rejecting insertion-ordered map visitors of Linux x86-64 node #115 (foundation-alt, Dec 24).

  verify.py [--self-test]             check the committed bodies against the target
  verify.py --rebuild [DIR]           also compile every build of builds.tsv twice, each with a new empty
                                      CARGO_HOME, and require identical bodies that reproduce the census
  verify.py --objects DIR --write     regenerate census.json, bodies.bin and the shard from DIR/<build>/*.o
Nothing from the node and no compiled harness is executed.
"""
import argparse
import collections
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
    "dupkey_verify", HERE.parent / "RE-001-node115-alt-indexmap-dupkey-visitors/verify.py")
dk = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dk)
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-foundation-alt-dec24-seqmap-visitors.json"


def rows_of(path):
    return [line.split("\t") for line in (HERE / path).read_text().splitlines()[1:]]


# build -> (codegen units, features); start -> (map, reader)
BUILDS = {name: (units, "" if features == "-" else features) for name, units, features in rows_of("builds.tsv")}
MAPS = {int(start, 16): (pair, reader) for start, pair, reader in rows_of("maps.tsv")}


def node_index(path):
    """dk.load_node_index with a direct .eh_frame walk (pcrel sdata4 pointers, the only encoding used here)."""
    raw = path.read_bytes()
    bp.require(hashlib.sha256(raw).hexdigest() == dk.TARGET_SHA256, "target digest mismatch")
    with path.open("rb") as f:
        elf = ELFFile(f)
        text, plt, eh = (elf.get_section_by_name(n) for n in (".text", ".plt", ".eh_frame"))
        data, base = eh.data(), eh["sh_addr"]
        fdes, at = {}, 0
        while at < len(data):
            size, cie = struct.unpack_from("<II", data, at) if at + 8 <= len(data) else (0, 0)
            if size and cie:
                begin, length = struct.unpack_from("<iI", data, at + 8)
                begin += base + at + 8
                if text["sh_addr"] <= begin < text["sh_addr"] + text["sh_size"]:
                    fdes[begin] = length
            at += 4 + size
        return (raw, text["sh_addr"], text["sh_offset"], (plt["sh_addr"], plt["sh_addr"] + plt["sh_size"]), fdes)


dk.load_node_index = node_index


def compile_build(name, out, jobs):
    units, features = BUILDS[name]
    objects = out / name
    objects.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory(dir=out) as target:
        env = dict(os.environ, CARGO_HOME=home, CARGO_INCREMENTAL="0", RUSTFLAGS="-Csave-temps",
                   CARGO_PROFILE_RELEASE_CODEGEN_UNITS=units)
        cmd = ["cargo", "+1.95.0", "rustc", "-j", str(jobs), "-p", "seqmap_json_visitors", "--bin", "seqmap_json_visitors",
               "--release", "--offline", "--locked", "--quiet", "--manifest-path", str(HERE / "harness/Cargo.toml"),
               "--target-dir", target] + (["--features", features] if features else []) + ["--", "-Clinker=true"]
        subprocess.run(cmd, env=env, check=True, stderr=subprocess.DEVNULL)
        for p in Path(target).glob("release/deps/seqmap_json_visitors-*.rcgu.o"):
            if "no-opt" not in p.name:
                p.rename(objects / p.name)


def compiled(objects):
    """Every post-ThinLTO Pairs::visit_seq body of one build with its relocation rows."""
    out = {}
    for p in sorted(Path(objects).glob("*.rcgu.o")):
        with open(p, "rb") as f:
            elf = ELFFile(f)
            for s in elf.iter_sections():
                if not (s.name.startswith(".text.") and "Pairs" in s.name and "visit_seq" in s.name):
                    continue
                rel = elf.get_section_by_name(".rela" + s.name)
                rows = []
                for r in rel.iter_relocations() if rel else []:
                    row = dict(offset=r["r_offset"], width=4, kind=r["r_info_type"], addend=r["r_addend"])
                    if row["kind"] == 22:
                        row["relaxation"] = "gottpoff-ie-le"
                    rows.append(row)
                rows.sort(key=lambda r: r["offset"])
                out.setdefault((hashlib.sha256(s.data()).hexdigest(), json.dumps(rows)), (s.name[6:], s.data(), rows))
    return [out[k] for k in sorted(out)]


def census_from(objdir):
    raw, text_addr, text_off, _plt, fdes = node_index(ROOT / dk.TARGET_REL)
    by_length = collections.defaultdict(list)
    for name in BUILDS:
        for symbol, body, rows in compiled(Path(objdir) / name):
            by_length[len(body)].append((name, symbol, body, rows))
    blob, offsets, windows = bytearray(), {}, []
    for a, (pair, reader) in sorted(MAPS.items()):
        at = text_off + a - text_addr
        tb = raw[at:at + fdes[a]]
        fits = []
        for name, symbol, body, rows in by_length[len(tb)]:
            try:
                result = bp.compare(body, tb, rows)
            except Exception:
                continue
            if result["relocation_qualified"]:
                fits.append((name, symbol, body, rows, result))
        bp.require(bool(fits), f"no compiled body for {a:#x}")
        name, symbol, body, rows, result = fits[0]
        if body not in offsets:
            offsets[body] = len(blob)
            blob += body
        windows.append(dict(
            id=f"node115-fa-dec24-seqmap-{a:x}",
            label=f"Duplicate-rejecting IndexMap sequence visitor, SeqMap<{pair}> Pairs::visit_seq over {reader} ({a:#x})",
            component="foundation", dependency=None, start=a, end=a + len(body), body_offset=offsets[body],
            body_sha256=hashlib.sha256(body).hexdigest(), target_body_sha256=hashlib.sha256(tb).hexdigest(),
            raw_equal_bytes=result["raw_equal_bytes"], relocations=rows, build=name, compiled_symbol=symbol,
            builds=sorted({f[0] for f in fits}, key=list(BUILDS).index)))
    return dict(schema_version=1, target="node115", target_path=dk.TARGET_REL, target_sha256=dk.TARGET_SHA256,
                bodies_sha256=hashlib.sha256(blob).hexdigest(), window_count=len(windows),
                total_bytes=sum(w["end"] - w["start"] for w in windows),
                total_raw_equal_bytes=sum(w["raw_equal_bytes"] for w in windows), windows=windows), bytes(blob)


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
        source_kind="Independent Rust 1.95.0 rebuild, ThinLTO, build " + w["build"],
        boundary_basis="Complete #115 .eh_frame FDE and post-ThinLTO function section of equal length",
        evidence=f"{REL}/census.json",
        relocations=dict(path=f"{REL}/census.json", pointer=["windows", i, "relocations"]))
        for i, w in enumerate(census["windows"])])


def register():
    index_path = ROOT / "research/byte-windows.json"
    index = json.loads(index_path.read_bytes())
    index["shards"] = sorted(set(index["shards"]) | {SHARD.relative_to(ROOT).as_posix()})
    for name in ("bodies.bin", "census.json"):
        index["evidence_sha256"][f"{REL}/{name}"] = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
    index["evidence_sha256"] = dict(sorted(index["evidence_sha256"].items()))
    index_path.write_text(json.dumps(index, separators=(",", ":")) + "\n", encoding="utf-8")


def rebuild(base, census, blob):
    with tempfile.TemporaryDirectory(dir=base) as d:
        runs = [Path(d) / r for r in "ab"]
        # Two compilations at a time, four jobs each.
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda x: compile_build(x[1], x[0], 4), [(r, n) for n in BUILDS for r in runs]))
        for name in BUILDS:
            a, b = (compiled(r / name) for r in runs)
            bp.require(bool(a) and a == b, f"{name}: the two builds differ")
        for r in runs:
            bp.require(census_from(r) == (census, blob), "rebuild does not reproduce the census")
    print("two rebuilds identical for", " ".join(BUILDS))


EXPECTED_OFFLINE_LOG_EXACT = ['node 115 a6e2897c...5301, rustc 1.95.0; nothing from the node is executed', '$ python3 -B research/work-items/RE-001-node115-alt-dec24-seqmap-visitors/verify.py --self-test --rebuild', 'two rebuilds identical for lookups value-drops', 'RE-001-node115-alt-dec24-seqmap-visitors windows 5 bytes 5465 raw equal 4927 controls rejected 6', '$ python3 tools/byte_window_overlaps.py', '(no output, exit 0)']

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
    ap.add_argument("--objects", type=Path)
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    if a.write:
        census, blob = census_from(a.objects)
        (HERE / "census.json").write_text(json.dumps(census, indent=1) + "\n")
        (HERE / "bodies.bin").write_bytes(blob)
        SHARD.write_text(json.dumps(shard(census), separators=(",", ":")) + "\n")
        register()
    census = json.loads((HERE / "census.json").read_bytes())
    check_shard(census)
    r = dk.verify_packet(HERE, None, a.self_test)
    if a.rebuild:
        a.rebuild.mkdir(exist_ok=True)
        rebuild(a.rebuild, census, (HERE / "bodies.bin").read_bytes())
    print(HERE.name, "windows", r["windows"], "bytes", r["bytes"], "raw equal", r["raw_equal_bytes"],
          "controls rejected", r["controls_rejected"])


if __name__ == "__main__":
    main()
