"""Recompile three raw key selectors and verify their node 115 call paths."""
import csv
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent.relative_to(ROOT)
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
MANIFEST = Path("src/node115-risk-question-rmp/Cargo.toml")
# Selector, module, component, (call site, callee) pairs, (lea, string) pairs.
CASES = [
    (0x47614a0, "alert", "transport",
     [(0x477387a, 0x4761d30), (0x47621e9, 0x47614a0), (0x476239c, 0x47614a0)],
     [(0x4762504, b"bucket_limit_mult_threshold"), (0x4762d22, b"bucket_limit_mult_threshold")]),
    (0x4811c40, "priority", "node-runtime",
     [(0x4fbb706, 0x57d2c90), (0x57d2d51, 0x50db930), (0x50dbc0c, 0x49eea80),
      (0x49ef174, 0x4811c40), (0x49ef284, 0x4811c40)],
     [(0x49efc86, b"enabled"), (0x49efcc7, b"ip_to_override_index")]),
    (0x483c4a0, "heartbeat", "consensus",
     [(0x5a71e47, 0x57d37c0), (0x57d3883, 0x50dce20), (0x50dd0b8, 0x4aeedc0),
      (0x4aef324, 0x483c4a0), (0x4aef456, 0x483c4a0)],
     [(0x4aefe82, b"dry_run"), (0x4aefe9c, b"latency_ema_jail_threshold")]),
]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def compile_keys(out):
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--release", "--offline",
                    "-j", "4", "--manifest-path", MANIFEST, "-p", "rmp-serde"],
                   env=dict(os.environ, CARGO_TARGET_DIR=str(out.resolve())), check=True)
    deps = out / "release/deps"
    lib, = deps.glob("librmp_serde-*.rlib")
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=on",
           "--extern", f"rmp_serde={lib}", "-L", f"dependency={deps}"]
    subprocess.run(cmd + ["--test", HERE / "keys.rs", "-o", out / "test"], check=True)
    subprocess.run([out / "test"], check=True)
    subprocess.run(cmd + ["--crate-type=lib", "--emit=obj", HERE / "keys.rs", "-o", out / "keys.o"], check=True)
    results = {}
    with (out / "keys.o").open("rb") as f:
        elf = ELFFile(f)
        for sym in elf.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or "6decode17h" not in sym.name:
                continue
            sec = elf.get_section(sym["st_shndx"])
            if not (sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]):
                raise AssertionError()
            if not (not elf.get_section_by_name(".rela" + sec.name)):
                raise AssertionError()
            module, = [m for _, m, *_ in CASES if m+"6decode" in sym.name]
            if not (module not in results):
                raise AssertionError()
            results[module] = sec.data()
    return results


def lookup(node, site, length):
    offset = site - 4096 + length - 4
    return site + length + struct.unpack_from("<i", node, offset)[0]


def compare():
    node = Path("artifacts/node/115/hl-node").read_bytes()
    if not (sha(node) == SHA):
        raise AssertionError()
    fdes = {f["start"]: f for f in fde_extents(node)[1] if f["section"] == ".text"}
    with (HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv").open() as f:
        ledger = {int(a, 16): int(b, 16) for a, b, *_, owner in csv.reader(f, delimiter="\t") if not owner}
    with Path("artifacts/node/115/hl-node").open("rb") as f:
        dyn = {r["r_offset"]: r["r_addend"] for r in ELFFile(f).get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 8}
    locations = {}
    for site, path, line, col in [(0x4fbb6ff, b"node/src/connections.rs", 169, 45),
                                   (0x5a71e3d, b"node/src/consensus/heartbeat_tracker.rs", 208, 39)]:
        slot = lookup(node, site, 7)
        if not (struct.unpack_from("<QII", node, slot-8192+8) == (len(path), line, col)):
            raise AssertionError()
        if not (node[dyn[slot]:dyn[slot]+len(path)] == path):
            raise AssertionError()
        locations[hex(site)] = [hex(slot), path.decode(), line, col]
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir="work") as tmp:
            compiled = compile_keys(Path(tmp))
        if _ == 0:
            first = compiled
        else:
            if not (compiled == first):
                raise AssertionError()
    blob, records = bytearray(), []
    for a, mod, owner, calls, keys in CASES:
        end = fdes[a]["end"]
        src = compiled[mod]
        if not (ledger[a] == end == a+len(src) and fdes[a]["lsda"] is None):
            raise AssertionError()
        target = node[a-4096:end-4096]
        if not (src == target and src[-1] == 0xc3):
            raise AssertionError()
        bad = bytearray(src)
        bad[0] ^= 1
        if not (bad != target and src[:-1] != target):
            raise AssertionError()
        for site, dest in calls:
            if not (node[site-4096] == 0xe8 and lookup(node, site, 5) == dest and dest in fdes):
                raise AssertionError()
        for (_, caller), (site, _) in zip(calls, calls[1:-1]):
            if not (caller <= site < fdes[caller]["end"]):
                raise AssertionError()
        caller = calls[-3][1]
        if not (caller <= calls[-1][0] < fdes[caller]["end"]):
            raise AssertionError()
        literals = {}
        for site, key in keys:
            q = lookup(node, site, 7)
            if not (caller <= site < fdes[caller]["end"] and node[q:q+len(key)] == key):
                raise AssertionError()
            literals[hex(site)] = [hex(q), key.decode()]
        records.append(dict(start=a, end=end, fde=hex(fdes[a]["fde"]), module=mod, component=owner,
                            calls=[[hex(p), hex(q)] for p, q in calls], literals=literals,
                            offset=len(blob), sha256=sha(src), raw_equal_bytes=len(src), relocations=[]))
        blob.extend(src)
    return bytes(blob), dict(target_sha256=SHA, locations=locations, records=records,
                             lock_sha256=sha(MANIFEST.with_name("Cargo.lock").read_bytes()))


if __name__ == "__main__":
    if not (__debug__):
        raise AssertionError()
    blob, doc = compare()
    for name, raw in [("bodies.bin", blob), ("census.json", (json.dumps(doc, indent=2)+"\n").encode())]:
        if sys.argv[1:] == ["--write"]:
            (HERE / name).write_bytes(raw)
        else:
            if not ((HERE / name).read_bytes() == raw):
                raise AssertionError()
    print(len(doc["records"]), "raw-equal FDEs", len(blob), "bytes", sha(blob))
