"""Rebuild selected entries absent from the shared unwind results. Compile only."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib

from ledger import HERE, ITEMS, require, uc, source_digest

QUORUM = "RE-009-node115-hash-quorum-json"
SETS = "RE-002-node115-elf-root-sets"
THUNKS = "RE-009-node115-abci-root-thunk-visitors"
APPLY = "RE-009-node115-abci-apply-callers"
TABLES = "RE-009-i3923-abci-dec24-lthash-tables"

PACKETS = {
    0x1E452A0: QUORUM, 0x1F6EAF0: QUORUM,
    0x24856A0: SETS, 0x450E130: SETS, 0x450E540: SETS, 0x450EB50: SETS, 0x57B9970: SETS,
    0x22A00C0: THUNKS, 0x5ABA6E0: THUNKS,
    0x2774590: APPLY, 0x56185E0: APPLY, 0x56186C0: APPLY,
    0x36C6100: TABLES, 0x3C27F30: TABLES, 0x3C28210: TABLES, 0x3C284F0: TABLES,
    0x548CE30: "RE-009-i3910-storage-dec25-state-setup",
    0x41F9720: "RE-009-i3923-abci-dec25-weighted-median",
    0x54CAE80: "RE-009-i3923-abci-dec24-vote-step",
    0x54CA6B0: "RE-009-i3923-abci-dec25-vote-step-recording",
    0x50EE500: "RE-009-i3923-abci-dec25-vote-collector",
}


def build_quorum(probe, folder, out):
    """Resolve the locked versions from local source trees in a disposable copy."""
    harness = out / "harness"
    shutil.copytree(folder / "harness", harness)

    def packages():
        return tomllib.loads((harness / "Cargo.lock").read_text(encoding="utf-8"))["package"]

    def graph():
        return sorted((p["name"], p["version"], sorted(p.get("dependencies", []))) for p in packages())

    pinned = graph()
    manifest = harness / "Cargo.toml"
    with manifest.open("a") as stream:
        print("\n[patch.crates-io]", file=stream)
        for pkg in packages():
            if "checksum" not in pkg:
                continue
            name = pkg["name"]
            if name == "allocator-api2":
                path = ITEMS / "RE-001-node115-alt-indexmap-dupkey-visitors/harness/allocator-api2"
            else:
                path = min((ITEMS.parents[1] / "src").glob("*/vendor/" + name + "-" + pkg["version"]))
            print(name + " = { path = " + json.dumps(str(path)) + " }", file=stream)
    subprocess.run(["cargo", "+1.95.0", "generate-lockfile", "--offline", "--manifest-path", manifest],
                   check=True)
    require(graph() == pinned, "quorum dependency graph changed")
    probe.HERE = out
    probe.rebuild("main", out / "build")


def build(va, folder, out):
    if folder.name in (SETS, THUNKS):
        subprocess.run(["bash", folder / "build.sh", out], check=True)
        return
    script = "compare.py" if folder.name == APPLY else "verify.py"
    spec = importlib.util.spec_from_file_location("probe", folder / script)
    probe = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(probe)
    if folder.name == QUORUM:
        return build_quorum(probe, folder, out)
    if folder.name == APPLY:
        out.mkdir()
    if va == 0x548CE30:
        probe.build(out, probe.UNITS[0])
    elif va == 0x50EE500:
        part, = [m for m in probe.PARTS if m.START == va]
        part.build(out)
    elif va == 0x54CA6B0:
        probe.step.build(out)
    else:
        probe.build(out)


def scanner(obj, section, offset, size):
    """Resolve the table-specific scan through the local shim, as in the table probe."""
    functions = {(sh, pos): n for _, sh, pos, n in obj.functions()}
    scans = set()
    for at, (_, idx, addend) in obj.relocations(section).items():
        if not offset <= at < offset + size:
            continue
        _, info, sh, pos, _ = obj.syms[idx]
        if info & 15 == 3:  # STT_SECTION with a PC-relative field
            pos += addend + 4
        length = functions.get((sh, pos))
        if length is None:
            continue
        for site, (_, callee, _) in obj.relocations(sh).items():
            if pos <= site < pos + length and "ext_scan_" in obj.symbol(callee):
                scans.add(obj.symbol(callee))
    require(len(scans) == 1, "table scan binding")
    return scans.pop()


def recover(va, target, out):
    folder = ITEMS / PACKETS[va]
    digest = source_digest(folder.name, va)
    size = target.fdes[va]["end"] - va
    expected = target.body(va, size)
    matches = []
    for path in sorted(out.rglob("*.rcgu.o")):
        data = path.read_bytes()
        if not data.startswith(b"\x7fELF"):
            continue
        obj = uc.Object(data)
        for symbols, section, offset, length in obj.functions():
            if length != size:
                continue
            body, fields = obj.body(section, offset, size)
            if hashlib.sha256(body).hexdigest() != digest:
                continue
            if folder.name == QUORUM:
                models = json.loads((folder / "records.json").read_bytes())["models"]
                pattern, = [r["symbol"] for r in models if int(r["address"], 16) == va]
                if not any(re.fullmatch(pattern, symbol) for symbol in symbols):
                    continue
            # Three table loads have the same unlinked body. Select the
            # scanner by its object relocation, never by the target verdict.
            if folder.name == TABLES and va != 0x36C6100:
                model = json.loads((folder / "records.json").read_bytes())
                role, = [r["role"] for r in model["records"] if r["start"] == va]
                if "ext_scan_" + role.lower() not in scanner(obj, section, offset, size):
                    continue
            require(uc.same_code(body, fields, expected) and obj.relaxed(section, offset, body, expected),
                    "function does not match outside relocations")
            frame = obj.frame(section, offset)
            matches.append(dict(start=va, end=va + size, packet=folder.name,
                                source_body_sha256=digest,
                                target_body_sha256=hashlib.sha256(expected).hexdigest(),
                                compiled={k: frame[k] for k in ("start", *uc.FIELDS)}))
    require(len(matches) == 1, f"{va:#x}: {len(matches)} matching functions")
    return matches[0]


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--write", action="store_true")
    mode.add_argument("--stdout", action="store_true", help="print JSON instead of checking frames.json")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for name in sorted(set(PACKETS.values())):
        starts = sorted(v for v in PACKETS if PACKETS[v] == name)
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "build"
            build(starts[0], ITEMS / name, out)
            for va in starts:
                record = recover(va, target, out)
                records.append(record)
                print(hex(va), uc.cause(record["compiled"], target.frame(va)), flush=True, file=sys.stderr)
    records.sort(key=lambda row: row["start"])
    doc = dict(target_sha256=uc.SHA256, records=records)
    data = json.dumps(doc, default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    elif args.write:
        (HERE / "frames.json").write_text(data, encoding="utf-8")
    else:
        require(data == (HERE / "frames.json").read_text(encoding="utf-8"), "frame replay")
