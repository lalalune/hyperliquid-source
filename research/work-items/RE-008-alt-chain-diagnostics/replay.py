"""Static RE-008 #115 comparison. Link only compiler output, before reading target code."""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import platform
import re
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CRATE = ROOT / "src/node115-alt-chain-visitors"
REGISTRY = ROOT / "research/byte-windows.json"
ELF = runpy.run_path(str(HERE.parent / "RE-008-node115-staking-state-field-visitors/verify.py"))
compare = ELF["byte_progress"].compare
CONSENSUS_OWNERS = runpy.run_path(str(HERE.parent / "RE-008-node115-consensus-owner-corrections/corrections.py"))["undo"]
MOVED = runpy.run_path(str(HERE.parent / "RE-001-node115-function-owners/moved.py"))["restore"]
L1_SHARED_OWNERS = runpy.run_path(str(HERE.parent / "RE-001-node115-l1-shared-binary-inventory/l1_shared_moves.py"))["before"]  # owners before the moves of that packet
STAKING_OWNERS = runpy.run_path(str(HERE.parent / "RE-008-i3928-staking-owner-corrections-115/corrections.py"))["restore"]


def OWNERS(registry):
    """The registry as this packet was built: owner moves made since then are undone, newest first."""
    return CONSENSUS_OWNERS(dict(registry, windows=MOVED(STAKING_OWNERS(L1_SHARED_OWNERS(registry["windows"])))))


def own_rows(registry):
    """The registry with this packet's 289 rows on top again.

    A later packet may have replaced one. It is passed over only if it equals every #115 byte without a relocation mask and keeps
    this packet's row, over the same function and owner, as prior_candidate.
    """
    starts = {r["start"] for r in json.loads((HERE / "records.json").read_bytes())["records"]}
    windows = []
    for row in registry["windows"]:
        while row["target"] == "node115" and row["start"] in starts and row["evidence"] != REPORT:
            old = row.get("prior_candidate", {})
            check(row["source"]["body_sha256"] == row["target_body_sha256"] and not row.get("relocations")
                  and all(old.get(k) == row.get(k) for k in ("id", "target", "start", "end", "target_body_sha256", "component", "dependency")),
                  "replaced by another kind of row: " + row["id"])
            row = old
        windows.append(row)
    return dict(registry, windows=windows)


sha = ELF["sha256"]
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
REPORT = str((HERE / "records.json").relative_to(ROOT))
CODE = str((HERE / "linked.bin").relative_to(ROOT))


def check(ok, why):
    if not ok:
        raise ValueError(why)


# The compared object is Linux x86-64. A compiler on another host has to be told so and has no linker for that target; only the
# compiler object is read, never the linked file.
TRIPLE = "x86_64-unknown-linux-gnu"
NATIVE = (sys.platform, platform.machine()) == ("linux", "x86_64")


def compile_methods():
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as build:
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
                        "--manifest-path", CRATE / "Cargo.toml", "--target-dir", build,
                        *([] if NATIVE else ["--target", TRIPLE]), "--", "-Csave-temps",
                        *([] if NATIVE else ["-Clinker=true"])], check=True, cwd=ROOT)
        path, = (Path(build) / ("." if NATIVE else TRIPLE) / "release/deps").glob("node115_alt_chain_visitors-*.node115_alt_chain_visitors.*.rcgu.o")
        obj = ELF["Object"](path.read_bytes())
    tables = {}
    for i, sec in enumerate(obj.sections):
        if not sec["name"].startswith(".data.rel.ro.") or sec["size"] != 32:
            continue
        rel, = obj.relocations[i]
        method = obj.symbols[rel["symbol"]]
        check((rel["offset"], rel["kind"], rel["addend"], method["value"]) == (24, 1, 0, 0), "method pointer")
        check(obj.body(sec) == struct.pack("<4Q", 0, 0, 1, 0), "visitor header")
        tables[method["shndx"]] = obj.body(sec)[:24]
    methods = {}
    for sym in obj.symbols:
        if sym["type"] != 2 or "serde_core..de..Expected$GT$3fmt" not in sym["name"]:
            continue
        i = sym["shndx"]
        code = obj.body(obj.sections[i])
        check(sym["value"] == 0 and sym["size"] == len(code) == 25, "method extent")
        rel, = obj.relocations[i]
        literal = obj.symbols[rel["symbol"]]
        check((rel["offset"], rel["kind"], rel["addend"], literal["value"]) == (14, 2, -4, 0), "PC32")
        sec = obj.sections[literal["shndx"]]
        text = obj.body(sec).decode("ascii")
        check(sec["name"].startswith(".rodata.") and len(text) == int.from_bytes(code[19:23], "little"),
              "compiler string")
        check(text not in methods and code[14:18] == bytes(4), "unlinked method")
        methods[text] = code, tables[i]
    check(len(methods) == len(tables) == 100, "method count")
    return methods


def select(windows, methods):
    # The original symbol may be a same-length stand-in. Use the reviewed label.
    by_name = {s.split()[-1]: s for s in methods}
    check(len(by_name) == len(methods), "duplicate type name")
    groups = defaultdict(list)
    for i, current in enumerate(windows):
        if current.get("dependency") or current["component"] not in ("consensus", "staking", "evm"):
            continue
        row = current
        while row["evidence"] == REPORT:
            row = row["prior_candidate"]
        if row["end"] - row["start"] != 25 or not row.get("relocations"):
            continue
        packet = Path(row["evidence"]).parent.name
        if packet == "RE-001-node115-first-party-wave4-consolidation":
            text = by_name[row["label"].split()[1]]
        elif packet in ("RE-001-node115-first-party-byte-census", "RE-001-node115-first-party-debug-wave1-census"):
            text = re.search(r"expecting\s*\(([^)]+)\)", row["label"])[1]
        else:
            continue
        check(sha(methods[text][0]) == row["source"]["body_sha256"], "prior compiler body")
        groups[text].append((row["start"], i, row))
    check(groups.keys() == methods.keys() and sum(map(len, groups.values())) == 289, "window set")
    return groups


def positions(data, base, text):
    # Exclude longer messages sharing a prefix, including the 's' of a
    # following 'struct' that would make a singular noun look plural.
    invalid = {
        "struct CDepositAction": (b"2",),
        "struct CValidatorStake": (b"s with ", b"sstruct "),
        "struct CValidatorStakes": (b"truct ",),
        "struct Delegation": (b"s with ", b"sstruct "),
        "struct Staking": (b"Link",),
        "struct Vote": (b"Global", b"Abci", b"Eth", b"L1", b"Weight", b"Tracker"),
    }
    return [base + m.start() for m in re.finditer(re.escape(text.encode()), data)
            if not data.startswith((b" with ", *invalid.get(text, ())), m.end())]


def plan(target, groups):
    ro = target.section(".rodata")
    data = target.body(ro)
    locations = {key: positions(data, ro["addr"], key) for key in groups}
    result = {}
    for key, rows in groups.items():
        choices = locations[key]
        for rank, (start, i, row) in enumerate(sorted(rows)):
            if key == "struct ValidatorState":
                # Two modules have different ValidatorState records. Associate
                # each method and literal with the nearest distinct sibling.
                anchors = ("struct Staking", "struct EpochDelegation")
                family = min(anchors, key=lambda a: min(abs(start - v) for v, _, _ in groups[a]))
                anchor, = locations[family]
                dest = min(choices, key=lambda v: abs(v - anchor))
                rule = "nearest " + family
            elif len(choices) == 1:
                dest, = choices
                rule = "unique"
            else:
                check(len(choices) == len(rows) == 3, (key, choices))
                dest = choices[rank]
                rule = "ordered copies"
            check(start not in result, "duplicate start")
            result[start] = key, dest, rule, choices, i, row
    return result


def link(code, start, dest):
    return code[:14] + struct.pack("<i", dest - 4 - (start + 14)) + code[18:]


def replay(write):
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    check(version == ELF["RUSTC_VERSION"], "rustc version")
    image = (ROOT / ELF["TARGET_REL"]).read_bytes()
    check(sha(image) == DIGEST, "wrong target")
    target = ELF["Target"](image)
    registry = json.loads(REGISTRY.read_bytes()) if write else OWNERS(own_rows(ELF["byte_progress"].load_registry(ROOT)))
    methods = compile_methods()
    if write:
        check(compile_methods() == methods, "independent rebuild")
    placements = plan(target, select(registry["windows"], methods))
    vtables = defaultdict(list)
    dr = target.section(".data.rel.ro")
    for slot, method in target.relative.items():
        if method in placements:
            check(dr["addr"] <= slot - 24 and slot + 8 <= dr["addr"] + dr["size"], "table bounds")
            check(not any(p in target.relative for p in range(slot - 24, slot, 8)), "header relocation")
            vtables[method].append(slot - 24)
    records, linked = [], bytearray()
    stats = defaultdict(Counter)
    for start, (text, dest, rule, choices, i, old) in sorted(placements.items()):
        code, header = methods[text]
        body = link(code, start, dest)
        check(target.fde_extent(start) == (start, old["end"]), "FDE")
        tables = vtables[start]
        check(tables and all(target.read(p, 24) == header for p in tables), "vtable")
        native = target.read(start, len(body))
        check(sha(native) == old["target_body_sha256"] and body == native, (hex(start), text, hex(dest)))
        check(link(code, start, dest + 8) != native, "shift control")
        check(all(link(code, start, alt) != native for alt in choices if alt != dest), "alternate copy")
        mutated = bytes([body[0] ^ 1]) + body[1:]
        check(not compare(mutated, native, [])["relocation_qualified"], "opcode control")
        before = compare(code, native, [{"offset": 14, "kind": 2, "width": 4, "addend": -4}])
        check(before["relocation_qualified"] and not before["raw_equal"], "old mask")
        stats[old["component"]].update(windows=1, bytes=len(body), gain=len(before["raw_difference_offsets"]),
                                       tables=len(tables), alternatives=len(choices)-1)
        source = dict(path=CODE, encoding="binary", offset=len(linked), body_sha256=sha(body))
        updated = dict(old, prior_candidate=old, source=source, evidence=REPORT, relocations=None,
                       boundary_basis="Complete #115 FDE, ThinLTO Expected::fmt symbol and relative vtable slot")
        if write:
            registry["windows"][i] = updated
        else:
            check(registry["windows"][i] == updated, "registry drift")
        records.append(dict(id=old["id"], start=start, description=text, literal=dest, rule=rule,
                            alternatives=[p for p in choices if p != dest], vtables=sorted(tables),
                            prior_differences=before["raw_difference_offsets"], source=source))
        linked.extend(body)
    report = dict(target_sha256=DIGEST, rustc=version, stats=stats, records=records,
                  inputs={s: sha((CRATE / s).read_bytes()) for s in ["Cargo.toml", "Cargo.lock", "src/main.rs"]})
    for path, data in [(REPORT, (json.dumps(report, separators=(",", ":"), sort_keys=True) + "\n").encode()), (CODE, linked)]:
        if write:
            (ROOT / path).write_bytes(data)
            registry["evidence_sha256"][path] = sha(data)
        else:
            check((ROOT / path).read_bytes() == data and registry["evidence_sha256"][path] == sha(data), path)
    if write:
        REGISTRY.write_text(json.dumps(registry, separators=(",", ":"), ensure_ascii=False, sort_keys=True) + "\n")
    print(HERE.name, DIGEST, version)
    print(json.dumps(stats, sort_keys=True))
    print("Raw matches, +8 shifts rejected and opcode mutations rejected:", len(records))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    replay(parser.parse_args().write)
