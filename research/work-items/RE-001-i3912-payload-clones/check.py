"""Rebuild the derived Clone of the OrderAction and SetGlobalAction payloads and compare it with node 115.

Usage: check.py --out DIR [--write]
--out DIR  scratch directory for the cargo build
--write    rewrite bodies.bin and records.json, register the windows and pin their digests
Without --write the build must reproduce the committed bodies.bin and records.json.
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-009-node115-abci-config-readers"))
import harness

ORDER = ("payload_clones..action..OrderAction$u20$as$u20$core..clone..Clone$GT$5clone", "Clone for OrderAction")
SET_GLOBAL = ("payload_clones..action..SetGlobalAction$u20$as$u20$core..clone..Clone$GT$5clone", "Clone for SetGlobalAction")
EXPECTED = {
    **{start: ORDER for start in (0x5B4AA60,)},
    **{start: SET_GLOBAL for start in (0x3D1E300, 0x51FECE0, 0x5B55CF0)},
}
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-action-wire.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-i3912-payload-clones-"


EXPECTED_README_MD_EXACT = ['# RE-001 · #3912: derived Clone of the OrderAction and SetGlobalAction payloads', '', 'Issue #3912, component `action-wire`. Target: Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.', '', '## Result', '', 'The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks) compiles both clones out of line. 4 newly', 'registered windows, 2,157 B; `offline.log` holds the commands and their output.', '', '| Function | #115 copies | Size | Outside relocation fields |', '| --- | --- | ---: | --- |', '| `<SetGlobalAction as Clone>::clone` | 0x3d1e300, 0x51fece0, 0x5b55cf0 | 534 B | 470 of 470 bytes equal |', '| `<OrderAction as Clone>::clone` | 0x5b4aa60 | 555 B | 523 of 523 bytes equal |', '', 'Not matched: the two other `OrderAction::clone` copies 0x3d195f0 and 0x51f7d30 (519 B). They have the same', 'instructions except that our build keeps a drop flag on the stack for the `orders` buffer (`mov dword [rsp+0xc], 1`),', 'where they test the capacity register in the cleanup path; their frame is 0x58 against our 0x68. No type change', "tried here removes the flag, so this is a codegen difference of their callers' units, not a type finding. They stay open.", '', '## How the types were identified', '', 'Observed: `Action::clone` at 0x3d17fc0 (also 0x51f5970, 0x5b3ea20) switches on `tag - 0x86` through a 92-entry', 'table, as the tag selector in `tools/action_tag_tables_115.py` does. Joining each arm with', '`research/work-items/RE-010-action-serialize-tag-dispatch-115/variants.tsv` gives index 14 `Order` → 0x3d195f0', 'and index 25 `SetGlobal` → 0x3d1e300. The field types come from the traits harness of', '[RE-010-i3912-action-traits-clone-debug](../RE-010-i3912-action-traits-clone-debug/README.md), whose own build', 'does not give either body. Two changes, each read from the target code:', '', '- `SetGlobalAction.external_perp_pxs` is two wrapper levels around `L1Map<String, String>`', '  (`UnvalidatedMap(UnvalidatedCollection(L1Map))`). One level gives 534 B with two stores swapped (139 of 141', '  instructions equal); no wrapper gives 519 B. `L1Map` is the ring/tree enum of', '  [RE-001-i3912-outcome-deploy-clone](../RE-001-i3912-outcome-deploy-clone/README.md); with its variants in the other', '  order the clone is 544 B.', '- `SubBuilder` (and the `User` and `Decibps` it holds) is `Copy`: #115 clones `OrderBuilderInfo.s` with one', '  allocation and a `memcpy`, while the per-field loop over `orders` shows that `Order` is not `Copy`.', '', 'Inference: the one-byte enums, `Cloid` and `H160` are stand-ins of the right size; their clone is a move for any', 'such type.', '', '## Replay', '', '```sh', 'python3 research/work-items/RE-001-i3912-payload-clones/check.py --out <new directory>', 'python3 tools/run_tests.py --only tests/test_i3912_payload_clones.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def build(out, probe):
    """Build the probe and return the per-unit objects of the program, which holds the clone after ThinLTO."""
    target = Path(out).resolve() / HERE.name
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": "-Csave-temps"}
    for stale in (target / "release/deps").glob("payload_clones*"):
        stale.unlink()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--manifest-path", str(probe / "Cargo.toml")], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("payload_clones_probe-*.rcgu.o"))


def window(index, record):
    return dict(
        id=PREFIX + format(record["start"], "x"), component="action-wire", target="node115",
        start=record["start"], end=record["end"],
        label="%s (0x%x)" % (EXPECTED[record["start"]][1], record["start"]), source_kind="first-party clean-room rebuild",
        target_body_sha256=record["target_body_sha256"],
        boundary_basis="Complete node #115 .text FDE body (%d B) and whole rustc 1.95.0 function section"
        % (record["end"] - record["start"]),
        evidence=REL + "/records.json",
        source=dict(path=REL + "/bodies.bin", encoding="binary", offset=record["source_offset"],
                    length=record["source_length"], body_sha256=record["source_body_sha256"]),
        relocations=dict(path=REL + "/records.json", pointer=["records", index, "relocations"]))


def windows(records):
    return [window(i, r) for i, r in enumerate(records)]


def register(records):
    shard = json.loads(SHARD.read_text())
    shard["windows"] = [w for w in shard["windows"] if not w["id"].startswith(PREFIX)]
    shard["windows"] += windows(records)
    SHARD.write_text(json.dumps(shard, separators=(",", ":"), ensure_ascii=False) + "\n")
    index = json.loads(INDEX.read_text())
    for name in ("bodies.bin", "records.json"):
        index["evidence_sha256"][REL + "/" + name] = harness.sha((HERE / name).read_bytes())
    INDEX.write_text(json.dumps(index, separators=(",", ":"), ensure_ascii=False) + "\n")
    print("registered", len(records), "windows,", sum(r["end"] - r["start"] for r in records), "bytes")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", required=True)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    harness.build = build
    records = harness.run(HERE, EXPECTED, args.write, args.out)
    if args.write:
        register(records)


if __name__ == "__main__":
    from pathlib import Path as _ExactPath
    if readme_md_exact_mismatch((_ExactPath(__file__).resolve().parent / 'README.md').read_text().splitlines()):
        raise AssertionError('README.md exact mismatch')
    main()
