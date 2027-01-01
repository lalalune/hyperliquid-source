"""Rebuild the derived Clone of SendToEvmWithDataAction and compare it with node 115.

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

TOKEN = "evm_data_clone..action..SendToEvmWithDataAction$u20$as$u20$core..clone..Clone$GT$5clone"
ROLE = "Clone for SendToEvmWithDataAction"
EXPECTED = {start: (TOKEN, ROLE) for start in (0x3D38D50, 0x5240710, 0x567A040, 0x5B6DFB0)}
REL = HERE.relative_to(ROOT).as_posix()
SHARD = ROOT / "research/byte-windows/fp-action-wire.json"
INDEX = ROOT / "research/byte-windows.json"
PREFIX = "node115-i3912-evm-data-clone-"


EXPECTED_README_MD_EXACT = ['# RE-001 · #3912: derived Clone of SendToEvmWithDataAction', '', 'Issue #3912, component `action-wire`. Target: Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static analysis only; the node binary was not run.', '', '## Result', '', 'The probe in `probe/` (rustc 1.95.0, ThinLTO, jemalloc, overflow checks, as in', '[RE-001-i3912-outcome-deploy-clone](../RE-001-i3912-outcome-deploy-clone/README.md)) compiles', '`<SendToEvmWithDataAction as Clone>::clone` to a 736 B function. It matches all four #115 copies of shape c670e15301:', '668 of 668 bytes outside relocation fields are equal at 0x3d38d50, 0x5240710, 0x567a040 and 0x5b6dfb0 (2,944 B, 4 newly', 'registered windows). Relocation fields (17 per body: allocator, memcpy and capacity-overflow calls through the GOT, the', 'unwind resume call) are compared by `harness.byte_progress`, not filled from the target. `offline.log` holds the commands', 'and their output.', '', '## How the type was identified', '', 'Observed in 0x3d38d50: four `String` clones with exact capacity at 0x0, 0x18, 0x30 and 0x48; a call through the first', 'word at 0x60 with the words at 0x78, 0x68 and 0x70 as arguments, which is `bytes::Bytes::clone` (vtable, ptr, len, data);', '32 bytes copied as two vectors at 0x80; then a u64 at 0xa0, a u64 at 0xa8, a u32 at 0xb0 and bytes at 0xb4 and 0xb5. Size', '184 B. The clone reads the fields in the declaration order of `SendToEvmWithDataAction` in', '`src/node115-alt-trading-action-deserialize/src/payloads.rs` (chain id, chain, token, amount, source dex, recipient,', 'address encoding, destination chain id, gas limit, data, nonce). The callers 0x3d17fc0 and 0x5b3ea20 also call clones of', 'other `Action` payloads that are registered (for example 0x3d1ece0 CValidatorAction, 0x3d2ad10 ValidatorL1VoteAction).', '', 'Inference: the probe gives the one-byte enums and the 32-byte id stand-in types (`Chain`, `AddressEncoding`,', '`U256([u64; 4])`). A clone of a `Copy` field compiles to the same move for any such type, so their variant lists are not', 'evidence. The earlier traits packet ([RE-010-i3912-action-traits-clone-debug](../RE-010-i3912-action-traits-clone-debug/README.md))', 'stands in a `Vec<u8>` for `EvmBytes`, so its clone of this type cannot give this body; `bytes::Bytes` 1.11.1 does.', '', '## Replay', '', '```sh', 'python3 research/work-items/RE-001-i3912-evm-data-clone/check.py --out <new directory>', 'python3 tools/run_tests.py --only tests/test_i3912_evm_data_clone.py', '```']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

def build(out, probe):
    """Build the probe and return the per-unit objects of the program, which holds the clone after ThinLTO."""
    target = Path(out).resolve() / HERE.name
    env = {**os.environ, "CARGO_TARGET_DIR": str(target), "RUSTFLAGS": "-Csave-temps"}
    for stale in (target / "release/deps").glob("evm_data_clone*"):
        stale.unlink()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--locked", "--offline",
                    "--manifest-path", str(probe / "Cargo.toml")], cwd=ROOT, env=env, check=True)
    return sorted((target / "release/deps").glob("evm_data_clone_probe-*.rcgu.o"))


def window(index, record):
    return dict(
        id=PREFIX + format(record["start"], "x"), component="action-wire", target="node115",
        start=record["start"], end=record["end"],
        label="%s (0x%x)" % (ROLE, record["start"]), source_kind="first-party clean-room rebuild",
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
