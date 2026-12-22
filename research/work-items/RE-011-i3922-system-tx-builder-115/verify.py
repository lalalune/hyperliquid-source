#!/usr/bin/env python3
"""RE-011 #3922: offline verifier for node #115 HyperEVM system transaction builder 0x232dff0.

Verifies static ELF invariants (SHA-256 pin, 19 exact .eh_frame FDEs, 18 instruction/.rodata byte
pins, direct/indirect call edges, RELATIVE slots, jump tables, Location record), non-vacuous
head+tail byte-flip mutation controls on 32-byte hash pins, full offline interpretation of all 25
vectors in vectors.jsonl via tools/x86_115.py, executed-PC coverage across the builder/scanner/JSON
writer FDEs, and 11 target binary .text/.rodata mutation controls. No captured binary is executed.

    python3 -Bu research/work-items/RE-011-i3922-system-tx-builder-115/verify.py --check
"""

if not __debug__:
    raise SystemExit("verify.py must run without -O so assertions stay active")

import argparse
import hashlib
import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE))
import x86_115 as x  # noqa: E402
import emulate as em  # noqa: E402

DIRECT_CALLS = {
    0x2A0BDC8: 0x232DFF0,  # block_system_txs -> system tx builder
    0x232E36D: 0x29BA3D0,  # builder -> profiled RwLock wrapper (calls 0x2a35640)
    0x232E3E3: 0x22DA790,  # builder -> TxEnvelope::tx_hash
    0x232E5E3: 0x16EF450,  # builder -> Transaction<TxEnvelope>::from_transaction
    0x232E63E: 0x2310540,  # builder -> optional Receipt drop
    0x232E661: 0x2828870,  # builder -> vec::IntoIter<SystemTxWire> drop
    0x232E6C5: 0x43CCD70,  # builder -> lazy Header OnceCell<B256> init
}

SLOT_CALLS = {
    0x232E1F1: (0x64E22B8, 0x176D6C0),  # (TransactionWire, ZeroSignature) -> EthereumTxEnvelope
    0x232E5F9: (0x64E21E8, 0x16E0B70),  # RawVec::grow_one (stride 0x230)
}

PINNED_TX_HASHES = {
    "legacy-hype-native-mainnet": "7ac65235b015fd146624d898627c6abdc07aa29f61209db906e0315a5fd68dee",
    "legacy-erc20-transfer-token-150": "2ceba06e55cd12ef10f1bac8249419cdff63f58f0c3884f3169f0ec1b887f3ec",
}

COVERAGE_FDES = (
    (0x232DFF0, 0x232E7C5, "builder"),
    (0x2A35640, 0x2A35DDE, "spot-token-scanner"),
    (0x255BC60, 0x255BD35, "vec-json-writer"),
    (0x22E0590, 0x22E084C, "tx-serde-adapter"),
    (0x299DF00, 0x299E067, "tx-outer-writer"),
    (0x22D9DA0, 0x22DA78F, "tx-envelope-writer"),
)


def flip_byte(hex_digest, byte_index):
    raw = bytearray(bytes.fromhex(hex_digest))
    assert len(raw) == 32, len(raw)
    raw[byte_index] ^= 0x01
    return raw.hex()


def verify_digest_pin(actual_hex, expected_hex, label):
    assert len(actual_hex) == 64 and len(expected_hex) == 64, label
    assert actual_hex == expected_hex, f"{label} mismatch: {actual_hex} != {expected_hex}"


def run_hash_pin_mutation_controls(actual_hex, expected_hex, label):
    """Verify full 32-byte digest pin catches flips at BOTH head byte [0] and tail byte [-1]."""
    verify_digest_pin(actual_hex, expected_hex, label)
    caught = 0
    for pos_name, idx in (("head[0]", 0), ("tail[-1]", 31)):
        mutated = flip_byte(expected_hex, idx)
        try:
            verify_digest_pin(actual_hex, mutated, f"{label}:{pos_name}")
        except AssertionError:
            caught += 1
        else:
            raise AssertionError(f"vacuous 32-byte hash pin: {label} missed {pos_name} flip")
    assert caught == 2
    return caught


def check_call_edges(image):
    blob = image.blob
    rel = image.relative()

    def at(va, n):
        return bytes(blob[image.offset(va):image.offset(va) + n])

    for site, target in DIRECT_CALLS.items():
        assert at(site, 1) == b"\xe8", hex(site)
        disp = int.from_bytes(at(site + 1, 4), "little", signed=True)
        assert site + 5 + disp == target, (hex(site), hex(site + 5 + disp), hex(target))
    for site, (slot, target) in SLOT_CALLS.items():
        assert at(site, 2) == b"\xff\x15", hex(site)
        disp = int.from_bytes(at(site + 2, 4), "little", signed=True)
        assert site + 6 + disp == slot, (hex(site), hex(site + 6 + disp), hex(slot))
        assert rel[slot] == target, (hex(slot), hex(rel[slot]), hex(target))
    return len(DIRECT_CALLS) + len(SLOT_CALLS)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="verify static pins, vectors, and mutations")
    ap.parse_args()

    image = x.load_image()
    actual_sha256 = hashlib.sha256(image.blob).hexdigest()
    hash_controls = run_hash_pin_mutation_controls(actual_sha256, x.SHA256, "binary-sha256")
    print("target sha256: %s (%d B)" % (actual_sha256, len(image.blob)))

    static_checks = em.check_static(image)
    edge_checks = check_call_edges(image)
    print(
        "static checks: %d passed (%d exact FDEs, %d byte/rodata pins, 5 reloc/JT/Location pins, %d call edges)"
        % (static_checks + edge_checks, len(em.EXPECTED_FDES), len(em.EXPECTED_BYTES), edge_checks)
    )

    cases = em.vectors()
    rows = []
    seen = set()
    for case in cases:
        runner = em.SysTxRunner(image)
        rows.append(runner.run_case(case))
        seen |= runner.m.seen
    assert all(r["outcome"] == "ok" for r in rows), [r for r in rows if r["outcome"] != "ok"]

    expected = [json.loads(line) for line in (HERE / "vectors.jsonl").read_text().splitlines()]
    assert len(rows) == len(expected) == 25, (len(rows), len(expected))
    assert rows == expected, "emulated rows differ from vectors.jsonl"
    print("vectors: %d rows equal to vectors.jsonl" % len(rows))

    by_name = {r["name"]: r for r in rows}
    for name, expected_tx_hash in PINNED_TX_HASHES.items():
        tx_arr = json.loads(by_name[name]["json"])
        got_tx_hash = tx_arr[0]["hash"]
        assert got_tx_hash.startswith("0x") and len(got_tx_hash) == 66
        hash_controls += run_hash_pin_mutation_controls(got_tx_hash[2:], expected_tx_hash, name)
    print("hash-pin mutation controls: %d of %d head+tail 32-byte flips rejected" % (hash_controls, hash_controls))

    for start, end, label in COVERAGE_FDES:
        hit = sum(1 for pc in seen if start <= pc < end)
        assert hit > 0, label
        print("coverage %#x..%#x %-18s: %3d unique instructions executed" % (start, end, label, hit))

    unnoticed = 0
    for name, patch in em.MUTATIONS.items():
        mutated = [em.SysTxRunner(image, patch).run_case(c) for c in cases]
        changed = sum(a != b for a, b in zip(rows, mutated))
        print("mutation %-30s changes %2d of %d rows" % (name, changed, len(rows)))
        unnoticed += changed == 0
    assert unnoticed == 0, "unnoticed binary mutations: %d" % unnoticed
    print("mutations: %d of %d target binary mutations detected" % (len(em.MUTATIONS), len(em.MUTATIONS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
