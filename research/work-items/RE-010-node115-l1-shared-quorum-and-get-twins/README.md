# RE-010-node115-l1-shared-quorum-and-get-twins

Node `#115` (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) `l1-shared` (`#3914`) Wave 2 identity reconstruction matching **5 complete, disjoint `.eh_frame` FDEs (`+4,210 B`, `3,978 / 3,978` non-relocation bytes equal = 100%, `0` extent mismatches, `0` `crates.io` registry dependencies)**:

| #115 FDE Range | Size | Non-Reloc Eq | Relocs | Window ID | Function |
|---|---:|---:|---:|---|---|
| `0x53779c0..0x5377de4` | 1,060 B | 1,004/1,004 | 14 | `node115-i3914-l1-shared-get-quorum-53779c0` | `RawSignatureTracker::get_quorum<u64, Digest, Digest, Address, Sig>` |
| `0x5377df0..0x5378214` | 1,060 B | 1,004/1,004 | 14 | `node115-i3914-l1-shared-get-quorum-5377df0` | `RawSignatureTracker::get_quorum<u64, Digest, Digest, Address, Sig>` twin |
| `0x5373810..0x5373aae` | 670 B | 630/630 | 10 | `node115-i3914-l1-shared-votes-quorum-5373810` | `Votes<Digest, Address, Sig>::quorum` |
| `0x3687710..0x368799e` | 654 B | 614/614 | 10 | `node115-i3914-l1-shared-votes-quorum-3687710` | `Votes<Digest, Address, ()>::quorum` |
| `0x3686fc0..0x36872be` | 766 B | 726/726 | 10 | `node115-i3914-l1-shared-votes-quorum-3686fc0` | `Votes<Address, Address, ()>::quorum` |

## Verification

```bash
python3 research/work-items/RE-010-node115-l1-shared-quorum-and-get-twins/verify.py --self-test
python3 -m unittest tests.test_l1_shared_quorum_and_get_twins_115
```

- Independently authored Rust compiled twice deterministically offline with `rustc 1.95.0` and empty `CARGO_HOME` (`0` `crates.io` registry entries in `probe/Cargo.lock`).
- All 58 relocations are verified on both `#115` and the compiled probe, plus 10/10 negative corruption controls (1-bit non-relocation flip and +1 B shifted relocation offset per FDE) are rejected.
- Neither `artifacts/node/115/hl-node` nor the compiled probe is ever executed.
