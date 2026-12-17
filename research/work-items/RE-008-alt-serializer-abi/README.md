# RE-008 · Serializer helper and panic sites (#3918, #3926, #3928)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
At 2a49faf69, can we resolve the remaining formatter support calls
and panic data when nearby compiler instructions differ between callers?

## Static evidence

The five Rust 1.95.0 ThinLTO serializer censuses supply unlinked
compiler bodies, relocation types and FDE identities. Reuse those
digest-checked bodies and the preceding RE-008-alt-serializer-reserve
placements. Classify sites in the original code with empty compiler
slots. Exclude all consensus, staking, EVM and info-api functions from
the witness pool. Check the other callers against complete unwind
ranges, body hashes and their original relocation masks.

1. Byte-buffer reserve sites have immediate one in the ECX and R8D
   argument setup. Group peer functions by the direct target of these
   calls. Require the nearest lower and higher reserve peers to agree
   before assigning a candidate to a group. A coarse partition at
   0x2f00000 and 0x47d0000 mixed four distinct copies in its first band.
2. Within the selected group require at least two distinct callers and
   agreement across all peers for each role. Identify JSON key calls
   from the RSI key, EDX length and stack discriminant check. Identify
   the one-byte BufMut slice call from its argument and result context.
   Verify each callee's catalogue label and unwind extent.
3. Pair the 40-byte unreachable diagnostic with serde_json/src/ser.rs
   at line 664, column 42. For checked depth arithmetic the same reserve
   group can contain several Location copies. Require agreement between
   the nearest peers on either side separately for the paired cold blocks.
   Check the source path and coordinates 2022:9 and 2032:9. The source
   locations are observed. Group membership and operation names are
   inferences specific to this build.

Freeze all predictions before comparing the selected bodies. Write
signed PC-relative displacements into previously zero slots only.
linked-comparison.json keeps witness sites, remaining relocation masks
and raw differences. linked.bin contains the placed compiler bodies.
Each replacement retains its predecessor. The reserve replay now verifies
the predecessor identity and rejects attempts to overwrite this layer.

| Component | Existing FDEs | Compared bytes | Resolved fields | Additional equal bytes | Open fields |
|---|---:|---:|---:|---:|---:|
| Consensus | 93 | 56,231 | 443 | 1,675 | 503 |
| Staking | 24 | 11,958 | 75 | 280 | 162 |
| EVM | 18 | 13,766 | 144 | 511 | 176 |
| Total | 135 | 81,955 | 662 | 2,466 | 841 |

The three HyperEVM writers at 0x29a6350, 0x434b440 and 0x547fd60
each resolve eleven fields. Across the batch the removed masks cover
2,648 bytes. The remaining 841 fields still mask 3,364 bytes. No new
FDE or full raw-equal window is credited. No component gate changes.

## Offline replay from the repository root

```sh
python3 -B research/work-items/RE-008-alt-serializer-abi/replay.py
python3 -B -m unittest -v tests/test_alt_serializer_abi_115.py tests/test_alt_serializer_reserve_115.py
(cd research/work-items/RE-008-alt-serializer-abi && sha256sum -c MANIFEST.sha256)
```

All 662 field mutations and 135 opcode mutations must fail comparison.
Clearing the fields must restore each prior candidate. Additional tests
reject one-sided or conflicting witnesses, changed reserve arguments and
swapped panic locations. offline.log records the Cargo harness checks
(zero Rust tests) and offline Python replays. No captured program ran.
