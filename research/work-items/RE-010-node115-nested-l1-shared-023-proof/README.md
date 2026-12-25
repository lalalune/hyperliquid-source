# RE-010 #3914 · Second-token input to the #115 permutation

Worker nested-l1-shared-023, l1-shared. Linux x86-64, linked ELF VAs,
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2d65fbbc2e27abef5b81df19bac953bd982b7eb6`. Packet-only MIT probe.

## Observations

The [derivation](../RE-005-node115-token-id-derivation/README.md) starts its
caller analysis at 0x3c48ec1. The [name scan](../RE-010-node115-part-l1-shared-05-proof/README.md)
covers the subsequent duplicate check. This packet works backwards from
that join to the count-one edge and forwards to the actual permutation input.

* In 0x3c48b40, 0x3c48c4c loads RSI from state+0x28. Nonzero selects
  unsigned byte comparisons at stack +0x28 and +0x29. The first must be
  at most 5 and the second at least the first plus 5. The addition cannot
  wrap on that path. Two failure literals appear in offline.log.
* Stack +0x18/+0x20 supply pointer and length. For RSI=1 the earlier
  HYPE test cannot match PURR. At 0x3c48cf0 length must equal four and
  0x3c48cf6 compares the pointed dword with 0x52525550 (little-endian
  PURR). Mismatch reaches 0x3c48d02 with “unexpected second token”.
  Equality at 0x3c48cfc jumps to 0x3c48ec1. No intervening call separates
  the count load and reload. With byte +0x358 nonzero, the scan is skipped,
  1 passes the index bound and the pair at stack +0x60 holds a pointer
  to stack +0x10 followed by that same 1. 0x3c48f91 calls 0x38d2ce0.
* The pair writer calls 0x3c453f0 then 0x41d2670. Using the established
  named MessagePack field mapping, the two possible widths are 38 and
  39 bytes. Only weiDecimals crosses 127. For the fresh 136-byte rate,
  the short update takes 0x5cdac1e, one 32-byte vector iteration, one
  dword at 0x5cdac80 and two or three scalar bytes at 0x5cdaca0.
  Neither update permutation site is taken. The delimiter goes into
  lane 4 at shift 48 or 56, the final bit into lane 16 at shift 63.
  Finalization calls through 0x64ecb70 at 0x5cdae14 with RDI=RSP+8.
  The 32-byte request bypasses the extra squeeze loop.

## Interpretation and limits

This specializes the second-token path conditional on reaching 0x3c48c4c,
stable state, scan bypass and successful serialization. It does not establish
which states exist on chain, earlier admission, insertion or global uniqueness.
The decimal domain is local. Error precedence outside the selected path is open.
The verifier decodes seven full FDEs using the two target CIE layouts,
checks internal direct branch destinations and follows selected static edges
with calls assumed to return. Branch choices are supplied from the analysis.
No emulation, execution of target code, byte normalization or new FDE credit.

The dependency-free child manifest points to node115-sponge-permutation/lib.rs.
Its integration test includes shared tests. Production src/node115-token-id
uses the child as permutation in src/keccak.rs. The packet probe constructs
the restricted message and lanes independently and calls that same compiled
child directly. Agreement with the parent checks framing, padding and extraction.
Both paths share the primitive, so this cannot independently validate its rounds.
No new registry candidate. The linked functions remain prior work.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base with packet sources.
The child integration test passed. Replay compares all 65,536 byte pairs against
the decoded bounds, checks 1,491 passing rows and rejects two in-memory instruction
corruptions. An initial verifier run misindexed the zR CIE encoding byte.
The corrected check reads +16 for zR and +24 for zPLR.

Proof of change: 723 short and 768 extended rows, one permutation each.
Run from the repository root with Capstone 5.0.7 and pyelftools installed.

Runtime logs: [offline.log](offline.log) records linked slots, negative results,
boundary IDs and the digest of all passing Rust rows. No live data.

```sh
P=research/work-items/RE-010-node115-nested-l1-shared-023-proof
make doctor
make verify
cargo +1.95.0 test --locked --offline -j2 --manifest-path src/node115-token-id/permutation-adapter/Cargo.toml --target-dir work/023tests
bash "$P/replay.sh" >work/023replay
cmp work/023replay "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
