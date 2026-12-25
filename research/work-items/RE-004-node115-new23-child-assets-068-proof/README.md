# RE-004 #3908 TokenGenesis map binding on node #115

Worker new23-child-assets-068, assets. Tested on Linux x86-64 at
`7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db` against `artifacts/node/115/hl-node`
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Result for the coordinator

Candidate for a caller binding on foundation's registered
`node115-l1seq-2216e70`, PLT32 +0x50c (call 0x221737b) to assets
`node115-assets-tokgen-2759150`. The binding is specific to the buffered
sequence arm of the token_to_genesis field. Crediting this writer as the
ordinary per-row call would be incorrect. No new body bytes or gate claimed.

## Observations

* ABCI's large-structs wave 5 body at 0x22e6790 loads a 16-byte slice
  at 0x454320 for write_str when the flag at +11 equals one. The named
  success and unnamed paths meet at 0x22e6a06 with the field at +0x4f0.
  The map wrapper at 0x2d56030 supplies the stack iterator to 0x2216e70.
  Each of wrapper, collector and child has just one direct E8 candidate
  in .text, confirmed at a decoded instruction boundary.
* The deque path advances 96 bytes, placing the value at row +8.
  Tree next 0x2385d50 independently returns key and value addresses
  base + 8 + 8i and base + 96 + 88i. Both paths converge with RBX
  pointing to the key and R12 to the value. This agrees with the other
  family in RE-009-abci-map-value-writers (0x5aefeb0), whose addresses
  differ from this chain.
* At 0x2216ed0 the collector shifts a copy of the count right by 32.
  Only moves intervene before JNE. With zero high bits the successful
  length write leaves the high-bit sentinel in the buffer capacity slot.
  With nonzero high bits the allocation path sets capacity 128.
  The comparison at 0x221709f selects the first row's writer.
  The direct path passes R12 to 0x2758bb0. The buffered path uses
  0x2296160 for the key (a qword load feeding write_uint), checks the
  result, then passes R12 in RSI and the serializer in RDX to 0x2759150.
  This includes the tuple marker 0x92 on the non-forced path with space.
  The CFG test excludes returning to the next row's dispatch.
* RE-002-i3929-l1map-rmp-sequences left five four-byte PLT32 fields
  unresolved in its partially placed 2,120-byte collector. All 15
  differing bytes are in those fields. The child field alone accounts
  for three. offline.log shows prior and target little-endian bytes
  beside each decoded destination. No operands are transplanted.
* The child package token_genesis_ser_bin installs tikv-jemallocator
  0.6.0 and reaches the local token_genesis_ser via exercise_all,
  tokgen::exercise and ser_owned. The earlier RE-004-i3916-assets-token-genesis-ser-mod
  rustc 1.95.0 object extract (bodies.bin and records.json) supplies
  the independent identity check. Of 17 indexed FDEs of size 1,083,
  only this one agrees over all 1,039 bytes outside its 11 ELF fields.
  The twin at 0x3bfdb40 still differs at four unmasked bytes.
  The two map and set symbols and value offsets correspond to
  user_balances, existing_token_balances and blacklist_users at
  deque row offsets 8, 40 and 72 respectively.

## Interpretation and limits

The size split follows vendored rmp-serde 1.3.0 encode.rs collect_seq
(lines 760 onward). For a nonempty exact-length iterator on successful
setup, 0xffffffff still takes the direct route, 0x100000000 takes
the buffered route. This is static control flow. No evidence establishes
that such a large map occurs, finishes serialization or is accepted.
SpotGenesis is the existing direct writer label. The shared row layout
does not prove a distinct domain type. No indirect caller census,
linked equivalence, fresh compilation, runtime or production attribution
of the child harness or allocator. The verifier checks selected operand
flows, CFG connectivity and complete registered body hashes. It uses
the index for enumeration and checks actual PC-relative .eh_frame
entries for the selected extents.

## Changes and replay

Only this README, verify.py, its offline.log and MANIFEST.sha256 are added.
From repository root with the node FDE index present, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32, run

```sh
set -eo pipefail
p=research/work-items/RE-004-node115-new23-child-assets-068-proof
python3 "$p/verify.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The negative control flips one bit in the buffered call displacement
in a private copy after digest validation. The direct destination check
must reject it even though the old relocation mask would ignore it.

Baseline checks via Boat shell, with logs under ignored work/ (compact excerpts)

```text
make doctor -> 0
make verify -> 2 on 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db
Verified 39 imported files and all pinned source repositories.
verify_packets: Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs
```

An initial verify timed out during packet checks. Before the checkout
refreshed, ad6844e07f14ab6dfd197ca8284240c0fc5a440e also failed
verify_packets with a digest mismatch on src/evm-rpc/src/handlers.rs.
Neither path is edited here.

## Rechecking the compact catalogue

The compact coverage file omits `raw_difference_offsets`. The original
vector is from `research/catalogue/byte-coverage.json` at the tested base
above, Git blob `4c7bcc7e5942dd567cef0df50bffb7dcf3c51af8`.
The verifier checks the current raw equality count and also checks the
catalogue vector whenever the field is present.

The verifier compares the original 2120 bytes of `placed.bin` at offset
11970 in `RE-002-i3929-l1map-rmp-sequences` against the pinned ELF. It
checks the section SHA-256 and all 15 original unequal offsets, including
the three bytes at +0x50c through +0x50e. The buffered-call corruption
control still changes a byte inside the earlier mask.

The replay on macOS arm64 with Python 3.12.14, Capstone 5.0.7 and
pyelftools 0.33 reproduced `offline.log` byte for byte. The original
verifier failed on the same catalogue with `KeyError: 'raw_difference_offsets'`.
