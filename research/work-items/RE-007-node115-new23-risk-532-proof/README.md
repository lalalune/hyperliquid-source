# RE-007 #3916 — Which deficit scan state is live on unwind?

Risk, worker new23-risk-532. Linux x86-64 #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference 7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db plus this change.
Only the integration test in `src/node115-risk-deficit-scan/tests/scan.rs`
and this packet are new. No captured execution.

## Reproduce

From the repository root with the offline vendored tree, rustc 1.95.0,
Python with Capstone 5.0.7 and pyelftools 0.32, run

```sh
p=research/work-items/RE-007-node115-new23-risk-532-proof
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/replay532.log && cmp "$p/offline.log" work/replay532.log
```

The verifier sets CARGO_TARGET_DIR to work/build532 and RUSTFLAGS to
`-C save-temps -C symbol-mangling-version=v0` for both commands.

```sh
cargo +1.95.0 build -j2 --locked --offline --release --manifest-path src/node115-risk-deficit-scan/Cargo.toml
cargo +1.95.0 test -j2 --locked --offline --release --manifest-path src/node115-risk-deficit-scan/Cargo.toml --test scan
```

## Evidence

The seed catalogue has no address entries. The authenticated .eh_frame_hdr
lookup and FDE PC/range agree with work/index/node-115-fde.tsv.
The existing risk-deficit-scan packet covers rayon code under vendored-crates.
Its records.json says 14 recon CGUs in the profile field. The actual manifest
uses 13, 256 for dependencies, ThinLTO and checked overflow. That configuration
reproduces the registered code comparison. The separate part-risk-54 packet
covers normal collection. Here the new question is the unwind contract.

| #115 VA | object versus target | placement result |
|---|---|---|
| 0x2d37b8 | unique fold .gcc_except_table section | 36/36 raw |
| 0x12254ec | fold FDE, 12 differing offsets and 4 excess object padding bytes | 84/84 |
| 0xe6d154 | bridge FDE, 7 differing offsets | 80/80 |
| 0x103d604 | shared zPLR CIE, 4 differing offsets | 32/32 |
| 0xca6ed8 | shared zR CIE | 24/24 raw |

Coordinator candidates are the LSDA and two FDEs, **200 bytes** in total
if eligible. Shared CIEs are checks only. Placement uses FDE addresses from
the independent header index, CIEs from rank peers 0x3914de0 and 0x3ebe180,
and the unique RELATIVE slot for the registered rust_eh_personality
0x5cad7b0. The object has a DW.ref absolute relocation to that symbol.
The fold LSDA is located by searching for its complete compiler output.
Recompute CIE distance, initial PC and LSDA/personality PC32 fields at
these addresses. Round trailing DW_CFA_nop padding to a four-byte record
boundary and recompute length. Compare all placed bytes without masks.
The bridge has no LSDA. No instruction bytes are rewritten.

0x3ebf349 calls the fold. The full 595-byte fold and 714-byte bridge
still differ in 31 and 36 bytes respectively, all inside the 8 and 9
four-byte ELF fields logged with object hex, type (2 PC32, 4 PLT32,
9 GOTPCREL), symbol, addend and observed destination. No new text credit.
The verifier checks local jump boundaries and all eight fold calls,
resolving indirect slots via .rela.dyn. The growth slot 0x64e8c98
resolves to registered 48-byte row growth 0x43bc3d0.

The four half-open call-site ranges in offline.log are relative to
0x3914420. The last byte of each relevant call selects its entry.

* 0x3914520 calls the 880-byte margin function 0x3beb390. Its pad
  0x391465b passes rsp+0x90 to 0x38eeba0 and resumes unwinding.
* Growth at 0x391456e selects 0x391462c. Zero r15 skips deallocation.
  Otherwise shift by four and multiply by three give 48 times capacity
  for sdallocx on the pointer saved at rsp+0x48. The path passes
  rsp+0x50 to 0x36d2c20 and jumps to the same resume site.
* The drop at 0x391464e has action 1 with pad 0x3914655 calling
  panic_in_cleanup via 0x64df4c0. The other drop at 0x3914666 falls
  in the final no-pad range. Substituting the valid growth pad for
  the margin pad in a copy of the LSDA fails the edge check.

The inferred ownership difference is that the growth path already owns
a pending deficit vector. The margin call has no returned vector yet.
The drop symbols are ListVecFolder instances. The duplicate address
assignment remains observed, not independently predicted.

## Validation and limits

The integration test runs main.rs's actual deficits_all with indexmap
2.7.1 and rayon 1.10.0 / rayon-core 1.12.1, using the state crate's
path-included margin model and tikv-jemallocator 0.6.0. It checks 34
prefixes per worker count (1 and 2), balances -1, 0 and +1 with empty
positions, reversed keys, row ordering, user propagation and values.
It does not force a panic or assert a particular work stealing schedule.
The padded Account and local deficits wrapper remain stand-ins. No claim
of caller closure above the bridge, full margin semantics, whole-ELF
identity or gate progress. A next question is whether the separate large
caller 0x4473d10 has the same ownership transition at its margin call.

On the reference revision make doctor passed. make verify stopped at
verify_packets.py on the unrelated ../../../src/exchange/src/perp_trade_limits.rs
digest. Earlier, 8833ec0d4c failed on frame-stream and a retry timed out.
A preliminary inline test changed the pinned main.rs digest. Restoring it
and using an integration test preserved the old evidence. The first test
build timed out and the first integration log parser expected a unit-test
prefix. Both were rerun successfully after correcting the invocation/parser.
