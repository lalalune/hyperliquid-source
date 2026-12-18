# RE-008 #3926 · Which records feed the clocked consensus writers?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 596161afa0. The producers include the consensus latency collector.
The seven reconstructed functions belong to **foundation**, alongside the
[clocked event writer](../RE-008-node115-event-writer/README.md).
No producer, shared helper or additional consensus window is counted here.

## Observations

Each range below is one complete .text FDE in ELF VAs, end exclusive.
The call column identifies one incoming E8 instruction per range.
The last row is reached from the second writer. Counts are equal bytes
before placement, equal bytes outside relocations, and relocation fields.

| Range | Call | Payload bytes and discriminator | Row destination | Raw | Fixed | Fields |
| --- | --- | --- | --- | ---: | ---: | ---: |
| 0x4e3dfb0–0x4e3e226 | 0x5a71e10 | 32, latency map | 0x50e89d0 | 571 | 566 | 16 |
| 0x4e3e440–0x4e3e64a | 0x595f1f4 | 32, second time and peer | 0x50e4860 | 480 | 478 | 11 |
| 0x4e3e650–0x4e3e88d | 0x5a77eb9 | 88, Received rpc request | 0x50e55f0 | 531 | 529 | 11 |
| 0x4e3eed0–0x4e3f101 | 0x5a777dc | 80, Incoming tcp stream | 0x50e5ae0 | 519 | 517 | 11 |
| 0x4e3f320–0x4e3f544 | 0x4fafc80 | 64, Rpc store size stats | 0x50e3570 | 507 | 504 | 11 |
| 0x4e40220–0x4e40451 | 0x59f8b0e | 80, Peer timed out | 0x50e7170 | 519 | 517 | 11 |
| 0x50e4860–0x50e4c62 | 0x4e3e5a6 | JSON line for second writer | — | 951 | 942 | 21 |

The verifier decodes the producers from their FDE starts, checks direct calls
and resolves the RIP-relative labels and adjacent slice lengths. The size
record carries both `tx_hash_to_tx` and `block_hash_to_signed_block` with a
word after each slice. The two 80-byte wrappers have identical unplaced text.
Their separate callers, distinct FDEs, row symbols and placed destinations
disambiguate them. Substituting either sibling's row fails equality.

At 0x595f1c6 the caller supplies a result pointer to rsp+0x10. It then writes
16+4 bytes at rsp+0x1c and +0x2c. The writer receives the record in RDX.
The row calls 0x4fcd860 twice, passes the peer to the hex helper through
0x64e4d08 → 0x2eabb50, escapes via 0x50a3510 and appends LF before 0x14c37f0.
The escape body places all 552 bytes including ten operands. Both table
symbols from the rebuilt serde_json archive equal the target data at
0x946dcc (256 escape codes) and 0x946ecc (16 hex digits).

## Interpretation and controls

The model samples UTC once, uses naive UTC for rotation, moves the incoming
record into a timestamped tuple, writes it, optionally flushes and returns
the sample. See the [latency producer](../RE-008-node115-latency-ema-projection/collector-line/README.md).
The owned deque/tree model accounts for the extra normal drop at 0x5246190
or sized deallocation and distinct cleanup of the map and tuple on unwind.
Both cleanup functions (0x4e4ea10, 39 bytes and 0x4e4f740, 40 bytes) place
against the same tree and deallocation endpoints. Borrowing the other five
records instead yields five 516-byte wrappers while latency stays identical.
Payload names and concrete Rust types in fields.rs are hypotheses. In
particular, the four labelled writers alone constrain transfers and layouts
without uniquely identifying SocketAddr, query members or digest types.

Two builds reproduce the same complete Rust STT_FUNC sections, symbol links
and comparison records. 4,078/4,421 bytes agree raw, zero functions agree raw.
Only the 92 four-byte R_X86_64_PLT32 or GOTPCREL operands with addend −4
are excluded from the fixed comparison (4,053/4,053). For every field,
census.py checks instruction position, role and relocation then encodes
endpoint minus field VA minus four. All 4,421 bytes agree after placement.
Truncation, extension and one low-bit flip at every byte fail comparison.
The check covers relative GOT entries, the memcpy import and _Unwind_Resume
PLT binding. CIE comparison omits the personality displacement. FDE checks
compare range, augmentation size and CFI without trailing zero padding,
omitting record links, initial PC and LSDA pointer. LSDA bytes agree over
the compiled lengths. No whole unwind-section or vtable closure is inferred.

## Reproduce

From the repository root on x86-64 Linux with rustc 1.95.0 (LLVM 22.1.2),
GNU ar, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33, use the locked
offline dependencies and the checked-in vendor trees. Only compilation and
static comparisons run. Temporary files stay under work/.

```sh
p=research/work-items/RE-008-node115-clocked-consensus-records
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/fields.rs"
bash "$p/build.sh" >work/clocked-records.log
cmp "$p/offline.log" work/clocked-records.log
```

build.sh uses the [event row](../RE-008-node115-event-json-row/README.md)
shared decimal model, chrono 0.4.38, serde_json 1.0.154, itoa 1.0.11 and
jemalloc. It sets PIE, overflow checks, O3, ThinLTO, eight final codegen
units and inline threshold 225. The map and iterator adapt the MIT probe in
`RE-002-i3929-json-collect-seq-p10/harness/src/main.rs` with serialization
inlined. The build reuses the MIT RE-001 clocked hex formatter. The verifier
uses the event writer, event row and listener certificate comparison code.
`bodies.bin` is concatenated unplaced compiler output. `census.json` carries
hashes, extents, relocation operands and differing offsets. `offline.log`
retains producer bytes, call resolutions, CFI, LSDA and helper comparisons.

## Open comparisons

Helper lines give compiled and target lengths, then fixed mismatches when
lengths agree. Five row bodies remain unequal at 0x50e89d0 (819/803),
0x50e55f0 (1267/1249), 0x50e5ae0 (1257/1243), 0x50e3570 (983/1129) and
0x50e7170 (1255/1237). The tree drop differs at 14 fixed bytes of 845.
Liner drop, file access, timestamp formatting, flush and error paths
remain open as callees. Slot resolution alone cannot validate their bodies.
No execution, complete caller census, whole-ELF identity or gate change.
Next, can the two extra vector reloads in the request and timeout rows
be eliminated by the serializer's borrowing and inlining choices?
