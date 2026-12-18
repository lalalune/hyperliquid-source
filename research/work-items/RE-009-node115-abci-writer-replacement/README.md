# RE-009 #3923 · Which stream does the ABCI event loop release?

Linux x86-64 node #115, original ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 161555ec2064360c29b6227736f9cbda0584bade plus the sibling
[pending receipts](../RE-009-node115-abci-pending-receipts/) packet.
ABCI is the caller. The implementation allocation is foundation, like
[the 132-byte stream release](../RE-001-node115-foundation-stream-release/).
Static analysis only. No gate change.

## Observations

The FDE at 0x2d23610 ends at 0x2d2561c. [compiled.json](compiled.json)
retains its digest, operand bytes and disassembly for the loop. At 0x2d24952
the base in r13 supplies three addresses. Bucket selection takes +0x280,
the writer is +0x2c8 and the timestamp is +0x31c. Each input advances 104
bytes. The call through 0x64e0f80 reaches 0x1546570. Both the result at
rsp+0x158 and the current writer use the 2^63 sentinel.

* When the writer is absent, even a supplied path skips publication. A
  nonzero path capacity other than the sentinel reaches sized deallocation.
* With a writer and no path, the loop goes directly to 0x2d24af0. With
  both present, the call via 0x64e0020 prepares an 80-byte value at rsp+0x30
  before 0x2d24a98 releases the old writer. Five 16-byte transfers replace
  it, starting at offset 64. The loop then stores the date and hour fields
  at +0x318 and +0x328..329.
* The normal return from 0x25f4be0 precedes the 12-byte timestamp store.
  Extra flushing requires nonzero +0x32a, a nonzero byte through 0x64e0f88
  and a present writer after the call. The three calls again reach
  0x14c3950, 0x1533e80 and, on error, 0x14c4d00.

The [base layout](../../../src/node115-base/src/daily_liner.rs) explains
these offsets relative to +0x280. The release itself obtains a lazy writer
even for a previously unused path, flushes it and drops any error. It tests
the optional buffer at +24, calls 0x2337a10 on a present file, releases the
allocation, closes the descriptor at +52, then frees the path. The landing
pad at 0x2df69e7 calls 0x2dd9980 on +24. The other at 0x2df69c5 releases
the allocation and closes directly. Both join the path cleanup before resume.

## Implementation and comparison

The [probe](release.rs) takes addresses only. It builds the actual MIT
RecordWriter, Liner and FlushGate modules together, with build_mode from
node115-base, the pinned allocator from the stream action harness and
Rust 1.95.0 sysroot (MIT OR Apache-2.0). Two independent rustc object
builds agree. The compared sections span whole STT_FUNC symbols and
complete .eh_frame FDEs. CFI instructions agree after removing trailing
zero padding. Both LSDA payloads agree. CIE and whole ELF identity remain open.

| FDE range, end exclusive | Raw | Outside RELA | Fields | LSDA |
| --- | ---: | ---: | ---: | ---: |
| 0x2df6940..0x2df6a15 | 161/213 | 161/161 | 13 | 32 B |
| 0x2dd9980..0x2dd99e7 | 79/103 | 79/79 | 6 | 12 B |

Zero raw-equal bodies, two relocation-qualified. Only four-byte PLT32 and
GOTPCREL fields with addend −4 differ. Substituting observed #115 destinations
checks every byte and does not predict link layout. The verifier checks
symbol fragments, repeated destinations, the direct unwind edge to the
second symbol, RELATIVE slots, GLOB_DAT imports and the resume PLT entry.
Of 143 equal-length releases, five fit the masked instructions and one has
all listed destinations. Of 164 equal-length cleanup candidates, 29 fit and
eight share destinations. Both remain in their existing registrations. Zero new windows.

The [earlier placement](../RE-001-node115-alt-line-writer-placements/)
left +61 open. Its original compiler bytes agree with this independent
build. Both new object calls name the same BufWriter drop symbol. Using
the earlier nearest-copy choice at +175, follow the cleanup's +23 PLT32
to predict 0x2337a10 for +61 before comparing the normal call. That
completes 213/213 placed bytes. Substituting the other 482-byte drop at
0x41d42a0 fails. This is conditional on the earlier locality heuristic,
and the destination was known during analysis. No registry rewrites.

The 482-byte buffer destructor is rechecked separately from the retained
[wave 5 build](../RE-002-node115-rust-vendor-wave5-census/), with 414
raw-equal bytes and 17 placements. Its two register calls use write and
__errno_location, errno 4 retries, and two cleanup calls reach 0x2308f50.
The verifier checks the WriteZero text and Locations bufwriter.rs:211:29
and slice/index.rs:1020:51. Wave 5 lacks individual relocation symbol names
here. These are target-side bindings. No additional credit for the vendor
body, its callees, or other releases.

## Reproduce

From the root with cached locked dependencies, Linux x86-64, Python 3.12,
Capstone and compiler versions in compiled.json. Builds stay under work/.
Only reconstructed tests run, using synthetic files.

```sh
p=research/work-items/RE-009-node115-abci-writer-replacement
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --target artifacts/node/115/hl-node >work/replay16.log
cmp "$p/offline.log" work/replay16.log
cargo +1.95.0 test --locked --offline --manifest-path src/node115-base/Cargo.toml --test daily_liner --test record_writer --test liner_rotation --target-dir work/base16 -j4
```

[Offline output](offline.log) includes the negative profile. Raising the
ThinLTO import limit from 8 to 10 changes the extents to 132 and 125.
Opcode and relocation mutations fail. The loop check follows decoded
branches under 96 combinations of supplied conditions including zero
capacity versus absent, both flags, post-call presence and flush error.
Seven branch, call and copy mutations fail. This checks normal-return paths
with abstract predicates. It does not establish reachability of every
combination, the original build flags, or full parent equivalence.
The [framer trace](../RE-008-framer-writer-names-115/) identifies
0x28b5950 downstream of 0x25f4be0. A joint callee build remains open.
Next, compile that serializer for the 40-byte row assembled from offsets
72, 88 and 0.
