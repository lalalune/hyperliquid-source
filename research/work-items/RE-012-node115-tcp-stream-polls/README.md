# RE-012 TCP stream polling, framing and counters

- Component ID: `transport`, Linux x86-64 node #115.
- Target SHA-256: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source baseline: `043140db1f03cf49f10d462436a5f385ad28abb3` plus the working tree identified in [validation.txt](validation.txt).
- Bounded question: Which direction does the future at `0x5ab3a50` transfer, what does it charge, and how are the streams, frame boundaries and error paths connected?
- Owned implementation: `src/net-utils/{Cargo.toml,Cargo.lock,src/tcp.rs,src/tcp/asynchronous.rs,src/tcp/asynchronous/reporting.rs,tests/tcp_polls.rs}`. This packet supplies build roots and evidence for the byte registry. Other work on gossip and client RPCs is outside the comparison.

The later [registry comparison](../RE-012-node115-registry-keys/README.md)
reconstructs both getter bodies in reporting builds. The original
`async-tcp` probes here retain their original negative results. In two
fresh builds after the key change, the two getters and Tokio PollEvented
drop had different compiled bodies. [registry-build.json](registry-build.json)
stores the three complete replacements. The replay accepts only the full
original set or this pinned variation. The other 44 bodies, all 35
qualified comparisons and the binding checks are unchanged.

## Reproduce

From the repository root on Linux x86-64 with the locked Cargo packages available offline, run the commands below. The test suite uses local loopback and in-memory I/O. The five packet binaries are built only. No captured program is run. Tool versions, exact invocations, file hashes, warnings and actual output are in [validation.txt](validation.txt).

```sh
P=research/work-items/RE-012-node115-tcp-stream-polls
(cd "$P" && sha256sum -c MANIFEST.sha256)
for dir in work/transport115/clean work/transport115/clean2; do
    CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 build --manifest-path "$P/Cargo.toml" --offline --locked --release --bins -j 8
    python3 -B "$P/verify.py" "$dir"
done
export CARGO_TARGET_DIR=work/transport115/target
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp --release
cargo +1.95.0 check --offline --locked --manifest-path src/node-runtime/Cargo.toml
```

Rust 1.95.0, LLVM 22.1.2, Cargo release defaults plus ThinLTO, unwind and overflow checks. The packet selects tikv-jemallocator 0.6.0 to test the observed `_rjem_malloc` and `_rjem_sdallocx` edges. The library feature pins Tokio 1.52.3, parking_lot 0.12.3 and anyhow 1.0.86. These are reproducible candidates. The builds do not establish original version or workspace identity. Mio stores an additional selector ID with debug assertions enabled. The layout assertions apply to release on the target platform. The default feature set retains synchronous I/O.

Rebuilding after the rate-accounting changes first failed at 0x477aa10.
At offsets 23 and 58 LLVM generated an address calculation in place of
the load into the first argument of the io::Error destructor. The original
comparison records are unchanged. The packet now pins 32 codegen units
for net-utils alone. The 1, 4, 8 and 12 unit controls and two successful
full replays are retained in the log. This is a property of the comparison
build. The node's actual compilation partition remains unknown.

## Evidence

**Observations.** Coordinates are ELF virtual addresses. [records.json](records.json) has 37 selected calls with containing FDEs, 33 instruction spans, raw differences and all 175 aligned text relocation operands. Direct E8 and RIP-relative FF15 sites are decoded from the authenticated image. Address ranges below are half open. For example, inspect the inner future with `objdump -d -Mintel --start-address=0x5ab3a50 --stop-address=0x5ab3b81 artifacts/node/115/hl-node`.

* The [earlier shell](../transport-poll-shells-115/README.md) inferred write-all. The subsequent caller at `0x5ab4a42` consumes the destination as a big-endian length at `0x5ab4a56..0x5ab4a60` and reads its fifth byte. The future's first poll loads stream +0x60 and adds the **requested** length at `0x5ab3a80`. Its call at `0x5ab3ac4` reaches `0x5cdfa50`, corresponding to the rebuilt Tokio PollEvented read. The no-progress arm uses the nine bytes `early eof` at `0x94d48e`. Panic locations include `tcp_stream.rs` line 45 column 80 and `read_buf.rs` line 182 column 9. The cursor survives state 3 without another increment.
* `0x2b780d0` initializes a five-byte buffer. Outer and inner jump tables are at `0x604bf0` and `0x604c00`. On success `0x2b78225` loads the length and raw marker. The timeout specialization at `0x2b698f0` also calls the read helper, with a delay edge via `0x64e1358`. Its callers include `0x2b7971a` and `0x2cafc09`.
* On the selected read path `0x2b78941` can bypass the 40-second header timer. `0x2b7903f` accepts equality, `0x2b791c6` tests exactly 1, `0x2b799fc` caps a payload span at 4,000,000 and `0x2b79a72` selects 20 seconds. `0x2b79abd` loads the same ceiling for the decompressor at `0x477f8c0`. The success path passes stream +0x20, decoded length and compressed body length to `0x47855c0`.
* `0x5ab6d0e..0x5ab6d38` selects compression starting at 1,025 bytes except for context ports 3998 and 3999. `0x5ab5e77` includes the four-byte LZ4 size prefix. `0x5ab5f63` uses stream +0x40 before the outer header. `0x5ab603b..0x5ab605d` builds chunks over the combined frame. `0x5ab6792` selects +0x78 and charges the requested chunk before `0x5ab67ec` calls `0x5cdfc90`. The default at `0x5ab6a72` is 20 seconds. The 60-second value at `0x2b7a193` belongs to a specific caller.
* Constructor `0x4784d00` calls each lookup twice with directions 0 and 1. The key packs IPv4, port shifted 32 bits and direction shifted 48. The output contains the socket at +0, two compression handles at +0x20/+0x40, two traffic handles at +0x60/+0x78 and the port at +0x90. See the [constructor routes](../RE-012-tcp-context-port-115/ROUTE-MAP.md) for the accepted bind port versus dialled destination. The peer lookup at `0x4784e20` calls `0x5c8b7a0` whose call at `0x5c8b7ee` resolves to the dynamic import `getpeername`.
* `0x4781cae` calls the collection iterator at `0x477d440`. Its two sampling edges reach `0x47812c0`. The timestamp is replaced under the lock. The previous byte count is then replaced and the delta saturates at zero (`0x47813ab..0x47813b8`). Division by elapsed seconds precedes division by 1,000,000. No special clamp for zero elapsed time was observed.

* The lazy slots at `0x64fdc60` and `0x64fdcb0` point to `0x4780990` and `0x47833c0`. They construct `tcp_traffic` and `tcp_lz4_stats` objects, respectively. Each allocates 0x150 bytes and calls `0x15d6730` with a task name and a vtable. The `traffic_logger` vtable at `0x6497428` points to poll `0x4781880`, the `lz4_stats` vtable at `0x6497698` to `0x4784e90`. The separate map slots at `0x64fdc20` and `0x64fdcc0` point to `0x4780920` and `0x47834c0`. Both 97-byte bodies match one folded mutex default instantiation. They use the same all-ones 16-byte empty control group. Each VA counts once as dependency code.
* The 30-second traffic task releases the map lock before ordering its samples. For 2 through 20 rows `0x4781deb` calls `0x4768f00`. The sign-bit transform at `0x4768fd8..0x4768ff9` and unsigned below comparison move higher rates first. At 21 rows it switches to `0x476c990`. Stable sorting with the same key on the large path is inferred.
* On the 300-second task the accumulator pointers at `0x47852ce..0x47852ec` select raw bytes, encoded bytes and block count. First-row search at `0x4782260` and the remaining loop at `0x477dacf` independently exchange all three values with zero, then saturate the three sums before skipping rows with zero raw bytes. `0x47823c7..0x47823e2` returns key, raw bytes, blocks and encoded/raw. The nonempty vector goes to `0x476f4a0`. If aggregate raw bytes are nonzero, `0x4785397` divides aggregate encoded by aggregate raw and `0x47853bd` passes the summary to `0x476f710`. The separate branch following per-block accounting tests a random word modulo 50 for zero (`0x47855f2`, `0x1562273..0x1562296`). This branch does not gate the three increments.

### Timing samples

The [timing replay](timing.json) follows both codec paths separately. Read clock calls at `0x2b79ab2` and `0x2b79b99` bracket decoding. Write calls at `0x5ab5c4a` and `0x5ab5ebe` bracket compression. Both subtract via `0x5c84210`, divide nanoseconds by 1e9, add seconds and pass the result in XMM0. `0x47855cf` saves it. On the sampled path `0x47858be` restores it for `0x1547530` with a count of one and the location `lz4_stats.rs` line 68.

This third registry at `0x64fdc70` has 0x268-byte entries. The two comparisons at `0x47856b0` and `0x47856ba` key it by direction and port. On a miss the format template at `0x44f828` uses `tcp_lz4/`, the direction, an underscore and the port. The 16-bit selector checks `(port - 4002) & 0xfffd == 0` at `0x478576f`. Exhausting all 65,536 inputs yields 0.05 for 4002 and 4004 only, 0.001 otherwise. Mutating the displacement and mask independently rejects the selection. Constructor `0x1548bb0` receives that parameter and initializes a 0x260-byte value. The caller sets a byte at +0x25c to one, a tag at +0 to one and +8 to 0.5. The method tests +0x25c at `0x15475b1` and multiplies the count by 50 on the selected path. The 0.5 field's downstream interpretation remains open. The historical Rust constant name alone cannot establish a compression-ratio warning.

**Inferences.** The Rust names, generic stream abstraction, relaxed atomic ordering and use of a flush future at the end of a chunk are reconstruction choices. A Tokio TCP flush is immediately ready. The bytes do not distinguish all source-level atomic orderings or prove an arbitrary writer's flush policy. The opt-in stream charges attempted I/O, including cancellation and EOF. Its counters use shared handles. Existing synchronous instrumentation still measures completed frames. The sync listener carries the requested bind port, including zero as an extrapolation from the traced 3999 route.

## Implementation and comparison

The five build roots take function addresses or poll the real `net-utils` future once through a generic adapter. The replay selects complete ELF STT_FUNC sections by name and follows compiler RELA records. Each target uses the matching exact start and extent from .eh_frame. [rebuilt.hex](rebuilt.hex) contains unpatched compiler bytes in record order, one body per line. Offsets refer to decoded bytes. Two independent target directories reproduced identical records and excerpts. Private LLVM and Rust disambiguators and local section prefixes are stripped from labels only. An intermediate build with reporting in the parent module changed anyhow drop code at `0x477aa10`. The separate reporting module preserves the compared drop body.

| First-party path | VA | Raw equal / size | Outside relocation fields |
| --- | --- | ---: | --- |
| Read exact | 0x5ab3a50 | 260 / 305 | equal |
| Read header | 0x2b780d0 | 437 / 517 | equal |
| Construct stream | 0x4784d00 | 243 / 279 | equal |
| Peer address | 0x4784e20 | 94 / 110 | equal |
| Sample traffic | 0x47812c0 | 346 / 390 | equal |

First-party total 1,380/1,601 raw bytes, 1,365/1,365 outside relocation fields. The other 30 aligned functions are dependencies, including the outer Tokio timeout, standard collection and drop glue, and anyhow conversions and methods. Across all 35 aligned windows 3,869/4,552 bytes agree raw. The three raw-equal functions are dependency methods. All 3,837 bytes outside 715 relocation or relaxation bytes agree. Masks cover only PC32, PLT32, GOTPCREL and five checked GOTTPOFF initial-exec to local-exec relaxations. The verifier compares four four-entry switch tables, constants including the downcast type ID, and six 88-byte trait objects before relocation. It resolves the three six-slot anyhow tables separately. Method identity beyond the listed comparisons, absolute placement, panic location data, TLS layout and unwind tables remain open.

Tests cover repeated suspension, EOF, cancellation, requested spans, short decoded output, unknown markers, limit equality and rejection, truncated bodies, stalled writes, counter wrap, listener context, reset on sampling, saturating totals and stable order on both sides of 21 rows. The base revision's synchronous writer requests 4,000,001 bytes in a single call on the regression fixture. The revised writer requests 4,000,000 then 1. The same test file ran against an archive of the base `src/net-utils` with local path dependencies. The first build with unconditional layout checks failed under debug Mio. Both debug and release now pass. The replay mutates LOCK, a masked call displacement and a switch entry. The call mutation survives normalization but changes the decoded callee.

## Results and limitations

Twelve full-extent mismatches have no alignment or byte credit. Target/rebuilt sizes are 1,058/1,111 and 1,021/1,105 for the traffic and compression getters, 576/565 and 247/229 for Tokio read and delay, 571/312 and 145/144 for socket internals, 170/95, 141/66, 101/95 and 72/66 for error cleanup, 780/1,039 for LZ4 collection and 265/200 for the small traffic sort. Four overlap earlier dependency comparisons at `0x5cdfa50`, `0x5ce94c0`, `0x2a01b00` and `0x2a01e50`. Their older results remain in the catalogue. This build retains all four negatives locally.

No gate requested. The 62 FDEs in the [location inventory](../RE-012-node115-transport-net-utils-closure/README.md) identify references to source locations. They do not bound the whole component. The sender and outer receiver, lazy initialization, background tasks, logging, other protocols, dependencies, data and linked identity are unfinished. The report entry points are caller driven. They install no background executor, random sampling or external logging. Next question: which consumers read the optional +8 field in the timing record, and how do they react to a sample exceeding its value?
