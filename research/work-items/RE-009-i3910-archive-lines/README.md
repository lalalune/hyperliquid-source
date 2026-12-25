# RE-009 · Four auxiliary lines on the archive write path

Storage identity, #3910. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `812a59632269232567982c2a0b0e8c8db74c7ee4`. ELF VAs below.
Only static reads of the captured image. The programs run on synthetic inputs.

## Which line is written by each table?

The [archive forwarder](../RE-009-i3910-archive-forward/) passes a height
and a block to the storage paths. Its daily line precedes the table calls.
Each of the three storage functions also has a rolling writer. The
[original tuple study](../RE-012-node115-tuple-line-writers/) substituted
other payloads. The [shared placements](../RE-001-node115-alt-line-writer-placements/)
consequently retained some open record-specific calls.

| Call in producer | Rolling writer | Line writer | Compact output |
| --- | --- | --- | --- |
| 0x5b578b9 | 0x4e39e40 | 0x50e39e0 | `[time,block]` |
| 0x57c4d58 | 0x4e3c1e0 | 0x50dfa20 | `[block_hash,null,height]` |
| 0x57c5466 | 0x4e3ab60 | 0x50e32a0 | `[tx_hash,null,{"blockNumber":height,"index":i}]` |
| 0x5828bc2 | 0x4e3a980 | 0x50e4c70 | `[null,height,block]` |

[sites.py](sites.py) verifies 14 direct calls, including a second caller
of the daily path at 0x51fc59b. In the forwarder at 0x5b57860 the
number comes from +0x220. The store at +0xf8 receives a block hash and a
reference to that number. The first store receives each transaction
hash with a reference to two words. Its loop increments the index by one
and advances 336 bytes per entry. The store at +0x1f0 gets the block.
Each table reaches the expected MessagePack encoder at two other sites.
This identifies the log associated with each operation independently of
the typed output. These logs and the database records have different
formats. See the [lookup writer](../RE-009-i3910-archive-lookup-writer/)
and [block encoder](../RE-011-evm-archive-rmp-5af60d0/).

The original registry rows stay intact. This packet supplies additional
call evidence with no new coverage claim.

## Identity checks

[lines.rs](lines.rs) compiles both a direct and a rolling call per type.
The two must reach the same local `put` symbol. The [verifier](verify_arc.py)
follows ELF relocations, checks linked definitions and compares reference
placements, literals, imports, CPU dispatch slots, frames and exception
ranges. The frame comparison permits trailing CFI padding. Addresses in
[roles.py](roles.py) were seen during investigation. These are consistency
checks on the same release.

* Of 41 FDEs spanning 578 bytes, two fit the daily function outside the
  actual compiler fields. The numbered path has one matching body in
  45 candidates. It selects the same block serializer at 0x5af62f0.
  Only the daily candidate also calling that serializer qualifies.
* Both hash index writers have unique matches. Among five candidates for
  the bare key formatter, both indices reach 0x4e2d7f0. Only one of
  133 same-length candidates fits the lookup at 0x5b57620. It emits
  `blockNumber` before `index`. A renamed-key build has exactly the
  same 278 instruction bytes and fails the literal check at +55.
* Each rolling section has 37 matches before binding `put`. The selected
  child identifies one placement in each case. The shared line drop at
  0x4e507b0 calls 0x582c410 at +60. The separate file drop at 0x4e4df70
  reaches that buffer drop as well.

The four rolling writers, four line writers and one shared drop retain
their IDs, source excerpts and relocation masks. The nine windows still
have 4,877 raw-equal bytes out of 4,909. None is raw-equal in full.
All nine were already relocation-qualified. Binding ten outstanding
operands reproduces all 4,909 bytes. No coverage count or gate changes.

The [archive](bodies.bin) contains the unplaced sections of 15 functions.
[records.json](records.json) retains separate placement rows for each
address, sharing file offsets only for equal compiler sections. All
6,035 fixed bytes of 6,699 agree. The complete link comparison checks
26 functions, 9,218 bytes and 226 operands. Nine callees still have
different lengths, including the timestamp, file accessor, flush and six
field encoders. Their sizes are in the report. No complete serializer
or storage identity claim is made.

## Offline experiment

The source for [the payload](payload.rs) adapts the MIT
[header and quantity projections](../RE-011-evm-archive-header-5ae03e0/)
and [archive record layout](../RE-011-node115-evm-block-writers/).
The 768-byte header, hash cell and three collections place the first
receipt vector at +0x378. The call map and highest address are at
+0x3a8 and +0x3c8. The number is at +0x220 and the header's extra bytes
at +0x40. The block hash must be supplied. No hashing, execution of
payloads, signing, RocksDB writes or network access is needed.

The [earlier lookup probe](../RE-001-node115-place-serialize/) identified
the role of mutable alias metadata. [program.py](program.py) builds
the payload as its own crate, setting `-Zmutable-noalias=no` only there.
Applying that option to the line implementation too changes the outer
code. The experimental direct rustc invocations set `RUSTC_BOOTSTRAP=1`
for unstable options and the legacy symbol spelling. Installed tools
and vendored sources remain unchanged. With standard alias metadata,
the lookup, archive and closing helper measure 284, 358 and 75 bytes,
against 278, 355 and 72. These choices reproduce the placements in this
experiment. The release's original build options are unknown.

[compiler.py](compiler.py) extends disposable Serde copies from the
[query harness](../RE-008-i3926-query-writers/). The five-field block
is closed in place, through a private method used only for the Vec-backed
writer. It assumes the final one-byte append cannot return an I/O error.
This assumption does not extend to arbitrary fallible serializers.
The stock comparison uses ordinary Serde and the usual closing method.

[The fixtures](payload_test.rs) supply all 256 combinations of optional
header fields and repeat selected records. [The output checks](row_test.rs)
compare lines from both direct and rolling paths. The stock and projected
builds agree over 1,044 lines and 1,186,881 bytes. [The readback](read_back.rs)
uses the project's [archive block types](../../../src/node115-db/archive-block/wire.rs)
with explicit sequences of JSON call pairs. It checks 261 records across
the four outputs and 786 supplied call results. The vectors exercise empty
transaction bodies, varying receipts and maps, a fixed time and integer boundaries.
They do not test transaction admission, state transitions, the semantics
of the example values or native database durability.

## Replay

Use Linux x86-64 with Rust 1.95.0 and LLVM 22.1.2, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and the offline Cargo dependencies.
Keep a copy of the [const-hex archive](https://static.crates.io/crates/const-hex/const-hex-1.14.0.crate)
in Cargo's cache or at `work/const-hex-1.14.0.crate`. The build verifies
the checksum in the EVM probe's Cargo.lock before extraction.

```sh
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true COLUMNS=240
p=research/work-items/RE-009-i3910-archive-lines
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B "$p/audit.py"
python3 -B -m unittest discover -s tests -p test_archive_lines_115.py
bash "$p/replay.sh" --repeat
```

[Replay](replay.sh) needs the base revision above in the local Git
object store. It stages the dependencies from that revision under
`work/` and checks all 116 original [input hashes](inputs.sha256)
before importing any probe code. The current archive crate and verifier
helpers have changed. Running `build.py` directly in a newer checkout
will still reject mismatched inputs. Only the disposable copy is built.

The static audit verifies the archived sections and call sites. The full
command also compiles the independent reader, runs its four selected
test files and checks the stock, projected, retained and negative builds.
Use `--write` to regenerate the compiler evidence. [offline.log](offline.log)
records stdout. The initial banner identifies the reused verifier. The
archive reader uses Cargo's short diagnostics to avoid a rustc error
rendering long warnings. No source patch or compiler switch was required
to address that renderer crash.
