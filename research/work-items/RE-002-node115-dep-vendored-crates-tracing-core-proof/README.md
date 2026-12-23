# RE-002 #3929 · JSON-RPC object parse diagnostics through tracing-core on #115

Tested parent `2c805381113feb492106d1a1f7125d14f4204835`, Linux x86-64
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. Candidate for coordinator review is the previously
unregistered FDE **[0x2f1e1e0, 0x2f1e33f)**. No data, helper, gate or registry credit.

## What the caller does

The level comparison skips a debug event when the unsigned maximum-level
word exceeds 1. Cached interest 1 or 2 reaches the enabled check directly.
Zero returns. Other byte values go through DefaultCallsite::register,
then a nonzero result rejoins the enabled check. On the enabled path
the single message field carries fmt::Arguments built from the object
parse diagnostic and the input reference. The event reaches get_default
at 0x5d004c0. The field-count branch leads to Option::expect_failed.
All 66 decoded instructions are reachable in the static CFG treating
that final call as diverging. This does not establish runtime logging.

[Tracing cycles](../RE-002-i3929-elf-tracing-cycles/README.md) already
reported 298/351 raw bytes for the jsonrpsee-core 0.26.1 probe and linked
the metadata. [Events](../RE-002-i3929-elf-tracing-events/README.md)
traced stack arguments. This independent Rust probe gets **295/351 raw**.
Every one of the 56 differing bytes belongs to the 14 emitted ELF fields.
All 14 signed displacements agree with independent placement, with zero
unexplained bytes. Neither executable is modified or executed.

## Placement evidence

* The separate line 9 FDE at 0x2f1dfe0 supplies four GOT slots, direct
  dispatch, panic text, Display and Value vtable references. Its registration
  and panic location belong to a different event. The verifier finds
  the line 14 event by unique name, follows the reciprocal metadata
  and writable callsite pointers, checks the message field, and selects
  the unique file/line/column record for 14:5. The format bytes are
  unique in .rodata. The probe source path differs from the node path.
* The shared formatter at 0x2f1dd80 is registered as an FDE twin with
  10 raw differences in 12 relocation bytes. Its actual three references
  resolve to 0x2f1ea20, the one-argument format template and fmt::write.
  The first has ErrorObject, code, message and data references and a
  [previous Debug comparison](../RE-002-node115-rpc-build-partials/README.md)
  with 40 differing bytes. This supports Display via Debug here. The
  surrogate Report formatter has different instruction scheduling and
  type layout. Its separate negative comparison is retained in the log.
* Target helpers are checked against catalogue hashes including
  [dispatch](../RE-002-node115-tracing-dispatch-link/README.md),
  [enabled](../RE-002-node115-tracing-log-link/README.md) and
  [Value::record](../RE-002-node115-tracing-subscriber-link/README.md).
  The probe supplies the caller only. For each PC32 (2), PLT32 (4)
  or GOTPCREL (9) field, the log gives decimal offset, type, symbol,
  addend, resolved probe VA and predicted target VA (slot for GOT).
  The verifier compares destination minus field-end directly. It checks
  the indexed .eh_frame records and CIE encoding, without claiming
  source unwind equivalence.

Both RE-002-node115-vendor-inventory and RE-002-build-provenance leave
tracing-core unversioned. The former lists callsite.rs and dispatcher.rs.
The subscriber study favors 0.1.34 coordinates over 0.1.36 despite the
older dispatcher labels. This replay pins 0.1.34, tracing 0.1.41 with
std and log, and log 0.4.35 with max_level_off. Cargo.lock pins archive
checksums including pin-project-lite 0.2.18 retained from the existing
RE-002-i11389-hyper-fork-corestage-drops harness lock (yanked in the
offline index). Cargo resolved the isolated fixture. No production
manifest, private fork identity, original feature set or compiler flags
are inferred. No upstream source is copied. An exploratory error-level
probe without log differed at nine nonfield bytes including the level
and stack offsets. The debug/log combination matches, without isolating
the contribution of each feature.

## Offline checks from repository root

Use cached locked crates, Linux AMD64 Rust 1.95.0, Python with Capstone
5.0.7 and pyelftools 0.32. The verifier invokes cargo +1.95.0 rustc
--release --locked --offline -j2 with --emit-relocs under work/.
The log includes both code excerpts in hex, actual relocation records,
raw differences, 14 shifted placements, four wrong peer or helper
substitutions and a one-bit corruption of the real registration RELA addend.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-tracing-core-proof
python3 -B "$p/verify.py" > work/tracing-core-check.log
cmp "$p/offline.log" work/tracing-core-check.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

make doctor passed. make verify reached verify_packets.py and failed
outside this packet on src/node115-agent-erase-state/nonce.rs at the
tested parent. The initial f7af0efa5b checkout instead failed on
../../../tools/node115_lu_bintableinit_caller_6sites.py. Integration
review owns the full suite and public PR checks.
