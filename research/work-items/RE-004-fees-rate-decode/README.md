# RE-004 #3913 · FeeRateMap MessagePack conversion at 0x36a5440

Component fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline b2e0fbe83da214435193396931804cbf71e77480. Static analysis only.
The mapped inventory listed this interval as a bracket lead. This packet identifies its
caller and decoder and compares the full conversion wrapper.

## Evidence

- Change types: non-ui
- Proof of change: [Disassembly and decoded unwind rows](offline.log) and
  [object relocations, target bytes and measurements](census.json).
- Runtime logs: [Offline rebuild and controls](offline.log). No captured execution.
- Test results: One relocation-qualified body from two builds, zero raw-equal bodies,
  88/96 raw bytes, 88/88 outside RELA, 96/96 after evaluating both references.
  The one-CGU control emitted 2842 bytes and was excluded without truncation.

**Observed.** At ELF VA 0x337e037 the [FeeSchedule reader](../RE-008-alt-top-state-trackers/census.json)
calls 0x36a5440. This positive xref and the [callee](../RE-008-alt-exchange-book-rmp/census.json)
identify fees ownership independently of adjacency. The .eh_frame record at 0xe0132c covers
[0x36a5440,0x36a54a0). The verifier reads the signed start and extent, checks the CIE
backlink and compares all five decoded CFA and register rows. Both branches land on
instructions in the body, which ends in RET. No LSDA, indirect call or vtable access in this wrapper.

The wrapper passes the 15 bytes FeeRateMapSerde at 0x79d4bf and calls 0x2f58790.
It compares the returned dword tag with 1. Both paths preserve 32 payload bytes at
output +8 and store the chosen tag as a qword. The Rust object has only PC32 at +11
and PLT32 at +26, each four bytes with addend -4. The verifier checks the object literal,
helper symbol, target helper hash and S+A-P for both fields. It rejects 768 single-bit
changes. The .text search finds two further copies outside those fields, 0x27667a0
and 0x5497a80. Their helpers differ from 0x2f58790 at 175 and 181 bytes respectively.
Neither copy is registered here.

**Inference and limits.** [Rust](src/lib.rs) uses the four-f64 wire representation
and serde from-conversion modeled in RE-008-alt-exchange-book-rmp/harness/l/src/exch.rs.
The two tags correspond to Err and Ok in this build. These copies alone cannot give
the lanes economic names. The local helper is 3742 bytes versus 3806 in #115.
The prior dependency comparison identifies that endpoint. No new credit for the helper,
its transitive calls or the caller. Exact upstream revisions, linked layout, whole-ELF
unwinding and the component denominator remain open. No gate change. Next compare
the four-string rate converter at 0x36a5540.

## Reproduce

From repository root with rustc 1.95.0, GNU ar, Python, pyelftools and Capstone
(versions in the log), use separate clean target directories. The locked dependencies
come from the repository vendors. Release uses opt-level 3, overflow checks and 16 CGUs.

```sh
p=research/work-items/RE-004-fees-rate-decode
make fde-index
for i in a b; do
  cargo +1.95.0 build --release --offline --locked --lib -j4 --manifest-path "$p/Cargo.toml" --target-dir work/rate-$i
done
cargo +1.95.0 rustc --release --offline --locked --lib -j4 --manifest-path "$p/Cargo.toml" --target-dir work/rate-neg -- -Ccodegen-units=1
python3 "$p/census.py" > work/fees-replay.log
diff -u "$p/offline.log" work/fees-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `python3 "$p/census.py" --write` to regenerate the raw ET_REL extract and census.

### Registration reconciliation

Main already covers this entire interval as
`node115-harness-rematch-01-36a5440` in harness-rematch-01.json under
exchange. The caller and wire type support the fees interpretation here.
This independent check leaves the existing allocation intact and adds zero
registry bytes for the wrapper or its copies.
