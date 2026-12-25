# RE-001 #11355 — Six more complete #115 bodies with different destinations

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The compiled code for six additional frames agrees on all 2,862 bytes outside
108 PC-relative operands. Of 3,294 bytes, 3,199 match before masking after
placing 80 fields. Ten references fail the depth-six equivalence check.
None of these six frames establishes the concrete type or full call graph.

| #115 copy | Compiled twin | Length | Equal raw | Placed | Differing reference offsets |
| --- | --- | ---: | ---: | ---: | --- |
| `0x59fa430` | `0x29875e0` | 1046 | 1030 | 8 | `+0x216` |
| `0x2276490` | `0x52f6ef0` | 772 | 738 | 0 | `+0x13e` (withdrawn 2026-12-22, see below) |
| `0x1c5f970` | `0x4f34f60` | 369 | 358 | 18 | `+0x59`, `+0x125` |
| `0x26b5490` | `0x4f34f60` | 369 | 357 | 18 | `+0x59`, `+0x125` |
| `0x34ae830` | `0x4f34f60` | 369 | 358 | 18 | `+0x59`, `+0x125` |
| `0x36e0740` | `0x4f34f60` | 369 | 358 | 18 | `+0x59`, `+0x125` |

## Evidence

- Change types include an offline code comparison and a Rust placement check for #11355.
- The search snapshot in [twins.json](twins.json) pins the input rows selected
  on a pre-publication integration revision. The public comparison inputs landed
  in `49dde1db17828296976ec97f9bf4d020937b3921`. The replay uses these rows
  directly so later registrations cannot circularly prove their own provenance.
- [records.json](records.json) separates field destinations from body matches.
  Both sides must have a complete FDE and the same decoded instruction bytes
  and operand layout. Each source excerpt must match its own pinned hash.
  The Rust helper accepts only the existing compiled bytes and independently
  checked shared or frame-relative destinations. For offsets with differing
  destinations, the bytes stay as compiled. The masks are four bytes per
  recorded PC32, PLT32 or GOTPCREL operand.
- [offline.log](offline.log) contains the per-frame counts, opcode mutation
  results and the first fixed-byte difference for every rejection. The other
  ten search hits were rejected because even the registered twin differs
  outside its operand fields. A former eleventh, 0x560d850, is now registered
  by RE-010-node115-m-action-dispatch-a after its twin 0x2c76380 matched. The complete offsets are retained in the records.
- Source comparison, bounds and signed displacement controls run with Rust
  1.95.0. Only the independent helper and its tests run. The captured ELF is
  read as data. No component gate changes.

From the repository root with the indexed #115 FDE table available, run

```sh
p=research/work-items/RE-001-node115-copy-followup
python3 -B "$p/replay.py" > work/copy-followup.log
diff -u "$p/offline.log" work/copy-followup.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The global remaining-copy scan is a separate check on the live registry.

## Update 2026-12-22 (fees, #3913)

`0x2276490` is no longer a window of this packet. The fees packet
[RE-004-node115-fee-rate-map-newtype-rmp](../RE-004-node115-fee-rate-map-newtype-rmp/README.md)
compiles it from source: rmp-serde `serialize_newtype_struct::<[f64; 4]>` for `FeeRateMapSerde`, with every
call bound. The row was removed from `twins.json` and `replay.py --emit` regenerated `candidates.json`,
`records.json`, `linked.bin` and `offline.log`: five frames, 2,522 bytes, 2,461 equal raw, five relocation-qualified.
The counts in the text above describe the original six frames.

## The seven parents hold two such members, 176 bytes apart (from PR 16276)

Four of the `0x4f34f60` copies above, and three registered by RE-001-node115-i11355-a,
are each called by one cleanup that drops the same type twice. In every parent the
first member is at `+0x98` and the second at `+0x148`: `call` at `+85` drops the first,
`jmp` at `+107` drops the second on the normal path, and `call` at `+125` drops the
second on unwind. This was read from the #115 bytes of all seven parents.

| Parent | Copy it calls |
| --- | --- |
| `0x16e6f60` | `0x16e71a0` |
| `0x1c5dce0` | `0x1c5f970` |
| `0x26b1800` | `0x26b5490` |
| `0x34ac9d0` | `0x34ae830` |
| `0x36dc870` | `0x36e0740` |
| `0x475cbf0` | `0x475ccd0` |
| `0x47637b0` | `0x4763890` |

PR 16276 (0xQueenQ) found the pairing. The parents themselves get no match credit here.
