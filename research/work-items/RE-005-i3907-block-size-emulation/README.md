# RE-005 #3907: the signed block row, decoded by #115 0x5b56660 and sized by #115 0x5861e30, run end to end

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `83abd07ac8`.
- Claim status: the rows are observations, produced by interpreting target instructions with
  `tools/x86_115.py`. Names such as "QC", "payload" and "timestamp" are inferred.
- Scope: the issue's behaviour criteria (truncation at each field, budget overflow, allocation failure, counter
  overflow) for one message type in both directions of its codec.

| Function | FDE extent | Role |
| --- | --- | --- |
| decoder | `0x5b56660..0x5b5694c` | signature, header `0x59d5ea0`, vector of shared byte buffers `0x5824c60` |
| size entry | `0x5861e30..0x5861ec5` | counter from zero, then `0x5b569b0` |
| size body | `0x5b569b0..0x5b56aba` | the same fields, counted |

The native row is 0x190 bytes: header at +0, signature limbs at +0x130, recovery byte at +0x170, payload vector at
+0x178. Each payload is a pointer to a 40-byte reference-counted cell that holds a `Vec<u8>`.

## Rows

The size pass runs on the value that the target's own decoder built from the wire bytes.

- `vectors.tsv`: 2,300 inputs. 289 decode, 2,000 fail and 11 end in the allocation-error handler. They cover 0 to
  130 votes (rings and B-trees), the timestamp range, every truncation, every budget up to success, and every
  allocation refused in turn. In 6 rows the live rows of a decoded ring were moved so that they wrap.
- `overflow.tsv`: for 13 values, the size pass with a counter that has only `room` bytes left, for every `room` from
  0 to the full size (9,248 runs). It records where the target panics and how much it had counted, which fixes the
  order and width of every step.

Findings:

- The size pass counts signature, header and payloads in wire order. An overflow ends in `panic_const_add_overflow`
  at `z_forks/bincode-fork/src/enc/write.rs:78:9`.
- `0x5824c60` claims 8 bytes of budget per payload, the size of the pointer, and not the 40 bytes of the cell.
- When a payload fails, the decoder frees the payload buffers and their vector first, then the hash vector, then
  the certificates.

## Rust comparison

`BlobRow` in `src/bincode-fork/src/block_rows.rs` had an encoder only. This change adds its decoder, in `de.rs`.
`tests/block_size_emulation_115.rs` compares status, output, cursor, budget and size on the 2,289 rows that return,
and the counter on all 9,248 overflow runs. All agree. `BlobRow` keeps votes in wire order, so the test first keeps
the last row of each signer in signer order, as the target's maps do. Allocator calls are recorded but not compared.

## Controls

- 16 one-byte edits of the size pass each change rows.
- `rust_mutants.py`: 4 wrong Rust models fail the test.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-block-size-emulation/verify.py
python3 -B research/work-items/RE-005-i3907-block-size-emulation/rust_mutants.py
(cd src/bincode-fork && cargo test --offline --locked --test block_size_emulation_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- The allocator, memcpy/memmove/memcmp, `calloc`, the panic and allocation-error entries and `format` are models.
- `verification.json` lists the instructions that did not run in each function. They are mostly the paths for an
  error returned by the counter, which never returns one, and tree walks of eight levels and more.
- Nothing here establishes which peer message carries this row.
