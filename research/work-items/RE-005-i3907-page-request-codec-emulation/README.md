# RE-005 #3907: the key-value page, gossip request, keyed number and optional reply of #115, decoded and encoded

- Component ID: `serialization` (issue #3907, audit #3929). No gate changes and no new byte windows.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses with
  half-open ranges. The binary is read as data and never executed.
- Reference commit: origin/main `d40ce4420b`.
- Claim status: the rows are observations, produced by interpreting target instructions with
  `tools/x86_115.py` on wire bytes. Type and field names are descriptive only.
- Scope: the issue's behaviour criteria (every variant, scalar boundaries, malformed prefixes, counter overflow, budget
  and allocation failure) for 19 codec functions. Among them are `0x2787e80`, `0x2cd7fb0` and `0x2e37360`, the last
  three encoders of the inventory that had not run (`RE-005-i3907-codec-execution-census`).

| Value | Decoder | Encoder |
| --- | --- | --- |
| rows, vector of pairs of byte slices | `0x232c140` and `0x5825670` | with the page |
| page: rows, or an end marker | `0x5821940` | `0x232baa0`, size `0x232d8b0`, write `0x2787e80` |
| request, 3 variants | `0x5aac6a0` | `0x232bc10`, size `0x2e374e0`, write `0x2e37360` |
| keyed number | `0x5821720` | `0x58239f0` |
| optional reply | `0x4e05020` | the target's encoder of the row vector |
| one octet | `0x4e04fc0`, `0x5b56950`, `0x232b1b0` | none |

## Rows

`vectors.tsv` has 3,016 inputs. Each fixes the result or error, the bytes used, the stored budget, the bytes that the
target's encoder gives for the decoded value, and every allocator call. `room` rows start the size counter so that only
that many bytes fit. `grow` rows write into a vector of that capacity. Copies of one decoder give identical rows.

Findings:

- The row count goes through the u64 reader. A wrong integer marker there is reported as U64 when the reader takes its
  slow path and as U32 when at least nine bytes are left, never as Usize.
- The pair decoders have a shrink-to-fit path for a buffer with spare capacity. It did not run: the byte reader returns
  a buffer with capacity equal to length for every input tried.
- The reply charges 0x190 bytes per row before it reads the first one.
- The size passes panic when the counter overflows.

## Rust comparison

Two source changes were needed, both in what a malformed or over-budget input reports:

- `net-utils`: `EvmKvsMsg` read the row count as usize and reported Usize for a wrong marker. It now uses the u64
  reader. `tests/evm_kvs_page_emulation_115.rs` compares 214 page rows (values, errors, bytes used, encoded bytes).
- `bincode-fork`: `BlobRow` vectors were charged at the size of the Rust type. They now charge 0x190. `decode_reply`
  is new. `tests/page_request_emulation_115.rs` compares 2,779 rows. For the byte-slice rows, the request, the keyed
  number and the octet this includes the allocator calls.

The 23 rows with a refused allocation do not return in the target. Rust returns an error where the size pass panics.

## Controls

- Each of the 129 conditional branches that ran in the 19 functions was inverted. 127 change a row. The other two,
  `0x2e373fb` and `0x2e37561`, test the status of the last call, and both arms return the same Ok.
- `rust_mutants.py`: 8 wrong Rust models fail the tests.

## Reproduce

```sh
python3 -B research/work-items/RE-005-i3907-page-request-codec-emulation/verify.py
python3 -B research/work-items/RE-005-i3907-page-request-codec-emulation/rust_mutants.py
(cd src/bincode-fork && cargo test --offline --locked --test page_request_emulation_115)
(cd src/net-utils && cargo test --offline --locked --test evm_kvs_page_emulation_115)
```

`offline.log` holds the outputs and tool versions.

## Unknowns and limits

- The allocator, memcpy, the allocation-error handlers and the panic entries are models.
- 1,442 of the 1,744 instructions ran. `verification.json` lists the others: the shrink path, unwinding, and paths for
  an error that the counter and the vector never return.
- The page rows do not compare allocator calls: `EvmKvsMsg` owns vectors where the target owns boxed slices.
