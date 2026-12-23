# RE-002-i3929-p01-ethabi-encode-token-append

- Target: node #115 (`a6e2897c...5301`), `.text` 0x169df80..0x169e1c4 (580 B)
- Claim status: observation (static comparison of a clean rebuild; no target execution)
- New window: 1, 580 B. 0x169e1d0 `encode_head_tail_append` (370 B) also matches but is already
  registered (`node115-ovf-vendor-169e1d0`); it is kept in records.json only as the caller check.

## What was found

0x169df80 is ethabi 18.0.0 `ethabi::encoder::encode_token_append`: its only caller is
`encode_head_tail_append` (call at 0x169e2b3) and it panics with `"Unhandled nested token: {:?}"`.
Its panic Locations point at the string `/home/ubuntu/hl/code_Mainnet/z_vendor/ethabi/src/encoder.rs`
(offline.log prints it): #115 builds ethabi as a path crate under `z_vendor`, and the lines and columns
(43:49, 176:14) are those of the published 18.0.0 source.

## Method

`build.sh DIR` fetches ethabi 18.0.0 from crates.io, places it at `DIR/code_Mainnet/z_vendor/ethabi`,
builds `src/main.rs` (one exported caller of `ethabi::encode`) with rustc 1.95.0, release, overflow-checks,
thin LTO, and `--remap-path-prefix=DIR/code_Mainnet=/home/ubuntu/hl/code_Mainnet`, then `extract.py`
collects the post-LTO bodies and `verify.py` resolves every relocation against #115 (scripts copied from
RE-002-i3929-p01-h2-framed-write-new).

Result (`python3 -B research/work-items/RE-002-i3929-p01-ethabi-encode-token-append/verify.py`): `functions 2 of 2 bytes 950`, 22 references equal, 1 open (memcpy
import), controls fail as expected.

Negative control in offline.log: the same probe against the registry copy of ethabi (no path crate, no remap)
gives 0 of 2 functions, because the Location path strings differ; the instructions are the same.

## Limits

- Symbol and section names in objects.json carry hashes derived from the absolute build path, so a rebuild in
  another directory gives equal bytes (objects.bin) and equal structure but different names; offline.log shows both checks.
- Owner: the ethabi caller chain leads into first-party code; the window is tagged `dependency: vendored-crates`
  with component `foundation`, as its registered neighbours are.

## Reproduce

Run build.sh, extract.py and verify.py as offline.log shows; the test is `tests/test_i3929_p01_ethabi_encode_token_append_115.py`.
