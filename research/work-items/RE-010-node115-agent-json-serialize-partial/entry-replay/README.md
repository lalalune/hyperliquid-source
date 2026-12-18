# RE-010 #3914 pretty JSON entry replay

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8b21ea67aca459aadca3e7866953a5f324ad48b1`. The original
`serialize_entry` suffix lookup rejected the locked probe. The two
monomorphs can change order. One rebuild reproduced all 1,482 bytes of
`body.bin` with different symbol suffixes. Another changed five bytes in
three rel32 calls. Moving the build to a longer root also moved the seven
literal references together by 16 bytes.

## Observed call paths

| Key | Node E8 instruction | Node callee FDE | Plain probe FDE | Bytes outside reference fields |
| --- | --- | --- | --- | ---: |
| v | 0x3be91db, 0x3be9a5e | [0x46576f0, 0x46577ee) | [0x2d3a0, 0x2d49e) | 226/226 |
| n | 0x3be9a1f | [0x4663600, 0x4663742) | [0x2d4a0, 0x2d5e2) | 290/290 |

Both entries call 0x4713ba0 for the key. Only the v entry calls 0x4592eb0.
The corresponding probe calls `collect_str`. Its 306-byte FDE differs in
size from the target's 323-byte FDE. The n entry calls 0x46708b0, where
the corresponding probe calls `format_escaped_str_contents`. Both of
these FDEs are 552 bytes. These are caller-based identifications. Deeper
helper equivalence remains unresolved.

The verifier follows the actual E8s, checks the keys and requires complete
.text FDEs and matching probe STT_FUNC sizes. It compares every entry
byte outside the 7 and 8 disp32 fields, respectively. It resolves every
field, including the distinct value writers, shared reserves, panic
message, error location in serde_json/src/ser.rs at line 664 column 42,
and panic through the RELATIVE slot. The emitted .rela.text check in the
log confirms the field offsets, kinds and addends on a separate link.
Kinds 2, 4 and 9 denote PC32, PLT32 and GOTPCREL. All use addend -4.

For the callers, the historical hash remains pinned. Only the three
checked calls and seven checked literal operands may move. All seven
literals must have a common displacement change. The original labels
remain in the comparison record. The replay emits each fresh hash and
its raw differences separately. It still requires both clean builds to
agree, and both complete instruction diffs to reproduce. `--write` refuses
to replace the original layout with a different one.

## Replay and controls

Run at the repository root with the Python analysis dependencies present.

```sh
P=research/work-items/RE-010-node115-agent-json-serialize-partial
python3 -B "$P/verify.py"
PYTHONPATH=$PWD:$PWD/tools:$PWD/tests python3 -B -m unittest -v test_l1_shared_agent_json_serialize_partial_115
out=$(mktemp -d)
cargo +1.95.0 rustc --release --offline --locked --manifest-path "$P/harness/Cargo.toml" \
  --target-dir "$out" -p hl_l1s_maser_bin -- -Clink-arg=-Wl,--emit-relocs
readelf -Wr "$out/release/hl_l1s_maser_bin"
```

The log retains the failure, linked comparisons and controls. For
`plain`, `short` and `alt`, run the recorded build from three checkout
roots with the identical harness, lock and vendored sources. The second
root here had the same length as the first, and the third was longer.
Exact linked addresses and suffixes depend on the checkout. The
`first` image is the additional link with emitted relocations.

For each of the three ordinary images, invert the low bit at each byte
of the four functions in memory, one at a time, then repeat the field
and endpoint checks. Also shorten each FDE, substitute unrelated symbols
carrying the recorded suffixes, and redirect each of the three calls to
the opposite entry. All must fail. A suffix change alone retains the
full evidence and passes. Neither probe nor node was executed. The 57/11 and 20/16
strict and branch-label-masked differences remain partial. The separate
RE-001 caller registrations and coverage are unchanged.
