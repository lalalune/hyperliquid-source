# RE-015: the node #115 `enum Chain` decoders run on emulated #115 code, and the Rust model checked against them

This packet emulates the two decoders that produce a Locus `chn` value and records 384 input/output
vectors from the #115 machine code. `node115-chain-name-codec::msgpack` models both decoders, and
its test compares the model with every vector. The packet continues
`RE-015-node115-locus-chain-field-and-gate`, which showed statically that `0x467f840` cannot yield a
chain and that the live `chn` decode is `0x2f35c20` inside `0x332c430`.

- Component ID: `constants` (Global configuration, #3909); task `RE-015`. Reuses the variant names
  and tags of `RE-015-chain-codec-115` and the call sites from `RE-008-locus-msgpack-fields-115`
  (`chn` arm `0x332d17f` → `0x2f35c20`) and `RE-015-node115-locus-chain-field-and-gate`.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).
  `tools/x86_115.py` checks this digest before it reads any code byte.
- Source commit / reference commit: repository `main` at packet time (see `MANIFEST.sha256`). No
  inferred reference source was read or copied. No #94 material is used. The binary is never
  executed: the shared interpreter decodes and steps its bytes in Python.
- Claim status: **observation** — each vector is the output of the #115 instructions for the stated
  input and initial state, with only the stubs listed below. **inference** — the rmp/serde names
  (`Error` variants, `Unexpected`, `Marker`) given to the output bytes. **unknown** — see the end.

## Reproduce

    python3 research/work-items/RE-015-node115-chain-decode-emulation/emulate.py           # PASS when vectors.tsv matches
    python3 research/work-items/RE-015-node115-chain-decode-emulation/emulate.py --write   # regenerate
    (cd src/node115-chain-name-codec && cargo +1.95.0 test --offline --locked --test msgpack_chain_vectors)

A run takes about 1 s. Columns of `vectors.tsv` are decoder, case, input bytes, first byte of the
result, chain tag on success, bytes consumed and a note. Notes give the error payload: the format
template and the first argument for serde errors, the `io::Error` kind and message for read
errors, the marker for type mismatches, the length for map-length errors, and
`valid_up_to`/`error_len` for UTF-8 errors.

## Harness

- `0x467f840` runs with `rdi` = result and `sil` = the byte. It and its error builder `0x3046740`
  run for real.
- `0x2f35c20` runs with `rdi` = result and `rsi` = a reader whose slice pointer is at `+0x10` and
  remaining length at `+0x18` (as `0x31842cb`..`0x31842d7` use them). No byte is peeked (`+0x20`
  = 1, the value for which `0x3183e67` reads a fresh marker), and the depth budget is the word at
  `+0x22`, set to 1024. Every other stack and heap byte holds the interpreter's `0xa5` fill, so a
  field that is not written shows as `a5`.
- These functions run for real: the deserializer and identifier path `0x2f35c20`, `0x3183e50`,
  `0x4680060`; the name visitors `0x4682610`/`0x4682470`; the integer dispatcher `0x14ba160` and
  the default visitor methods it reaches (`0x14bc150`, `0x14bc1c0`, `0x14bc400`, `0x14bc500`,
  `0x14bc5f0`, `0x14bc6e0`, `0x14bc760`, `0x14bc860`, `0x45e00a0`, `0x45e1df0`, `0x45b83d0`); the
  error builders `0x2f7fef0`, `0x14a9620`, `0x3046740`; the error drop `0x30273d0`; `0x3025e80`;
  and, through their RELATIVE slots, `0x16815e0` (UTF-8 check, slot `0x64dfca8`), `0x14ba160`
  (`0x64dff98`), `0x141ca00` (lossy conversion, `0x64df640`), `0x1687c30` (`0x64df648`), plus the
  vector growth `0x141c980`/`0x141e0e0`.
- Stubbed: the formatter slot `0x64df6e8` → `0x141e3a0` records the template address and the first
  argument pointer, then returns an empty `String`; allocation `0x64df480` → `0x6355830`,
  reallocation `0x64df588` → `0x635a7a0` (bump allocator with copy), release `0x64df4a0` →
  `0x635de30` (no-op), and GLOB_DAT `memcpy` `0x64df508`. Any other call stops the run. None of the
  384 runs stops.
- The shared decoder has no register-form `cvtss2sd` (`F3 0F 5A /r`, at `0x14bc508`). `emulate.py`
  decodes that one form locally and does not edit `tools/x86_115.py`.

## Observations (emulated)

1. **`0x467f840` rejects every byte.** For each of the 256 values it writes result tag 6 and
   formats the template at `0x44f07a` ("invalid type: {}, expected {}") with `Unexpected` tag 1
   (`Unsigned`) and the byte as its value. This is the dynamic counterpart of the earlier static result: the
   byte-payload path cannot produce a chain.
2. **Accepted encodings in `0x2f35c20`.** Each exact name `Local`/`Sandbox`/`Testnet`/`Mainnet`
   decodes to tag 0..3 as fixstr, str8, str16, str32 and bin8 (bin16 is checked with `Mainnet`,
   bin32 with `Local`). Each unsigned index 0..3 decodes in every width (positive fixint,
   uint8/16/32/64). A one-entry map whose value is nil also decodes: fixmap with a name or an index
   as key, map16 with a name, and map32 (checked with `Testnet`). The result's first byte is
   9 and its second byte the tag. The reader stops after the value, so trailing input is left
   unread.
3. **Rejections**:
   - Other names give tag 6 `unknown variant` with the name, including case variants, prefixes,
     suffixes and the empty string. For binary input the name is first converted lossily, so
     `ff fe` is reported as `ef bf bd ef bf bd`.
   - Unsigned values of 4 or more, up to `u64::MAX`, give tag 6 `invalid value` with `Unsigned`.
   - Signed integers in every width (including non-negative ones), nil, booleans, float32 and
     float64, arrays, maps in key position and extension types give tag 6 `invalid type`, with
     `Signed`, `Unit`, `Bool`, `Float` (float32 widened), `Seq`, `Map` and `NewtypeStruct`
     respectively. For arrays, maps and extensions only the marker and length are consumed.
   - A string body that is not UTF-8 gives tag 7 with `valid_up_to` and `error_len` (`ff fe`: 0
     and 1; `Local ff`: 5 and 1).
   - A map with 0 or 2 entries gives tag 4 with the count. A map value other than nil, or the
     reserved marker `c1`, gives tag 2 with the marker. The stored discriminant is the marker byte,
     or the first byte of the range for fixint, fixmap, fixarray, fixstr and negative fixint, which
     also store a payload byte. For other markers the second byte holds varying values (`a5` fill,
     1, or the marker's low five bits), so it is not recorded.
   - Running out of input gives tag 0 (no marker) or tag 1. A marker, length or scalar read reports
     std's static "failed to fill whole buffer" error (kind 37) and leaves the reader at the end. A
     string body longer than the input reports a bare kind 37 and consumes nothing more.

## Inferences

- `0x2f35c20` behaves as rmp_serde's enum deserializer driving a serde-derived `Chain` visitor:
  unit variants by name or index, the externally tagged `{name: nil}` form, and the fallback from
  an invalid UTF-8 string to `visit_bytes`. The result tags match rmp_serde's `Error` order
  (`InvalidMarkerRead` 0, `InvalidDataRead` 1, `TypeMismatch` 2, `LengthMismatch` 4, `Syntax` 6,
  `Utf8Error` 7), and 9 is the `Ok` niche.
- With observation 1, the `chn` value of a decoded Locus can only come from `0x2f35c20`. A
  checkpoint whose `chn` is one of these encodings yields tags 0..3 at `+0xb9a`.

## Implementation and comparison

`src/node115-chain-name-codec/src/msgpack.rs` implements `decode_chain_msgpack` (result plus bytes
consumed), `byte_payload_chain` and `marker_parts`. `tests/msgpack_chain_vectors.rs` includes
`vectors.tsv` and compares every row field by field: result tag, chain tag, consumed count and
note. It also requires each of the 256 bytes exactly once, 128 `0x2f35c20` rows, at least 13
accepted encodings per chain, and error tags `{0, 1, 2, 4, 6, 7}`. As negative controls, six mutant
decoders must each disagree with at least one row: Testnet reported as Mainnet, case-insensitive
names, indices taken modulo 4, errors consuming the whole input, invalid UTF-8 reported as an
unknown variant, and maps accepting any value. So must a `0x467f840` mutant that accepts 0..3, five
single-field corruptions of the file, and a file with one row dropped.

## Unknowns

- The depth limit is not exercised. Every run starts with a budget of 1024, and no vector reaches
  it.
- The formatter is stubbed, so the final error strings are not produced. The vectors pin the
  template and first argument, not the rendered text of the `expected` part.
- Allocation failure paths (`0x64df498`) are not covered.
- Whether the reader that `0x332c430` passes in ever has a peeked marker at the `chn` call is not
  traced here. Every run starts with none.
