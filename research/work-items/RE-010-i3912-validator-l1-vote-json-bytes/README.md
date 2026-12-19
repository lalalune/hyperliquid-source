# RE-010 #3912: JSON text of the three #115 ValidatorL1VoteAction serde_json serializers, interpreted

- Component ID: action-wire
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: `src/action-wire` (`NestedAction::ValidatorL1Vote`, `user/nested/outcome.rs`) at main `5de5e7f0fb`;
  interpreter `tools/x86_115.py`; values, heap and allocator hooks from
  [RE-010-i3912-validator-l1-vote-rmp-bytes/verify.py](../RE-010-i3912-validator-l1-vote-rmp-bytes/verify.py) (loaded
  unchanged); rustc 1.95.0, `cargo --offline --locked`
- Claim status: observation (text written by the three #115 functions on the stated inputs, re-derived by `verify.py`);
  inference (the serde_json formatter fields `indent`, `current_indent`, `has_value` named from their use)
- Scope: `<ValidatorL1VoteAction as Serialize>::serialize` for a `TaggedSerializer` over a serde_json `Serializer`, the
  copies 0x50cee10 (5,483 B, indented), 0x50d20a0 (5,115 B, compact) and 0x46d1dd0 (5,480 B, indented) that issue #3912
  lists, variants D, Q, C, P, G, E and O (all 13 `OutcomeDeployOperation` operations). Excluded: error paths (a failing
  writer), byte identity of the bodies, indents other than two spaces and one tab.

## Question

The rmp packet ran the four MessagePack copies; does #115 write the same values the same way through its JSON copies,
and does the crate's value model give that text?

## Evidence (`verify.py`, `vectors.tsv`)

- Callers. Each copy has one direct rel32 caller (a scan of all `e8` operands in .text), an `Action` serializer arm
  whose call sits at +0x17ee of its FDE: 0x4d81e00 → 0x50cee10 (call 0x4d835ee), 0x4d89700 → 0x50d20a0 (0x4d8aeee, table row in
  [RE-010-action-serialize-tag-dispatch-115](../RE-010-action-serialize-tag-dispatch-115/arms.tsv)), 0x36aef70 →
  0x46d1dd0 (0x36b075e). The arms store the `TaggedSerializer` strings "Action", "ValidatorL1Vote", "type",
  "validatorL1Vote" at [rsp], +0x10, +0x20, +0x30 and the `&mut Serializer` at +0x40, then `add rdi, 8` (payload) and
  `mov rsi, rsp`. Unlike the rmp copies there is no result slot: `Result<(), serde_json::Error>` returns in rax (0 = Ok).
  `verify.py` decodes the stores and the call before each run.
- Variant selection: `movabs r14, 0x8000000000000000`; word 0 above 0x800000000000000c selects table entry
  word0 - 0x800000000000000d, otherwise entry 5 (O), as in the rmp copies (same payload layout).
- Serializer layout, from arm D (`HEADS`): all three read `[rsi+0x40]` → `&mut Serializer` whose word 0 is the
  `&mut Vec<u8>` writer. The indented copies check `[ser+0x18]` (current_indent) against usize::MAX, increment it and
  clear the byte `[ser+0x20]` (has_value) before writing `{`; the indent slice is at +8/+0x10 (control 1). The compact
  copy writes `{` at once. Each run starts with current_indent 0 and must end with it 0.
- Every function the copies reach runs from #115 bytes (6,962,927 interpreted instructions for 426 runs), starting
  with the tag entry writers they call first (0x510d230, 0x509a2b0, 0x4713ba0 respectively). Python serves only jemalloc malloc/realloc/sdallocx and libc
  memcpy/memmove/memset. Each run must return Ok, free every block it allocates except the output buffer with its exact
  size, leave the payload blocks alone and produce valid UTF-8.
- Values: the 138 values of the rmp packet (34 D/Q/C/P/G/E with string lengths up to 65,536, the twelve u64 boundaries,
  four address patterns; 104 O values from `RE-005-node115-outcome-wire/outcomes.py`), plus four D strings that exercise
  JSON escaping: `"\`, all 32 C0 controls, DEL and `/`, and U+2028, U+1F600 and U+00E9.

What the node writes (`vectors.tsv`, compact and indented columns): `{"type":"validatorL1Vote","<variant>":<value>}`.
The two indented copies write identical text, and the compact copy writes exactly that text without the formatter
whitespace (newline + two-space indent per level, `": "`). The value is the struct-map form of the rmp copies: D a
string, Q/C/P/G a two-element array, addresses `0x` + 40 lower-case hex digits, E an object with keys `token`,
`technicalStaker`, `treasuryStaker`, `treasuryEvmAddress`, `evmRebalanceContract`, tokens as plain decimal integers
up to 18446744073709551615. Strings escape `"` and `\`, `\b \t \n \f \r`, the other C0 controls as `\u00xx` with
lower-case hex; DEL, `/`, U+2028 and non-ASCII stay raw UTF-8.

`verify.py` requires, for all 142 values, compact and indented text equal to `transcode()` of the struct-map
MessagePack bytes the four rmp copies wrote for the same value (that packet's `vectors.tsv`, `named` = 1; the four
escape strings are written by `d_msgpack()`), where `transcode()` renders MessagePack with serde_json 1.0.154's
`CompactFormatter`/`PrettyFormatter` and escape rules.

## Implementation and comparison

`src/action-wire` has no JSON writer. `src/action-wire/tests/validator_l1_vote_json_115.rs` renders
`NestedAction::ValidatorL1Vote(vote).encode(ContainerMode::Map)` with the same serde_json rules (an independent Rust
transcoder in the test) and requires the #115 compact and indented text for all 142 rows: 38 non-O rows are built from
the TSV columns (and, where the rmp packet recorded them, must also give its bytes), 104 O rows decode the #115 rmp
bytes of the same (operation, case) and re-encode them. A second test requires E written in `ContainerMode::Array` and E
with one flipped address bit to give other text than #115 (12 of 12 each). No divergence was found, so no crate
source changed.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-validator-l1-vote-json-bytes
python3 $P/verify.py            # ~25 s: recompute, compare with vectors.tsv, run the 3 controls
python3 $P/verify.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml \
  --test validator_l1_vote_json_115
```

`offline.log` holds the output of both. Controls: (1) 0x50cee10 on E with indent `\t` gives the two-space text with
each indent replaced, so the slice at +8/+0x10 is the indent; (2) 0x50cee10 with the niche base patched to
0x8000000000000001: D, Q and E outputs all change; (3) E transcoded from the struct-map-clear rmp bytes (5-element
arrays) differs from the node text in 12 of 12 rows.

## Results and limitations

- 142 values x 3 copies = 426 runs; the indented copies agree on all 142, the compact copy equals the indented text
  without whitespace on all 142, and all 142 equal the serde_json rendering of the #115 struct-map rmp bytes and of the
  crate's `encode(ContainerMode::Map)`. No gate change.
- Not covered: error paths, byte identity of the three bodies, the info-reply JSON copy 0x2ee2f60
  ([RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md) ran it for D/Q/C/P/G/E only).
- Next question: run the `VoteGlobalAction` JSON copies the same way against the crate's `global.rs` writer.
