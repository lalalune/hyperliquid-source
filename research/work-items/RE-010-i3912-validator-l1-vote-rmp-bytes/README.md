# RE-010 #3912: MessagePack bytes of the four #115 ValidatorL1VoteAction rmp-serde serializers, interpreted

- Component ID: action-wire
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: `src/action-wire` (`NestedAction::ValidatorL1Vote`, `user/nested/outcome.rs`) at main `a7f9608620`;
  interpreter `tools/x86_115.py`; rustc 1.95.0, `cargo --offline --locked`
- Claim status: observation (bytes written by the four #115 functions on the stated inputs, re-derived by `verify.py`);
  inference (field names of the E record come from its key literals); unresolved (the O variant, the three JSON copies)
- Scope: `<ValidatorL1VoteAction as Serialize>::serialize` for a `TaggedSerializer` over an rmp-serde `Serializer`, the
  copies 0x50cd9b0 (5,208 B), 0x50d0cc0 (5,085 B), 0x46d0470 (5,078 B) and 0x46cde00 (5,088 B) that issue #3912 lists,
  variants D, Q, C, P, G and E with the struct-map flag clear and set. Excluded: the dataful O variant
  (`OutcomeDeployOperation`), the JSON copies 0x50cee10, 0x50d20a0 and 0x46d1dd0, byte identity of the bodies.

## Question

Does `src/action-wire` write a ValidatorL1Vote action the way the node's own serde code does? The crate's existing
vectors ([RE-005-node115-outcome-wire](../RE-005-node115-outcome-wire/README.md)) come from the signing writer
0x2912e50; the four rmp-serde copies that the `Action` serializers call were never run.

## Evidence (`verify.py`, `vectors.tsv`)

- Each copy has one caller, an `Action` serializer arm (table in
  [RE-010-action-serialize-tag-dispatch-115](../RE-010-action-serialize-tag-dispatch-115/arms.tsv)): 0x4d84400+0x1a1a,
  0x4d86d80+0x1a1a, 0x36b1600+0x1a1a, 0x36b3f80+0x1a1a. `verify.py` decodes the `lea`/`mov` pairs before each call: the
  callers build a `TaggedSerializer` on the stack with `type_ident` "Action", `variant_ident` "ValidatorL1Vote", `tag`
  "type", `variant_name` "validatorL1Vote" at +0x00/+0x10/+0x20/+0x30 and the `&mut Serializer` at +0x40, pass it in rdx,
  the payload (`Action`+8) in rsi and the result slot in rdi. The interpreter is given exactly that.
- Variant selection (0x50cd9b0+0x14..0x4a): `movabs r13, 0x8000000000000004`; word 0 above 0x800000000000000c selects
  table entry word0 - 0x800000000000000d, otherwise entry 5 (O, the dataful variant). Entries 0..6 are D Q C P G O E.
  Payload offsets are those that [RE-015-i3921-info-reply-bytes-115](../RE-015-i3921-info-reply-bytes-115/README.md)
  read from the JSON copy 0x2ee2f60 (D: String +8; Q: bool +8, [u8;20] +9; C: String +8, [u8;20] +0x20; P, G: String +8,
  bool +0x20; E: u64 +8, [u8;20] at +0x10, +0x24, +0x38, +0x4c); all four copies accept them and agree.
- Writer layout, from the first instructions of arm D (`HEADS` in `verify.py`): 0x50cd9b0 holds `&mut Vec<u8>` in the
  Serializer (`mov rbp,[rdx+0x40]; mov r15,[rbp]`), 0x50d0cc0 and 0x46cde00 hold the `Vec` itself
  (`mov r15,[rdx+0x40]; mov rsi,[r15+0x10]`). 0x46d0470 writes the map header in the callee 0x3d4f6d0; with the `Vec`
  layout the run halts on a null read (control 1), with `&mut Vec` it completes. rmp-serde 1.3.0 `Serializer` is
  `{wr, depth: u16, config {is_human_readable, is_named, bytes}}`; the runs set depth 1024 at +8 (+0x18), zero the
  other config bytes and put the struct-map flag at +0xb (+0x18 + 3 = +0x1b for the owned `Vec`), the offsets the
  RE-010-i3924-delayed-action-rmp-serialize packet observed for rmp-serde 1.3. Setting it changes only E (control 3), as `SerializeStructVariantAsMapValue::end` writes a struct.
- Every function the copies reach runs from #115 bytes (630,270 interpreted instructions for 272 runs): the arm, the
  tuple-, struct- and newtype-variant writers, serde's `Content` buffering and its drop glue, rmp's integer and string
  markers, the address hex writer and `RawVec` growth. Python serves only jemalloc malloc/realloc/sdallocx and libc
  memcpy/memmove/memset. Each run must return Ok (word 0 = 0x8000000000000004), free every block it allocates except the
  output buffer with its exact size, and leave the payload blocks alone.

What the node writes (`vectors.tsv`, both flag settings): a 2-entry map `"type": "validatorL1Vote"`, then the one-letter
variant key and its value. D writes the string; Q, C, P and G write a 2-element array (the two-item tuples stay arrays
under the struct-map flag); addresses are 42-byte `0x`-prefixed lower-case hex strings (`d9 2a`); E writes a 5-element
array (flag clear) or a 5-entry map with keys `token`, `technicalStaker`, `treasuryStaker`, `treasuryEvmAddress`,
`evmRebalanceContract` (flag set), in the field order of the offsets above. Strings use fixstr/str8/str16/str32 at
lengths 31/32, 255/256 and 65535/65536; tokens use the smallest uint marker at every boundary from 0 to 2^64-1.

## Implementation and comparison

`src/action-wire/tests/validator_l1_vote_rmp_115.rs` reads `vectors.tsv` and checks, for all 68 rows,
`NestedAction::ValidatorL1Vote(vote).encode(mode)` (`ContainerMode::Array` for flag clear, `Map` for set) equals the #115
bytes and `NestedAction::decode` returns the same action; a second test flips the variant key byte and the last byte of
each Q row and requires both encode and decode to reject the result. No divergence was found, so no crate source changed.

## Harness note (`tuple-unit.patch`, `experiment.log`; not part of the claim above)

Follow-up to [RE-010-i3912-validator-l1-vote-serializers](../RE-010-i3912-validator-l1-vote-serializers/README.md): the
patch (which includes that packet's `l1-vote-text.patch`) adds feature `tuple-unit` to the RE-010 harness: the
`separate-unit` module also serializes a tuple variant and an `OutcomeDeployOperation` newtype variant through the
tagged rmp writers. With it (4 units) the 4 tuple-variant calls and the newtype-variant call of the closest build body take
the #115 full argument form (`lea r9; push 2; push 1`), and alignment with 0x50cd9b0 rises from 0.9686 to 0.9863
(0x50d0cc0: 0.9676 to 0.9859). The remaining difference: #115 calls the `Unvalidated<Token>` Content writer 0x50ba9f0 for
E's `token` (`call 0x50ba9f0` at +0x57e), the build inlines it, and the cleanup check of the map buffer differs with it.
No body matches; the patch is not applied and no window is registered.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-validator-l1-vote-rmp-bytes
python3 $P/verify.py            # ~16 s: recompute, compare with vectors.tsv, run the 3 controls
python3 $P/verify.py --write    # regenerate vectors.tsv
CARGO_TARGET_DIR=work/target cargo +1.95.0 test --offline --locked --manifest-path src/action-wire/Cargo.toml \
  --test validator_l1_vote_rmp_115
```

`offline.log` holds the output of both. Controls: (1) 0x46d0470 with the Serializer owning its `Vec`: rejected;
(2) 0x50cd9b0 with the niche base patched to 0x8000000000000005: D, Q and E outputs all change; (3) E with the struct-map
flag clear is a fixarray of 5 (12 of 12) and with it set a fixmap of 5 (12 of 12).

## Results and limitations

- 34 values x 2 flag settings x 4 copies = 272 runs; the 4 copies agree on all 68 (value, flag) pairs; 68 of 68 equal
  the bytes `src/action-wire` writes and decode back to the same action. No gate change.
- Not covered: the O variant (its `OutcomeDeployOperation` payload layout for this copy is not built here), the JSON
  copies, the error paths (a failing writer), and byte identity of the four bodies (see the harness note).
- Next question: build `OutcomeDeployOperation` payloads at the RE-005-node115-outcome-wire offsets and run arm O
  (0x50cd9b0 → 0x5128050 → 0x530d800 → 0x50c88f0) against `Vote::O` for all 13 operations.
