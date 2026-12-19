# RE-010 #3912: why the seven ValidatorL1VoteAction serializers of #115 do not match yet

- Component ID: action-wire
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source / reference: `src/node115-alt-trading-action-serialize` and the harness of
  [RE-010-alt-action-serializers](../RE-010-alt-action-serializers/README.md) at main `9ec5f3d02e`, rustc 1.95.0,
  vendored crates only (`cargo --offline --locked`)
- Claim status: observation (call structure of the seven #115 FDEs, re-derived by `verify.py`); inference (the D arm);
  unresolved (no compiled body matches; no window is registered)
- Scope: the seven `ValidatorL1VoteAction` serializers named by issue #3912 (0x50cd9b0, 0x50cee10, 0x50d0cc0, 0x50d20a0,
  0x46d0470, 0x46cde00, 0x46d1dd0; 5,078 to 5,483 B) and the `VoteGlobalAction` copies they pair with. Excluded: matching
  the bodies, the callees' own bodies, decoders.

## Question

Issue #3912 lists these seven as unmatched. The RE-010 harness gives at most 4,834 B in all 13 build settings. What does
#115 do differently?

## Evidence (`verify.py`, `records.json`)

FDE extents from `.eh_frame`; direct `call`/`jmp` rel32 destinations by Capstone; callers by a byte scan of `.text` for
E8/E9 rel32 to the destination, attributed to the enclosing FDE.

| Copy | Size | Tuple-variant writer (4 calls) | Argument form | Paired VoteGlobalAction copy | Newtype-variant writer |
| --- | ---: | --- | --- | --- | --- |
| 0x50cd9b0 | 5,208 | 0x51176c0 (822 B) | stack | 0x53b7790 | 0x5128050 |
| 0x50cee10 | 5,483 | 0x5117a00 (606 B) | stack | 0x53bf840 | 0x5120790 |
| 0x50d0cc0 | 5,085 | 0x5117420 (660 B) | stack | 0x53ba900 | 0x5128bb0 |
| 0x50d20a0 | 5,115 | 0x5117c60 (549 B) | stack | 0x53affb0 | 0x512c3c0 |
| 0x46d0470 | 5,078 | 0x471c8e0 (554 B) | register | 0x46c3d40 (unregistered) | 0x47226f0 |
| 0x46cde00 | 5,088 | 0x471cd40 (570 B) | register | 0x46bae40 (unregistered) | 0x4729020 |
| 0x46d1dd0 | 5,480 | 0x471cb10 (549 B) | register | 0x46bd4e0 (unregistered) | 0x47206e0 |

1. Each copy calls exactly one writer four times with variant-name length 1 (the four two-field tuple variants Q, C, P,
   G), and that writer has exactly two callers in `.text`: the copy and one `VoteGlobalAction` serializer. Each copy
   shares this writer, the struct-variant writer and further field writers with that one copy (`shared_single_calls`),
   so in #115 each `ValidatorL1VoteAction` serializer sits in the codegen unit of one `VoteGlobalAction` serializer.
   Three of the pairs are the unregistered `VoteGlobalAction` copies 0x46c3d40, 0x46bae40 (9,877 B) and 0x46bd4e0
   (7,861 B) that the issue also lists.
2. In the 0x50c… module the call passes the full signature: `push 2; push 1` (tuple length and variant-name length on
   the stack, the name pointer in r9). In the 0x46c… module it passes `mov ecx, 1` in registers: the unused name and
   variant-index arguments are gone (dead-argument elimination, possible only for an internal function). So the writer
   is not internal in the first module.
3. Each copy calls one `TaggedSerializer::serialize_newtype_variant` writer, not two. In 0x50cd9b0 it is the
   `O(OutcomeDeployOperation)` arm: 0x5128050 → entry writer 0x530d800 → `Serialize for OutcomeDeployOperation` 0x50c88f0
   (`o_arm`); in 0x46d0470 the same chain ends at 0x44bd0a0. Five of the seven writers carry the
   `serialize_newtype_variant` symbol in the registry; 0x47226f0 is a copy of such a window and 0x4729020 is labelled
   as the `LL` (OutcomeDeployOperation) arm writer of VoteGlobalAction. Every RE-010 harness body that calls
   newtype-variant writers calls two (D and O; `experiment.log` A).
4. 0x50cd9b0 calls the two-string entry writer 0x530a300 directly; besides it only three newtype-variant writers
   (0x511e020, 0x5125300, 0x512cec0) call it. That is the D arm built into the serializer.

Inference (not established): `D` holds a string type of its own whose tagged newtype-variant writer has only this caller,
so LLVM inlines it. The harness has `D(Text)`, which `VoteGlobalAction` (D_, F_, Z_, OO, ZZ) shares. The type's name is
not in the binary.

## Harness experiment (`experiment.log`, `l1-vote-text.patch`)

`l1-vote-text.patch` adds a feature that gives `D` its own `L1VoteText(String)`; default builds are unchanged. With it,
in all 13 settings plus 12 more (`separate-unit`/`inline-maps` at other unit limits), the harness emits
`ValidatorL1VoteAction` serializers that call one newtype-variant writer, as #115 does, in sizes 5,078 to 5,592 B
(baseline maximum 4,834 B). None is equal to a #115 copy outside relocations; `rebuild.search()` restricted to these
types accepts none of the 7 copies nor the 4 unregistered VoteGlobalAction copies, and still accepts 0x53b7790. The
closest, 5,205 B against 0x50cd9b0 (5,208 B), aligns 96.9 % of instructions; the rest is the argument form of finding 2:
the compiled tuple- and struct-variant writers lost their name arguments. A 5,078 B body against 0x46d0470 (5,078 B)
aligns 95.2 %; it inlines the map-length writer and passes the token by value, where #115 calls both (the
`separate-unit` effect). The patch is not applied to the crate: no match is gained.

## Reproduce

```sh
P=research/work-items/RE-010-i3912-validator-l1-vote-serializers
python3 $P/verify.py     # recomputes records.json from #115 and the registry (~5 s); rejects 3 controls
```

Controls: start 0x50cd9b0 moved by 16 bytes; the VoteGlobalAction copy 0x53b7790 put in place of 0x50cd9b0; the
argument form of 0x50cd9b0 claimed as `register`. The harness numbers need the builds (`git apply $P/l1-vote-text.patch`,
then `rebuild.build()` per setting with `--features <setting>,l1-vote-text`, about 1.5 GB and 1.5 min each); their output
is kept only in `experiment.log`.

## Results and limitations

- 7 of 7 copies paired with a VoteGlobalAction copy; 7 of 7 call one newtype-variant writer; 4 stack form, 3 register form.
- 0 windows registered; no gate change. Callee identity is one level deep, callers come from direct rel32 only.
- Next question: which harness change makes the tuple- and struct-variant writers keep their full signature while the
  `ValidatorL1VoteAction` and `VoteGlobalAction` serializers share them (a third caller of
  `TaggedSerializer<rmp>::serialize_tuple_variant` in another unit, as `separate-unit` does for the token writer)?
