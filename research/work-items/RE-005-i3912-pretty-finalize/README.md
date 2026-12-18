# RE-005 #3912 · FinalizeEvmContract in indented JSON

Component `action-wire`. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 43381b3b55737cde2159fc460db5d531d1e59b61, with the pretty-sets
comparison profile from this lane. One complete payload function qualifies
outside relocations. No additional helper, twin or acceptance gate credit.

## Evidence

All addresses are ELF VAs. In the 0x36aef70 FDE, the block at 0x36af976
advances the payload pointer by eight. The call at 0x36af9d5 reaches
[0x46d6ae0, 0x46d705c), FDE 0xef5fd8. The original and rebuilt dispatch
blocks reference Action, FinalizeEvmContract, type and finalizeEvmContract
with lengths 6, 19, 4 and 19. See census.json for the blocks, strings,
operand bindings, FDE programs and body hashes.

The call at +40 passes FinalizeEvmContractAction and two fields. The key
calls at +116 and +276 use token and input. The token load at +182 reads
eight bytes at payload offset 16. The two loads just before the input key
take the tag and nonce from offsets 0 and 8. At +337 the code tests R12
for zero and then compares the full register with one.

| Tag | JSON value | Target evidence |
| --- | --- | --- |
| 0 | Object with create and a nested nonce | 0x4593400 with length 6 and count 1, 0x4713ba0 with nonce, decimal conversion at 0x46ef580, end at 0x4734790 |
| 1 | String firstStorageSlot | 16 bytes at 0x454a50 |
| Remaining branch | String customStorageSlot | 17 bytes at 0x7da78e |

Both strings use 0x46708b0. The tag projection models the branch in this
writer. It does not establish the validity of a malformed discriminant.
The enum name, newtype name, underlying source types and general error
behavior are inferences. No signing or contract execution is involved.

## Implementation and comparison

driver.rs projects the three words and serializes a newtype token and
copied input. Other payloads provide compilation context only. Taking the
address of a variant writer with a variable key and count retains those
arguments in the helper ABI. profile.py specializes a temporary copy of
serde_json 1.0.154 for borrowed writers and keeps variant begin and end
outlined. These are comparison choices. build.sh uses the locked RE-010
rmp0814 dependencies, Rust 1.95.0, two codegen units, ThinLTO, optimization
level 3 and checked overflow. No captured bytes enter compilation.

Two independent builds agree on bodies.bin and census.json. The complete
object matches 1,254 of 1,404 bytes raw. Both object and linked body match
1,248 of 1,248 bytes outside 39 four-byte PC32, PLT32 or GOTPCREL operands
with addend -4. CIE and CFI agree, with no LSDA. The three memcpy references
resolve to a GLOB_DAT slot, including the load into RBP used at +872.
No vtable dispatch was identified. The direct u64 control also has 1,404
bytes but reverses the writer and token loads at +178 through +185. Six
unmasked bytes differ. The replay rejects truncation and checks a bit
flip in every byte, including a destination change for every masked flip.

## Helper limits

The build shares one digits symbol. The node calls 0x4301950 for token and
0x46ef580 for nonce. Both 322-byte bodies have equal CFI and the same 200
decimal-pair bytes as the build. Each differs at +277 and +278, testing
unsigned greater than 20 where the build tests at least 21. At 0x4593400
the writer load precedes the indent update in the node and follows it in
the rebuild, affecting +40 through +59. The variant end, syntax and panic
helpers agree outside their own relocations. Syntax exception metadata
remains open. Compiled versus target sizes differ for the tagged struct
(832/784), key (522/520), escape helper (554/552) and reserve (127/142).
The panic locations move by eight source lines in the profile. Nested
operands, paths, linked data and external implementations remain open.
Next check the borrowed writer load at variant entry against the existing
0x4593400 registration.

## Reproduce

Run at the repository root with cached locked dependencies and fresh output
directories. The recorded runs used identical scripts staged under work/.
The ELF reader and helper comparison come from RE-005-i3912-tagged-order-arms.
Only compilation and static inspection are required.

```sh
d=research/work-items/RE-005-i3912-pretty-finalize
bash "$d/build.sh" work/final18a
bash "$d/build.sh" work/final18b
python3 -B "$d/census.py" --builds work/final18a work/final18b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the dual comparison to regenerate the records. Initial
registration uses `python3 -B "$d/register.py"` and `make catalogue`.
