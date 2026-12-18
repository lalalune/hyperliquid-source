# RE-008 #3928 L1VoteStakes and Proposal byte visitors

Staking. Static Linux x86-64 node #115 ELF virtual addresses.
artifacts/node/115/hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base e581b217f3 plus the [EpochState checker](../RE-008-staking-epoch-bytes/).

## Evidence

Do the readers with the longer cleanup paths change the field sequence
relative to [the shorter visitors](../RE-008-staking-byte-sequences/)?
Two pairs of builds isolate the effect of retaining a consuming iterator
for the votes map, following [CValidatorStakes](../RE-008-staking-validator-stakes-bytes/).

| Record | Caller FDE and call | Visitor FDE and code | Diagnostic descriptor and bytes |
|---|---|---|---|
| L1VoteStakes | 0x327bf30..0x327da47 at 0x327cbb4 | 0x11c4090, [0x2fc6fe0,0x2fc7210) | 0x64645b0 to 0x795198 |
| Proposal | 0x30c6800..0x30c99de at 0x30c77f2 | 0x11c3a70, [0x2fba770,0x2fbaf42) | 0x64643c0 to 0x7949dc |

L1VoteStakes has two required positions. The calls to 0x2f7fe90 at
0x2fc7019 and 0x2fc7119 take lengths zero and one. The first byte
passes to 0x4224ab0. The second is zero-extended at 0x2fc70db, converted
to double at 0x2fc70e3 and stored at +32. Thus even a high bit cannot
make this conversion negative. Cleanup after a missing second position
includes the shift by five at 0x2fc718c before sized free or a tree
loop at 0x2fc71c6 calling 0x3905690. The unwind path calls 0x302dea0.

Proposal has seven invalid-length calls with counts zero through six.
The compiled positional dispatch lines up as follows.

| Position | Call site | Destination | Inferred visitor |
|---|---|---|---|
| 0, 1 | 0x2fba7fb, 0x2fba866 | 0x3809440 | title and description strings |
| 2 | 0x2fba8e2 | 0x3d4f340 | time |
| 3 | 0x2fba940 | 0x3602ae0 | votes map |
| 4 | 0x2fbab13 | 0x421a320 | proposer |
| 5 | 0x2fbab6e | 0x3c334a0 | quorum weight |
| 6 | 0x2fbab8f | 0x3b6b7c0 | category sequence adapter |

The shift and scaled addition at 0x2fbadeb and 0x2fbadef give 40-byte
rows. The tree loop at 0x2fbae26 calls 0x3908d80, shared with
CValidatorStakes despite different nominal map types. Exceptional cleanup
calls 0x3001d80. Layouts and names follow the
[vote tracker harness](../RE-008-alt-vote-trackers/). Time uses the
locked chrono NaiveDateTime. These comparisons cannot establish precise
inner types, accepted enum values, or that byte-string inputs get past
the first u8 visitor. No general decoding or voting behavior claim.

## Reproduce

Linux x86-64 repository root, rustc 1.95.0, pyelftools 0.33, Capstone 5.0.7.
Use fresh paths. build.sh stages the [action reader graph and allocator](../RE-002-node115-elf-rmp-action-readers/)
and the first 177 lines of the [staking harness](../RE-008-alt-staking-decoders/).
The staged types/src/lib.rs SHA-256 values are
`1c862f8e473b0198b821de6856dd86ea8102e5922ec786d69177c22b9473151c`
for vote and `584a9307825442bf639836561fa85ac120e116c806a0cc82c467aaeb34a5e492`
for proposal. Offline compilation only. No final link or execution.

~~~bash
p=research/work-items/RE-008-staking-vote-map-bytes
for kind in vote proposal; do
    bash "$p/build.sh" "work/$kind-a" "$kind"
    bash "$p/build.sh" "work/$kind-b" "$kind"
    bash "$p/build.sh" "work/$kind-c" "$kind" control
done
python3 -B "$p/verify.py" work/{vote,proposal}-{a,b,c} > work/vote-map.log
cmp "$p/offline.log" work/vote-map.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2fc6fe0 --stop-address=0x2fc7210 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2fba770 --stop-address=0x2fbaf42 artifacts/node/115/hl-node
~~~

## Comparison and limits

Two builds per record agree. With ThinLTO import evolution factor 0.4
fixed, removing only the extra consumer in the binary crate reproduces
the 445-byte 0x1840660 and 1,791-byte 0x18344d0 variants outside fields.
This supports a code generation explanation for the longer loops with
unchanged declarations. No original compiler flags inferred.

| Record | Raw | Outside fields | Placed | PC32 / PLT32 / GOTPCREL | CFI / LSDA bytes |
|---|---|---|---|---|---|
| L1VoteStakes | 498/560 | 496/496 | 560 | 6 / 6 / 4 | 63 / 48 |
| Proposal | 1830/2002 | 1822/1822 | 2002 | 18 / 17 / 10 | 63 / 108 |

Each is the only masked match among 52 and 6 same-size FDEs respectively.
All fields are four bytes with addend -4. Placement uses the recorded
destination minus four minus field VA and checks consistency with the
observed layout. The verifier rejects swapped destinations, omitted
masks, shifted or truncated code and low-bit flips at every byte.
bodies.bin stores unlinked bodies. census.json includes target and control
bytes and helper hashes. Regenerate with --write, then
`python3 -B "$p/register.py"` and `make catalogue`.

CFI, LSDA and personality-adjusted CIE agree. Vtable 0x64624d0 and its
Expected::fmt agree. Location 0x6473f88 agrees in suffix and line 1096
column 17 only. Five of six and ten of eleven checked helpers respectively
match outside fields. 0x3905690 has 938 bytes on both sides but 769
unmasked differences starting at +23. 0x3908d80 emits 958 against 938.
Next compare iterator inlining across codegen units. Recursive placement,
external sdallocx and _Unwind_Resume remain open. Two new qualified
windows, no credit for controls or helpers, no identity gate change.
