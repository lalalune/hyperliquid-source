# RE-008 #3928 · JSON validator profiles in CStaking

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. Base 975676654e.
Can one concrete validator and profile model explain both JSON
forms of validator_to_profile, including the nested value reader?

## Observations

The matched StrRead CStaking caller at 0x1e91e20 calls 0x2d782d0 at
0x1e92488. The object PLT32 field at +0x669 refers to L1Map of
CValidator and CValidatorProfile. The enclosing map function differs
in length, 1809 compiled vs 1801 observed. Its sequence call at
0x2d783c1 and map call at 0x2d78505 are paired by role with fields
+0xf2 and +0x237. The second object reference goes through the GOT
where the target uses E8. No common mask for this parent.

| FDE interval | FDE | Inferred role | Raw equal | Fields |
|---|---|---|---:|---:|
| [0x28194a0,0x2819791) | 0x114c364 | sequence of pairs | 707/753 | 12 |
| [0x1dd0b30,0x1dd0ffa) | 0x10bb87c | next pair | 1118/1226 | 28 |
| [0x2793e30,0x2794154) | 0x113cf44 | JSON object | 751/804 | 14 |
| [0x1dba910,0x1dba9cd) | 0xceb470 | next value | 174/189 | 4 |
| [0x1f68480,0x1f69aeb) | 0x10c6f00 | profile reader | 5239/5739 | 132 |

* In the first pair of rows, the call fields at +0xe2 and +0x2f0
  lead to the profile reader. The key path calls 0x1e3e180.
  The second pair reaches the same profile reader through +0x13e
  and +0x98, with the key path through 0x285f6c0. The profile symbol
  and defining section agree. Both outer visitors call 0x2daddc0,
  reference “duplicate key” at 0x5f7454 and call 0x2e322d0.
* At 0x1f68480 the 17 signed entries starting at 0x5d1af4 agree
  with the compiled labels. The six fields are node_ip, name,
  description, delegations_disabled, commission_bps and signer.
  Their literals, the split 16-byte constants for delegations_disabled,
  both diagnostic templates and the descriptor at 0x64222e8 agree.
  The descriptor references “struct CValidatorProfile with 6 elements”
  at 0x5d4c20. The vtable at 0x6426a30 selects 0x27732b0, also seen in
  [the buffered readers](../RE-008-staking-buffered-profile/).
  The model defaults delegations_disabled to false and commission_bps
  to 10000. The immediate 0x2710 occurs at 0x1f68fd7 and 0x1f69494.
* The profile destructor symbol has two local copies. The next-pair
  field +0x3ed points to 0x1db4230. Both outer visitors point to
  0x27831b0. The 48 unplaced bytes agree but their linked hashes
  differ. The verifier requires distinct defining objects. Binding
  by mangled name alone would lose this distinction.

## Comparison

Build the independent state model with io-drop-ref and separate
Rows::visit_map, using the map expectation from
[the pair map](../RE-002-node115-elf-json-small-map/).
The [previous layout comparison](../RE-001-node115-p06-l1map-readers/)
used a surrogate with two strings and five words for 0x2793e30.
Here both visitors use the same concrete fields as the value reader.
Equivalent Rust types remain possible.

Two builds agree. In the five bodies above, 7989 of 8711 bytes agree
raw, all 7951 bytes outside 190 four-byte relocation fields agree,
and placing those fields using observed #115 destinations reproduces
all 8711 bytes. Compare complete CIEs and FDEs after placement,
including 279 CFI bytes and 380 unmasked LSDA bytes. The verifier
checks the cases, literal and path bytes, line and column pairs,
vtable slots, and GOT pointees. It records the original object code
and linked instruction at every field. The comparisons use target
placements and do not predict addresses independently. Shifted
starts, truncation and bit changes outside the mask fail. Flipping
one bit of each placement passes its mask and fails full equality.

Of 31 distinct in-range helper destinations, 29 match outside
their fields with matching unwind data. These compare 6081/6613
bytes raw and 6061/6061 outside 138 fields. This is a one-level
comparison. NodeIp at 0x26fd470 is 592 vs 589 bytes. The shared
builder at 0x2daddc0 is 525 vs 514. Their code and failed hashes
are retained. Grow, parse_str, the shared Expected method outside
the lane, allocator and unwind endpoints are boundaries. No new
registry or gate credit. Next isolate the builder's register and
cleanup differences, then the indirect visit_map call in the parent.

## Replay

From repository root with Linux x86-64, cargo and rustc 1.95.0,
Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7. Use the two build
directories of the [reader paths](../RE-008-staking-cstaking-reader-paths/)
or reproduce them first. No captured code or probe executable runs.

~~~sh
p=research/work-items/RE-008-staking-json-validator-profiles
bash "$p/build.sh" aa73 work/json5/o73
bash "$p/build.sh" ab73 work/json5/n73
python3 -B "$p/verify.py" work/json5/{aa73,ab73} >work/profile-paths.log
cmp "$p/offline.log" work/profile-paths.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1f68480 --stop-address=0x1f69aeb artifacts/node/115/hl-node
~~~

Use --write on the verifier to regenerate records.json.
