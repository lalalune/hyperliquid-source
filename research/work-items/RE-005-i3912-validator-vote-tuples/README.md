# RE-005 #3912 · ValidatorL1Vote MessagePack tuple buffering

Component action-wire, dependency vendored-crates. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 69bba5c980. Which tagged tuple writers do the G, C, P and Q
arms share, and what sizes do they allocate?

## ELF observations

All coordinates are virtual addresses. census.json records the two
dispatcher blocks, the four calls in each vote payload, FDE records,
object relocations and resolved operands. Each dispatcher passes +8
and loads Action, ValidatorL1Vote, type and validatorL1Vote. Each
tuple call supplies one byte of key text in the order below.

| Profile | Dispatcher and site | Payload | G, C, P, Q calls |
| --- | --- | --- | --- |
| Named | 0x36b1600 at 0x36b301a | 0x46d0470 | 0x46d05ad, 0x46d0681, 0x46d074d, 0x46d0821 |
| Owned | 0x36b3f80 at 0x36b599a | 0x46cde00 | 0x46cdf3a, 0x46ce00e, 0x46ce0da, 0x46ce1ae |

* FDE 0x12c19ac covers [0x471c8e0, 0x471cb0a). The named writer
  sets length two at +48, calls 0x3d4f6d0 at +53 and branches on
  failure at +67. It calls 0x41b1ac0 at +120. The string calls at
  +153 and +242 go to 0x41c6110 and 0x41c6610 respectively.
* FDE 0x12c1a00 covers [0x471cd40, 0x471cf7a). The owned writer
  compares capacity and length at +31. Equality branches to +432
  with a reserve call to 0x43bd910 at +457. It writes fixmap 0x82
  at +56 and calls 0x41b54b0 at +115. Both string calls at +148
  and +212 go to 0x41c6610.
* In the second string path each checks a u32 count against its
  maximum (+261 named, +231 owned). Overflow goes to +477 or +493
  with location 0x6481ff8. Both builds resolve rmp-serde src/encode.rs
  line 525 column 17, with different path prefixes from the node.
  The allocation size at +330 or +300 is fixed at 128 bytes. Null
  reaches an error call with alignment eight. Success writes capacity
  two, allocation pointer, zero length, map state and the name pair.

## Interpretation and comparison

The two entries in the outer map and the two buffered tuple elements
are independent counts. The allocation agrees with two 64-byte serde
Content values. Compare the 80-byte named field entries in
RE-005-i3912-csigner-variant. The profile names describe the writer
types used by driver.rs. It models just the four tuple arms using the
types from src/node115-alt-trading-action-serialize. Retain supplies a
variable key length to keep the method general. It makes no claim
about another vote or Action. The probe inlines the payloads and
checks four corresponding key loads and calls per writer.

Both modes together in six codegen units recover both bodies. A named
probe alone with nine units had folded the final two cleanup tests
and reached 549 bytes. The paired seven-unit control reproduces the
short lengths 549 and 565. build.sh uses the isolated serde 1.0.229
profile from RE-005-i3912-csigner-owned-variant, with inline controls
on field, variant, end and constructors and a question-mark expression
for nested boxing. It leaves vendor files unchanged. The original
compiler profile remains unknown.

Two clean builds agree. The named object matches 510/554 bytes raw,
the owned object 526/570. Both unlinked and linked comparisons match
all 1,036 bytes outside 11 four-byte PC32, PLT32 or GOTPCREL operands
per function, each with addend -4. census.py checks destinations,
GOT entries, the unwind PLT symbol and the panic location. It flips
one bit per byte, checks changed destinations inside masks, rejects
short and long bodies and tests the capacity, overflow and allocation
branches. CIE and FDE match excluding personality displacement, CIE
distance, initial PC and LSDA displacement. The complete 31 and 32
LSDA bytes agree. No vtable call identified in either extent.

## Limitations

The 532-byte string writer, 142-byte reserve, allocation error and
overflow panic match outside their own relocations. Lengths differ
for map length (713/672), both entry helpers (219/222), named string
(1270/1271), malloc (194/178) and deallocation (165/152), node/build.
The 1,439-byte personality, nested bindings, helper unwind, caller
identity and global placement remain open. No execution, first-party
credit, twin reuse or gate change. Next compare the payload buffering
and field cleanup at 0x46cde00 and 0x46d0470.

## Reproduce

Run from the repository root with cached locked dependencies, GNU
binutils and pyelftools. The static reader is shared with
RE-005-i3912-tagged-order-arms. offline.log uses the same packet staged
in work/lane28/tuple. Use fresh build directories.

```sh
d=research/work-items/RE-005-i3912-validator-vote-tuples
bash "$d/build.sh" work/lane28/aa
bash "$d/build.sh" work/lane28/bb
python3 -B "$d/census.py" --builds work/lane28/aa work/lane28/bb
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Add --write to the paired check to regenerate bodies.bin and census.json.
Initial registration uses `python3 -B "$d/register.py"` and `make catalogue`.
