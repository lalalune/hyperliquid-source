# RE-002 #11390 · Map comparisons inside both vote iterators

Component `foundation`, dependency `rust-alloc`. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `c9484223e64e4008776e7a19c0bedde4dff8e999`. All addresses are ELF VAs.

## Result

The [earlier comparison](../RE-002-node115-alloc-p03-vote-next-candidate/README.md)
left the switch tables, callees and exception tables unchecked. The
caller edges at 0x1cf7452 and 0x356f382 reach 0x26707f0 and 0x364fda0.
In each copy, moving one inlining boundary in the probe brings 13
`L1Map::eq` callees into agreement. Following their calls exposes
a wrong key width in the probe's TT scalar map.

**The two parents remain partial.** In all four builds, each unplaced
7,036-byte parent reproduces the archived compiler output. Each has
6,782 of 6,808 fixed bytes equal to #115. The 26 differences in the two
user-vector comparisons at +0x810 through +0x8b5 remain unmasked.
No target bytes go into a build. No registration or gate change.

## One build, two levels of calls

[build.py](build.py) makes fresh copies of the existing two-crate
probe, its local base types and its lock. The original inputs are
unchanged. [audit.py](audit.py) follows each call's compiler relocation
by symbol into the same build, then independently decodes the target's
destination. It never chooses a callee by resemblance to a target body.

| Build | Map equality sites matching per parent | Scalar iterator result |
| --- | ---: | --- |
| Original probe | 0 of 13 | Outer functions have different extents |
| Iterator boundary, original u64 index | 13 of 13 | 161 fixed differences in 2,028 bytes |
| Same boundary, two-variant scalar key | 13 of 13 | All fixed bytes equal |
| Same boundary, plain u8 key | 13 of 13 | All fixed bytes equal |

The iterator build leaves the two map representations intact. It lets
the tree iterator advance inline and moves the out-of-line call to
the comparison of two iterators, as suggested by the
[iterator work](../RE-001-node115-foundation-l1map-iter-eq/README.md).
The 13 outer sites lead to 11 distinct inner functions in each copy.

### Why the scalar key matters

Entry 89 of the first switch leads to +0x298. Following direct branches
until the shared match and mismatch exits reaches the two map calls at
+0x11c7 and +0x11dd, with arguments at +0x38 and +0x58. The second
call is the only affected comparison. Its two paths are

| Parent | Map equality | Iterator equality |
| --- | --- | --- |
| 0x26707f0 | 0x2e39550 | 0x26c01b0 |
| 0x364fda0 | 0x3d23030 | 0x4537ac0 |

The 64-bit index gives the tree node length at +0x272. A byte key
moves it to +0x21a and changes the key loads. Both versions still
emit a 2,028-byte function. The one-byte control cannot identify
the enum by itself. The independent [TT scalar writers](../RE-010-i3912-tt-scalar-map-writers-115/README.md)
supply the two spellings and their order. The named checkpoint reader
also uses `ReferencePrice` for this field. These are source inferences.

### Scope of the audit

* Each parent has 57 unfilled four-byte fields. Three refer to tables
  of 113, 18 and 6 entries. All 137 destinations match their relative
  block offsets. The other fields comprise 30 GOT operands, the resume
  trampoline and 23 internal call sites. Both parent unwind records
  agree including all 11 call sites in each exception table.
* The [scalar build records](edges.tsv) give every internal call by
  displacement field offset. Per parent 19 sites lead to 18 distinct
  matching direct functions (6,573 bytes). The 11 distinct iterator
  comparisons add 19,673 bytes of already studied code per copy.
  Equality here means the same extent, equal bytes outside compiler
  relocation fields and equal unwind records under the repository
  comparator. These figures are not incremental coverage.
* The comparison also checks the nested seven-entry validator switch,
  links shared across normal and cleanup paths, and the 98 operands of
  the 11 iterator comparisons per copy. Ten reach bcmp. The other 88
  form 44 pairs of unwrap failures and matching file, line and column
  records. Addresses and dynamic imports are observations from #115.
* Four sites per parent still have a size mismatch. They reach outcome
  equality, the vote-key destructor and two calls of the value
  destructor. The same 154-byte value drop in the probe reaches a
  362-byte counterpart in one copy and 276 bytes in the other. The
  value remains a layout stand-in. The next question is which map
  drops each of these two callers inlines.

Raw equality in the scalar build, counting each destination only
once within each column and row, before excluding any fields:

| Parent | Parent / 7,036 | Direct / 6,573 | Iterator / 19,673 |
| --- | ---: | ---: | ---: |
| 0x26707f0 | 6,804 | 6,451 | 19,281 |
| 0x364fda0 | 6,805 | 6,464 | 19,281 |

The direct denominator covers only the 18 functions with equal fixed
bytes, excluding all three distinct different-length destinations.
There are 124 bytes of compiler fields in those 18 functions and 392
in the 11 iterator functions. The same compiler body can serve multiple
addresses. Nothing here establishes an independently linked image.

## Reproduce

From the repository root on Linux x86-64, use Rust 1.95.0, Python 3.12
and Capstone 5. The existing release profile uses four codegen units,
ThinLTO, overflow checks and opt-level 3. [offline.log](offline.log)
records one full Linux run. A second fresh series reproduced the same
46 records, also checked on Windows against Linux objects. The verifier rejects a wrong addend at each of the
137 parent switch entries and a crossed TT map call in each copy.
The captured image is only read as ELF data. No compiled probe runs.

```sh
p=research/work-items/RE-002-i11390-vote-iterator-maps
out=$(mktemp -d)
export CARGO_NET_OFFLINE=true
unshare -Urn python3 -B "$p/build.py" "$out"
unshare -Urn python3 -B "$p/audit.py" "$out"
```
