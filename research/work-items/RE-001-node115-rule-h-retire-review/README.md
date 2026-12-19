# RE-001-node115-rule-h-retire-review: are the 38 other rule (h) verdicts of RE-004-node115-rule-h-retire right?

- Component ID: assets (the 39 twins of RE-004-node115-rule-h-retire); issue #11355, item "Review the other 38
  verdicts of `RE-004-node115-rule-h-retire`".
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`; static
  reads only, nothing executed).
- Source commit / reference commit: origin/main cc5c7fb130 plus PR #12105 (registry state read at that point).
- Claim status: observation (verdicts, extents, bytes); inference only where marked.
- Scope included: the 39 twin / reference pairs frozen in `../RE-004-node115-rule-h-retire/pairs.json`.
  Excluded: no window is added, removed or re-sourced; no gate changes.

## Question

RE-004-node115-rule-h-retire (`check.py`, depth 2) called all 39 twins different from their reference window.
#11355 found one of them, 0x5afb3b0, wrong: `check.py` reads 64 bytes at every data referent, past the end
of a 24-byte panic Location. The other 38 verdicts read data the same way. Which of them still hold when an
object ends where it ends?

## Method

`verify.py` compares each pair with `RE-001-node115-exact-copy-registration/equiv.py` at its depth 6: an
object ends at the next address that a relocated word or a RIP-relative LEA names, a LEA into `.text` is
compared as a function (bytes outside its own operand fields, then its fields one level down), and every
differing field is listed, not just the first. It records the registry window covering each twin today, and
for the twins that are `node115-dcopy-*` windows whose source twin is the RE-004 reference, it checks that
`differing.json` lists the same differing field offsets. It then re-derives from the bytes why `check.py`
parted from `equiv.py`, and runs `check.py`'s own `Cmp` on the same callee pairs.

## Observations (`offline.log`, `review.json`)

| | pairs | bytes |
|---|---:|---:|
| reviewed (39 minus 0x5afb3b0, already corrected in #11355) | 38 | 28,883 |
| `equiv.py` confirms different | 36 | 28,099 |
| `equiv.py` finds a copy: false negatives of `check.py` | 2 | 784 |

- All 39 twins equal their reference outside operand fields, with the same field layout.
- The 36 confirmed differences do not depend on where an object ends:
  - 17 alt-decode2 twins (`visit_seq` of the `alt_state_decode` quantity visitors, 392 B each, reference
    0x25cdde0): the method of the 32-byte vtable at site +0x87 loads another format pieces object at its
    +0x25, `u64 for NtlPriv` (0x439d67), `u64 for SzPriv` (0x433b2a) or `u64 for BigNtlPriv` (0x448f92), where
    the reference's method 0x25eba20 loads `u64 for WeiPriv` (0x43df38). The difference lies inside the
    18- and 19-byte objects (+0x5 or +0xb).
  - 19 others differ in a callee whose bytes differ outside its operand fields: alt-decode5 0x3083660 (15
    fields, a 56-byte callee 0x30273d0 vs 0x189f500) and 0x4bda270 (0x47e2390, 965 B vs 0x180ac80, 783 B);
    the rmp serializer twins (callees 0x57ce100 735 B vs 0x25e7670 713 B, 0x57cf860 1,201 B vs 0x25e8750
    1,184 B, and others); b16 0x54c8980 (0x54c5f30 vs 0x54c64a0, both 1,383 B); b5 0x5a00b00 (0x57e1600 842 B
    vs 0x277e390 755 B) and 0x5a00cc0 (0x57e1600 vs 0x3d57b80, both 842 B); wei-settle 0x55debb0 (0x55e16d0
    8,338 B vs 0x2c62820 8,258 B).
- The 2 false negatives are alt-decode2 0x41fbd60 and 0x4d61a50. Their vtables 0x6482cb8 and 0x649a878, like
  the reference's 0x6431d50, are 32 bytes: drop null, size 0, align 1, one method. The methods 0x4228e40 and
  0x4d9c730 are copies of the reference method 0x25eba20 and load the same pieces object 0x43df38
  (`u64 for WeiPriv`). Every other field is equivalent at depth 6.
- Two ways `check.py` read past an object produced its "different":
  1. Vtables. It reads 8 words at the vtable; words 4 to 7 are the next vtable. On the reference side that
     next method is 0x25ebbb0, which loads `i64 for SziPriv`. This is the "reference loads `i64 for Szi`" in the
     RE-004 README.
  2. Function pointers. A RIP-relative LEA of a `.text` address is read as 64 bytes of data. The method's +0x19
     LEA names 19-byte functions (0x46dd7f0, 0x5616320 vs 0x24a7c50) that name the same GOT slot. Of their 64
     raw bytes, 4 differ inside the RIP displacement and 32 lie past the end. The +0x9a callee 0x2f7fe90 vs
     0x17fbb40 (93 B each) takes the address of 16-byte functions 0x452a050 vs 0x2d49fb0, whose bytes differ
     only past the end (24 bytes). So `check.py`'s `code_copy(depth 1)` is False for 0x4228e40/0x25eba20,
     0x4d9c730/0x25eba20 and 0x2f7fe90/0x17fbb40, while `equiv.py` finds all three copies.
     The +0x9a "code-different" site in 16 alt-decode2 examples of `verdicts.json` is this artefact; it does
     not change those windows' verdicts, which rest on the pieces objects above.
- Registry today: every twin is covered over its full extent. The 19 alt-decode2 and 2 alt-decode5 twins are
  `node115-alt-decode7-*` windows sourced from `RE-008-alt-global-votes/bodies.bin`; 0x41fbd60 and 0x4d61a50 carry
  the `WeiPriv` visitor label there. 12 twins are `node115-dcopy-*` windows and 0x5afb3b0 is
  `node115-xcopy-5afb3b0`. All 13 copy records use the RE-004 reference as their twin, and their
  `differing_fields` offsets agree with the fields found here (none for the xcopy). 5 rmp-w3 twins are windows of other packets (i3912 serializers, abci state maps,
  risk raw tier).

## Inferences

- 0x41fbd60 and 0x4d61a50 are duplicate instances of the `WeiPriv` visitor whose reference is 0x25cdde0, not
  another quantity type. Under rule (h) they could have kept their alt-decode2 windows.
- The RE-004 README sentence that lists 41fbd60 and 4d61a50 among the five twins that "load other type names"
  is wrong for those two; for 41fb6d0, 4d61300 and 50b3910 it holds (`NtlPriv`, `NtlPriv`, `SzPriv`).

## Implementation and comparison

No Rust implementation and no registry change: both false negatives are already registered by
RE-008-alt-global-votes, so no byte credit moves. `../RE-004-node115-rule-h-retire/README.md` gets a correction
note; its `check.py`, `verdicts.json`, `retired.json` and original text are kept unchanged.

## Results and limitations

- 38 of 38 reviewed: 36 confirmed, 2 false negatives (784 B), 0 unresolved. Machine-readable in
  `review.json` (`summary`, and per pair `differing_fields` as field offset, twin referent, reference
  referent, reason).
- `equiv.py`'s limits apply: object ends are inferred from named addresses, depth 6, absolute and TLS
  immediates are compared as plain bytes.
- No gate is requested.

Next question: the issue's remaining rejected twins (`rejected` in `strict.json`) whose own twin is a single
unmatched body.

## Reproduce

```sh
P=research/work-items/RE-001-node115-rule-h-retire-review
python3 $P/verify.py --json $P/review.json   # about a minute; exit 1 if a stated result fails
python3 -m unittest tests.test_rule_h_retire_review_115 -v
```

Python 3.12, capstone 5.0.7, registry at the commit above. `offline.log` holds the output.

## Files

- `verify.py`: the review and its assertions; `--json` writes `review.json`.
- `review.json`: summary and per-pair records.
- `offline.log`: output of the run.
- `MANIFEST.sha256`: digests of the files above.
