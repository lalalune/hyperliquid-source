# RE-007 #3920 · Clearinghouse destination limit and initial shortfall

Linux x86-64 node #115, ELF linked VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `1ea8993f74015a72e62f4db038bac89fd5754044`. Source is the
packet revision containing this file. Static offline investigation only.

Which bodies enforce the destination limit on the submit path reached from
the three compared dex-registry registration wrappers? The risk-available-margin
packet left both callers of initial_shortfall uncompared. The owned inventory
classified both as unattributed. These are two first-party candidates for
coordinator review, with no registry or gate edits.

| FDE interval | Object bytes equal | Outside relocation fields | Raw body equal |
|---|---:|---:|---|
| 0x2c03530..0x2c0379e | 526/622 | 526/526 | no |
| 0x54f3710..0x54f397e | 540/622 | 526/526 | no |

## Replay

From the repository root, run the following on Boat.

```sh
p=research/work-items/RE-007-node115-whole-dex-registry-proof
python3 "$p/verify.py" >work/whole-dex.replay
diff -u "$p/offline.log" work/whole-dex.replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) builds [deps.rs](deps.rs) as an rlib, then [check.rs](check.rs)
with that extern as a test and separately as a library object. [offline.log](offline.log)
records versions, flags, hashes, every differing byte offset and negative controls.
Only the new Rust test binary runs. The two tests exercise the early exits, panic,
both inclusive limits, clamp, wrapping sum and error payload using injected shortfall.
The compared release function calls the external dependency. Its stub and local
lookup/default stand-ins carry ABI and layout only. Error shape adapted from the
repository MIT RE-007-i3920-dex-registry-clearinghouses-wave1/ext.rs.

## Observations

- Direct calls at wrapper +0x108 bind 0x2c36770, 0x557d820 and 0x557d9f0
  respectively to 0x2c343b0, 0x55788e0 and 0x557ac40. In these submit bodies
  the calls at 0x2c3536b, 0x5579887 and 0x557bbe7 consume vector pointer/length
  pairs at +0x7c8/7d0, +0x1338/1340 and +0x7c8/7d0. These match the wrapper
  offsets. Each caller compares the output word with 0x1a2 and branches on
  inequality. This establishes static edges, not feasibility for every request.
- Both guards have matching CFI programs and LSDA call-site tables. The verifier
  reads the eight FDE records directly and resolves their pcrel fields. It decodes
  the two guards through their last byte and checks all 17 local branch targets
  per copy. The unwrap landing pad at +0x253 drops the error and resumes unwind.
  A cleanup panic reaches +0x268. The panic Location at 0x648b990 resolves to
  clearinghouses.rs line 11 column 29.
- +0x11 tests destination presence, +0x21..0x32 bypasses a matching present
  source, +0x3e checks bounds, +0x4a multiplies by 0x510, and +0x64 tests
  the niche at +0x378. The code reads +0x488, +0x490 and signed +0x4a8.
  +0xac calls 0x4716be0 (foundation IndexMap get) on +0x60. Lazy storage
  0x64fda80 has initializer 0x44e9f40 (fees PerpUserState default) and
  Once state at +0x78. +0xd7 calls risk 0x3bebd70 via 0x64e7a70 with
  selected user, +0x148 and house base in rdi/rsi/rdx. The third register
  alone does not prove a consumed third argument.
- +0xe0 is unsigned jbe. +0x117 handles zero shortfall. +0x11c and +0x126
  are unsigned ja. The 0x175 paths store a double at output +8. All three
  scalar divides read 1,000,000.0 at 0x4599a0.

## Inference and identity limits

The slice, PDI pair, house stride, lookup and risk call support attribution to
a cross-clearinghouse admission check. Exact source ownership and field names
remain inferred. For enabled distinct destinations, let C be max(current,0)
and T the wrapping sum of C and amount. T within base succeeds. Otherwise
a nonzero shortfall permits T within extended and amount within shortfall.
For nonnegative shortfall the error reports the larger of remaining base and
the smaller of remaining extended and shortfall, with remaining limits floored
at zero and units divided by one million. The ordering code models the observed
sign-bit transform. No claim about arbitrary negative shortfalls or actual
input reachability. A registration request carrying identical PDIs can bypass
the limit entirely.

The initial public-function/Option model failed to match. An internal function
with explicit source presence word, separate early exits and unsigned comparison
of transformed float bits reproduced both copies. The verifier masks only the
24 four-byte rustc PC32, PLT32 and GOTPCREL fields per copy. It checks symbol
roles, addends, decoded destinations, dynamic bindings, literal bytes, vtable
slots and Locations separately. Capstone 5.0.7 reports a two-byte displacement
for punpckldq at +0xf0, so the verifier checks the field start, instruction
end and signed four-byte value against the decoded displacement. In-memory
branch inversion and redirection to the Once GOT slot must both fail per copy.
No source or target body is patched for comparison.

At the reference revision byte-coverage.json has 476 first-party dex-registry
windows (484,274 bytes, 190 raw equal) plus 70 dependency windows. All 457
older owned starts remain registered. Of 135 historically unattributed starts
134 still lacked a registered start. Neither guard nor the three submit FDEs
overlaps any compared window. This is a bounded reconciliation only. The
Location set includes foreign inliners and misses path-free code. The two
matches add 1,244 candidate bytes, zero raw-equal bodies. No denominator follows.

Next resolve the three submit bodies (8,056 + 9,046 + 9,046 bytes), including
the request field provenance and paths reaching the guard. The other 14 supplied
leads remain uncompared here. Helper internals, full vtable contents, transitive
calls, original types, linked layout and whole-ELF identity remain open.
