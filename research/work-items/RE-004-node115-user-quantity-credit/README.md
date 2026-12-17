# RE-004 #3908 | When does 0x3bfac10 admit a new user and update a quantity?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assets, base a66a6f08cf34e2929a99b5ca30d481b3ab3db4f5. Static partial result.
Independent MIT Rust in probe.rs uses the existing RE-008-node115-l1map-entry-layouts
map (source digest checked at build time). No captured code executes.

## Reproduce

From the checkout root on Linux x86-64 with rustc 1.95.0, Python, Capstone
and pyelftools. Exact observed versions and rustc argv are in comparison.json.
No Cargo dependencies. The verifier builds twice in fresh directories under
work/, links the anchor in main.rs for ThinLTO and reads the post-LTO object.

```sh
d=research/work-items/RE-004-node115-user-quantity-credit
python3 -B "$d/compare.py" > work/credit-report
cmp work/credit-report "$d/offline.log"
rustc +1.95.0 --edition=2024 -Copt-level=3 -Coverflow-checks=yes --test "$d/probe.rs" -o work/credit-tests
work/credit-tests
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3bfac10 --stop-address=0x3bfaeba artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x420bdc0 --stop-address=0x420bfab artifacts/node/115/hl-node
readelf -rW artifacts/node/115/hl-node | grep -iE '^0*(64e7a58|64e5130|64df770|64df9f0|64e4ea8) '
```

## Evidence

All coordinates are ELF VAs. The RE-004 mapped inventory bracketed this
682-byte FDE. RE-001-node115-loc-edge-3bfae37 resolved its bounds failure
and RE-008-node115-l1map-entry-layouts matched the outer entry helper.
Here the complete caller [0x3bfac10, 0x3bfaeba) has three RIP-relative
indirect callers via RELATIVE slot 0x64e7a58 at 0x2c01c41, 0x54effc3
and 0x54f1593. Each call boundary decodes from the caller FDE. The scan
covers FF 15 in .text only. See comparison.json for raw bytes, all
17 external references, callee extents and the three Location records.

* 0x3bfac37 passes base+0x550 and the second argument to 0x3cd5840.
  Tag 1 takes the occupied path, bypassing the check at 0x3bfac61.
  Otherwise a zero word at +0x5e0 skips the call. A nonzero word passes
  +0x5b0 by address, the fifth argument, the word and +0x5e8 to
  0x420bdc0 via 0x64e5130. AL zero returns false before insertion.
  That helper divides two clamped millisecond values by the word,
  resets the counter to one on a later bucket, otherwise increments
  with saturation, writes the timestamp and returns counter <= limit
  (0x420bf5b..0x420bf95 and the short divide path). Even a refusal
  can change limiter state. The external call is stubbed in the comparison.
* Both vacant branches pass the four words [0,8,0,0] to an insertion.
  The tree route at 0x3bfacfd passes 56 bytes of vacant entry state to
  0x3710500. The ring route at 0x3bfadaf passes a 20-byte key and
  the four words at row+24 to 0x4548730. The occupied tree value lies
  at node+32*index. The ring checks index < length before selecting
  data+56*((head+index) mod capacity)+24. The bounds failure passes
  "Out of bounds access" and base/src/l1_map/entry.rs line 64 column 17.
* 0x3bfade1 tests 0x64f01d8. Nonzero takes the std Once path via
  0x64df9f0 with state 0x64f01c0, vtable 0x63fe250 and Location
  0x63fe278. Then 0x3cd0da0 receives the selected map and third argument.
  0x3f14f20 produces a mutable word pointer. Adding argument four uses
  unsigned carry at 0x3bfae0a. Carry calls 0x4524e40 via 0x64e4ea8 with
  kind zero and l1/src/qtys/mod.rs line 835 column 1 before storing
  u64::MAX. Both normal and overflow stores return true, including a
  zero increment.

## Implementation and comparison

The user, credit, time and key names are inferences from the above offsets
and call graph. The probe uses a 20-byte key and nested u64 map. The
initializer payload and ledger gaps are opaque. The sink module supplies
ABI boundaries. Its admission response in the Rust tests is controlled
by the limit. Two new Rust tests and two imported map tests pass, exercising
real ring and tree storage, independent keys, refusal, zero and saturation.

The raw 684-byte compiler STT_FUNC differs in size, with just 46 equal
positions over the common prefix. No byte masks, placement or registration.
Rust hoists outer entry fields before the tag branch and saves more registers.
An earlier build with separate tree and ring wrappers reached 682 bytes but
still differed in its prologue and loads. Equal length alone is insufficient.

tools/x86_115.py interprets both instruction streams. For the object only,
compare.py resolves decoded operand roles from compiler relocation kinds,
symbol families, order and addends. Raw bytes stay unchanged. The bindings
for anonymous data are comparison assumptions. Each hook checks arguments
and supplies an abstract result, including both admission outcomes, a ring
or tree entry, the inner word pointer and the Once slow path. The hooks
omit allocation, actual map lookup, clock conversion, initialization,
alert effects, unwind and all other callee internals.

1,344 normal combinations cover occupied/vacant, both representations,
wrap and non-wrap, disabled/enabled, allow/deny, cold/warm and seven
addition boundaries. Four further controls inject index == length or a
null tree insertion result (including its ring fallback). These probe
defensive paths without asserting valid Rust can construct such states.
All 1,348 traces agree with the separate expected call order, result and
amount. They cover all 153 target and 150 compiler instructions across
24 distinct call sequences. Eight one-byte mutations change tag selection,
period bypass, admission polarity, bounds, stride, Once polarity, carry
and saturation. The report records each first failing fixture index.

## Results and limitations

No acceptance gate or identity credit. Data placement, the full initializer
and vtable, helper identity, linked CFI, reachable state invariants, asset
units and system-wide effects remain open. Next compare the outer entry
move across codegen units to recover the target's deferred payload loads.
