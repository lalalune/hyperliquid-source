# RE-010 #3920 · Which permission set admits haltTrading?

DEX registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base deee1c1b9f3eb5912c881a6dbfc45684dd851662.
src/node115-hip3-disabled-record/comparison/admission_permission.rs
connects the [gate](../admission-gate/) to the existing independent
[RE-001 Rust model](../../RE-001-i3920-hip3-check-and-subdeployers/subdeployers.rs).

## Reproduce

From repository root with fresh work names and parent offline inputs.
Only locally compiled Rust runs. Python assertions required.

~~~sh
q=research/work-items/RE-010-node115-exchange-halt/admission-membership
for i in A B; do
  python3 -B "$q/check.py" resume-members-$i >work/members-$i.log || exit 1
  cmp "$q/offline.log" work/members-$i.log || exit 1
  python3 -B "$q/compare.py" resume-perms-$i >work/perms-$i.log || exit 1
  cmp "$q/compare.log" work/perms-$i.log || exit 1
  for f in "$q"/*.hex "$q"/bodies.json; do
    cmp "$f" "work/resume-perms-$i/${f##*/}" || exit 1
  done
done
(cd "$q" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path src/node115-hip3-disabled-record/Cargo.toml
~~~

## Evidence

[Static replay](offline.log) includes tool versions, flags, fixture hashes,
target instructions and visits. ELF text at VA minus 0x1000. In dispatcher
0x2c47660..0x2c4d2e9, 0x2c48594 passes schema+0x50 to 0x469e170..0x469e2d2.
The previous callback supplied a boolean. Here the interpreter follows
that call and both nested search functions, including the 0x469e271
indirect comparison via imported memcmp slot 0x64dfb50 (unsigned
lexicographic hook). It follows child edges at 0x469e2b0 and returns
through the caller's PDI and deployer handoff on success.

Two synthetic layouts hold ordered keys 11, optional 12, 13, 0.
The deque wraps from slot 7 to 0 in capacity 8. The alternative uses a
single map leaf with count at +0x112, selectors at +0x114 and 24-byte
values from +8. Non-halt keys always contain the caller. The selected
set is missing, empty or a root with separator 13 and two six-key leaves.
Rust builds logical sets independently. No allocation shape is compared.
Cases cross PDI 0/1 in row one, 27 deployers, three single-byte caller
changes or owner equality, two containers and four permission fixtures.

## Implementation and comparison

Two builds agree on all 1,728 records. There are 432 owner bypasses,
52 delegated successes and 1,244 denials. Changing the Rust key to
SetFeeRecipient falsely admits 1,244. Changing the target selector
changes all 1,296 delegated observations including selector bytes.
Forcing the positive return to zero changes 52. The [first trial](initial-control.log)
with modes 0..2 missed truncation to 19 bytes. Added mode 3 retains
the first 19 bytes and changes the last byte of each stored identity.
Truncation now changes 52 decisions.

The separate [compiler experiment](compare.log) uses the existing
RE-001 source with 16 codegen units. [Body records](bodies.json) identify
compiler-only hex, digests, labels and relocation offsets. PLT32 references
select the exact search specializations. Both rust-alloc dependencies
reproduce raw, 368/368 at 0x35bf6c0 and 793/793 at 0x4552d70.
These already have evidence. No duplicate credit. The outer function
emits 370 versus 354 bytes. Disabling tail duplication during placement
gives 211/354 raw and moves the deque operand from target +0x7a to
+0x6f. No masks, placement claim, registration or full gate.
Parent hooks other than permission remain. Schema construction and
permission updates are outside scope. Next join admitted dispatch
to stake and set mutation in one continuous observation.
