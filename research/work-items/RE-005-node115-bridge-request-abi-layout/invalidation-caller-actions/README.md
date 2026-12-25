# RE-005 #3917 bridge invalidation caller exception routes

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at 6cafc1295ccc6272acfe37af0d0027563637a2db. Static analysis only.

## Reproduce

From the repository root with assertions enabled

~~~sh
d=research/work-items/RE-005-node115-bridge-request-abi-layout/invalidation-caller-actions
bash "$d/run.sh" >work/actions.log
cmp "$d/offline.log" work/actions.log
~~~

Reuse the independent MIT RE-011 batch-8 probe with the RE-009
harness lockfile and offline vendor paths. Only the manifest's relative
paths change in work/. The log records two release compilations of
the probe sharing dependency artifacts, with the first objects saved
before touching the scratch probe for recompilation. The script uses
separate target directories for cold replay. Default linker, ThinLTO,
checked overflow, two codegen units, opt 3. No captured binary execution.

## Evidence

Change types: non-ui
Test results: Two equal 36-byte LSDA sections, all eight call sites checked per build. Reject three wrong pads, a changed action and unadjusted return addresses at all three active boundaries.
Proof of change: invalidation-unwind-tables excluded the 285-byte v_from caller. The 283-byte message_tokens variant permits a full comparison of the caller exception table including its action and type data.
Runtime logs: [Tool versions, SHA values, raw sections, displacements and counterexamples](offline.log).

ELF VA 0x3da7c40 through exclusive 0x3da7d5b. The FDE at
0x126a3c4 selects 0x30b978. The object PC32 pair links the function
and table to the same FDE. The complete table agrees without masks.
For ordinary return addresses use IP minus one per
RE-012-unwind-personality-inputs-115. All three nonzero landing pad
ranges end exactly at the respective return address.

| Call VA | Inferred role | Landing VA | Action |
| --- | --- | --- | --- |
| 0x3da7c8a | reserve failure | 0x3da7d31 | 0 |
| 0x3da7cf4 | iterator fold | 0x3da7d1e | 0 |
| 0x3da7d24 | partial vector drop | 0x3da7d2b | 1 |

The allocator call lies in a gap. The last four calls fall in an
explicit zero-pad row. The drop landing starts with the indirect
panic-in-cleanup call. These are static routes, with no assumption
that each call actually throws.

## Comparison limits

Text attribution uses 251/283 raw bytes with exactly eight four-byte
PLT32/GOTPCREL fields differing. See batch-8 for placement. Retain
its existing registration and its fold counterexample. The full
frame record differs in extent, 80 object bytes versus 76 target
bytes. The instruction streams from +21 agree through the last
nonzero byte at +72, followed by seven versus three zero bytes.
Both full records are retained with no aligned FDE credit. No
integrated caller and fold claim, runtime claim or gate change.
Controller candidate is shared exception data at 0x30b978 for 36
bytes if eligible. Next test whether codegen partitioning can
reproduce the caller and fold together with the shorter frame.
