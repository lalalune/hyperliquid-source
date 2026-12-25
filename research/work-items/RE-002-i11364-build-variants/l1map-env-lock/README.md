# RE-002 #11364 · Which vars_os failures release the environment lock?

Foundation, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3297e44284300f6842ed524903b20e194da1402e. Static ELF VAs.
No node execution or environment sampling.

## Reproduce

Use both existing locked builds exactly as in [the caller
comparison](../l1map-hook-env/README.md#reproduce), rustc 1.95.0
(59807616e), Python 3.12.3 and Capstone 5.0.7. Trace loads visitor
std/core then prefers rsc_g_std definitions. From repository root run

~~~sh
b=research/work-items/RE-002-i11364-build-variants/l1map-env-lock
python3 -B "$b/lock.py" >work/i11364/locks
cmp "$b/lock.log" work/i11364/locks
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

- Change types: non-ui
- Proof of change: Extends the prior getenv closure through the lock helpers and a second reader at 0x5c9a710. Compares eight shared address fields, four location structures, two path strings and two panic messages. Joins ten LSDA rows to actual calls and traces all four cleanup entries through resume.
- Runtime logs: [Offline comparison](lock.log) retains raw object and target bytes, decoded branches, complete CIE/FDE and header comparisons, LSDA, object hashes, relocation kinds and destinations.
- Test results: Two replays agree on ten full bodies, ten unwind pairs and one LSDA. Reject short code, each fixed-byte low-bit flip, each LSDA low-bit flip and shifted diagnostic data. 2,170 of 2,402 code bytes compare directly outside 58 four-byte fields. PC-relative unwind operands compare by referent.

## Observations

The two slice checks call 0x16817e0 with unix.rs locations 85:44
and 86:44. The first selects +1113, the second +1093. Both allocation
error calls use 0x141e264 but select +1113 and +1075 respectively.
The grow call selects +1058. Following local branches with returning
cleanup calls gives ten paths including both outcomes of the wake
test. These are CFG paths, with no runtime feasibility claim.

At +1058 the pair drops through 0x5c75360. Entry +1075 tests the
saved size before deallocation, +1093 joins the deallocation directly
and +1113 skips it. All reach the vector drop at 0x5c73a20 then
atomically decrement 0x64ffff0. Both drop functions reference the
same sdallocx slot as +1105. The normal wake at +1012 and cleanup
wake at +1166 use 0x5c847a0. Only the latter has action 1 with
filter -1 selecting +1174. Successful cleanup restores R14 to RDI
and resumes at 0x63f0a50.

Read contention at 0x5c844a0 references futex.rs 143:13 and calls
panic_fmt directly. Wake checks the low 30 state bits, referencing
270:9 on assertion failure via panic then the same panic_fmt. The
two helpers share syscall slot 0x64e06b8. Kind 9 retains slot VAs
for unresolved imports. The ENV_LOCK byte load uses addend +4
for lock+8, distinct from seven references to the base.

## Limits

Names follow object relocations. The grow symbol refers to another
monomorphization, so its name alone cannot assign the element type.
Prior bulk comparisons cover principal anchors. No new registration,
gate, dynamic import execution or whole-section claim. Next check
finish_grow at 0x5c8b9f0 and allocation failure convergence.
