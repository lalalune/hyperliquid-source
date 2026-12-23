# RE-012 #3921 Info API role-cache lock profiles and unwind order

Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component info-api. Base 46d5510fca8b22c8773e6117f0fb7e6981d2dfec.

## Reproduce

At repository root with rustc 1.95.0, Python 3.12.3, Capstone 5.0.7
and binutils 2.42. Only the independent Rust fixtures run.

```sh
make fde-index
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-lock
bash "$d/check.sh" | cmp - "$d/offline.log"
```

## Evidence

ELF VAs. The previous packet checked the drop destination at
0x2505b34. This packet resolves which caller-owned objects survive
each construction stage. offline.log retains the FDE, LSDA, selected
instructions, target-derived traces, Rust outputs and failing controls.
The PC-relative references at FDE 0x111d118 identify the complete
0x25055d0..0x2505b68 body and LSDA 0x224644. Replay decodes all 15
call-site ranges, checks call coverage except the final cleanup panic,
and follows landing-pad branches using the label length and bpl.

Both role initializers pass info_handler_user_role_cache. The two
factory calls at 0x250591c and 0x2505979 reach 0x47721f0 through
0x64e5c00. ECX is 1 then 0. The format argument at 0x4772241 uses
0x64eb1a0 to select 0x4770c30. Its conditional move selects write
or read and OR with four sets the length. Thus the first result at
rsp+0x400 is the write profile. The template at 0x434d59 supplies
the fixed text and two argument slots. These shared functions already
have transport comparisons.

The two inputs start with 0x8000000000000001 at +0x80 and +0xa0.
On this path the comparisons at 0x2505715 and 0x250584d bypass clone
helpers. If the write call unwinds, 0x2505ae2 reaches cleanup with
bpl set. If read unwinds, 0x2505ace drops the write profile, clears
bpl and skips both original input drops after cache destruction.
Passing the originals by value to read explains the difference.
The label allocation is freed only for nonzero length. The two copy
failure probes model unwinding from allocation error handlers, without
assuming that an allocation failure actually unwinds in production.

## Implementation and comparison

lock.rs uses Rust guard lifetimes and panic injection. The name,
context, cache, profile and input handles record caller-visible drops.
ManuallyDrop models the transfer out of caller ownership for inert
markers only. No real allocations or locks are transferred by that
operation. The empty label is a synthetic branch control. The actual
callers both supply 28 bytes. Debug and optimized probes each matched
five nonempty and three empty-label traces and both formatted names.
Retaining the two inputs changed exactly both read-failure traces.
Inverting modes changed both names. All missing-cache controls failed.

Both binaries independently emitted the complete 36-byte template,
including its terminator, raw equal with no masks. Each rejected 36
single-byte mutations. Controller candidate 0x434d59..0x434d7d,
SHA-256 859d91c87f9cf158a10f96f05ae358b30f2435de1a997c31681d831509f40776.
No overlap in base data-coverage.json. No new text denominator.

## Limitations

No full wrapper byte comparison, helper-internal ownership, runtime
failure, double panic, vtable or identity gate claim. The preceding
base checks reported an exchange source pin mismatch and stale
components.json. Next resolve the construction and drop pair at
0x154c700 and 0x15516f0 for the +0x108 context.
