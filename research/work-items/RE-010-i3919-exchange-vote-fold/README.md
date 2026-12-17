# RE-010 #3919 | Which vote keys survive the owning map iterator?

Exchange, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 8cb0bf479e. One complete rust-core specialization
containing exchange validation. No gate requested.

## Evidence

ELF VAs with exclusive ends. The vote_global executor at 0x28cd7a0 calls
0x27854b0 at 0x28d2835. At 0x278550f that collector calls 0x2cfcf00.
Its call at 0x2cfcf3e enters the Vec collector 0x237d110..0x237d7f1.
Both E8 references to **0x294c420..0x294c647** in .text come from that
function, at 0x237d135 and 0x237d3aa. The verifier checks the chain and
the FDEs, including both sites. Indirect callers remain possible.

At 0x294c447 the first word selects the ring when equal to 2. This
agrees with the [owning iterator](../RE-010-i3912-l1map-iterator-drops/README.md).
On that path 0x294c4b5 compares a string length to 100 and branches
above. After the tree path joins at 0x294c592 the comparison at
0x294c597 branches at 101 or above. The accepted row moves the owned
string and a single byte at +24. A rejected key is freed if allocated.
The residual slot is dropped unless already tagged 0x1a2 and receives
tag 0x158 even on the cleanup path. This supports a byte length limit
on the key. The byte's domain and the original Rust type names remain
unknown. This code does not establish numeric parsing or a limit on the
number of map entries.

## Implementation and comparison

The MIT probe collects Result rows into the existing L1Map stand-in.
It uses the short-string pattern from the
[number parser probe](../RE-010-i3912-vote-global-number-parsers/ext/src/lib.rs).
ManuallyDrop and a separate opaque destructor model a 112-byte, 16-byte-aligned
error carrier with an out-of-line release. Only TooLong is constructed
here. Payload shapes cannot be uniquely recovered. A probe with just
the wide and unit variants emitted 282 bytes. Several alternatives to
the String payload, including a vector, gave the same 551-byte result.

Two independent build directories give the same STT_FUNC and RELAs.
536/551 bytes agree raw and 535/535 outside the four 4-byte operands.
Placing each field as destination minus field VA minus four reproduces
551/551 bytes. The destinations are observed bindings. Placement does
not independently predict the link layout.

| Offset | Relocation | Symbol role | Destination |
|---|---|---|---|
| 0x139 | PLT32 | BTreeMap owning iterator dying_next | 0x2441910 |
| 0x1c2 | GOTPCREL | sized free | 0x64df4a0 → 0x635de30 |
| 0x1d1 | PLT32 | Error drop | 0x29ec3c0 |
| 0x223 | PLT32 | _Unwind_Resume | 0x63f0a50 |

The 20 LSDA bytes agree including the cleanup interval [461,469) landing
at +526. The object has four extra trailing DW_CFA_nop bytes after the
matching instruction stream. The complete 32-byte zPLR CIE agrees after placing the PC32 reference
at +19 to 0x64efa28. Its object slot references rust_eh_personality by
ABS64. The corresponding RELATIVE resolves to 0x5cad7b0, consistent with
the [standard library comparison](../RE-002-node115-std-vtable-link/linked-comparison.json).
Placing the CIE back-reference and the two PC32 operands for code and
LSDA matches all 76 bytes between the length and the extra padding.
Shifting the slot by eight bytes or the CIE, LSDA or FDE by four breaks
the comparison. The full FDE still differs in length (84 versus 80). There are no other data or vtable operands in this fold.
The helper implementations remain outside this comparison. The observed
error drop address agrees with the [shared destructor](../RE-012-info-error-cleanup-115/README.md).
The vote probe's own 938-byte dying_next has different block order at
0x2441910. The existing sysroot registration remains the only candidate.

Changing the source limit to 99 changes exactly +152 (100 to 99)
and +378 (101 to 100). Thus the boundary key of 100 bytes changes
outcome on both paths. The placed comparison rejects a bit flip in
each byte, each changed symbol and both one-byte extent changes.
census.json retains raw target bytes, the negative build, bounds,
call sites and the failed parent candidate. The parent SpecFromIter
is 1,378 bytes against 1,761 with the same two fold references in
the object. It receives no match credit. Next resolve why this build
outlines the iterator drop in the parent's unwind path. Repeating the
cargo command with -Cllvm-args=-inline-cold-callsite-threshold=165
or 170 gave 1,458 and 1,864 bytes respectively, missing the target.

## Reproduce

From the repository root on Linux x86-64, Python 3.12.3, pyelftools
0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2). census.py invokes cargo
+1.95.0 rustc offline and locked, release opt-level 3 with overflow
checks, ThinLTO, 16 codegen units, five jobs and saved objects. The
linker ignores unresolved opaque helpers. No built or captured binary
runs. Use --save only to regenerate the archive.

```sh
p=research/work-items/RE-010-i3919-exchange-vote-fold
python3 "$p/census.py" >work/vote-fold.log
cmp "$p/offline.log" work/vote-fold.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x294c420 --stop-address=0x294c647 artifacts/node/115/hl-node
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

## Registration

Register only the fold, as a rust-core dependency. Use
tools/register_census_delta.py in a temporary registry, merge the new
prefix with dep-rust-core-02 via tools/shard_byte_windows.py and retain
the corresponding evidence digests via byte_windows_io.replace_windows.
Regenerate with make catalogue.

At 32eda42c3e the catalogue blocked this registration because the
shared index still pinned the pre-integration records.json for
RE-007-i3916-risk-tier-by-leverage. Running that packet's verify.py
twice-build comparison and sha256sum -c on its manifest confirmed
the current record. Comparing with records-before-integration.json
showed only a Rust symbol hash change. Refreshing the shared digest
via replace_windows preserves the risk interval, bytes and evidence.
