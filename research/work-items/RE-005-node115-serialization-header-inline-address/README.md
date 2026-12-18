# RE-005 #3929 · Concrete header reader at 0x2cdc130

Serialization, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference ad0edbf8ef. Does a separately compiled 20-byte address read
allow the lower header decoder to share the target's error cleanup
and address stores? The complete reader qualifies after relocation
checks. Component identity remains open.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33, rustc 1.95.0 (59807616e) and the same offline
Cargo cache as the [header pair](../RE-005-node115-serialization-header-pair/README.md),
run

    p=research/work-items/RE-005-node115-serialization-header-inline-address
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    python3 -B "$p/replay.py" > work/header-concrete.log
    cmp work/header-concrete.log "$p/offline.log"
    python3 -B "$p/release.py" > work/header-release.log
    cmp work/header-release.log "$p/release.log"
    python3 -B "$p/inventory.py" > work/header-inventory.log
    cmp work/header-inventory.log "$p/inventory.log"

Initial capture used --write. Use --register then make catalogue to
reproduce the single new fp-serialization entry. inventory.py accepts
the prior registry plus the local candidate or the same registered
candidate. Its external coverage diagnostic depends on the registry
revision. Only static analysis and compilation were performed.

## Evidence

All addresses are ELF VAs. The unwind index and FDE 0x1198564 give
[0x2cdc130, 0x2cdc7d1). Three E8 instructions in the checked codec
fields refer here. They are 0x282db3f in 0x282daa0, 0x283192b in
0x2831880 and 0x2b6b16a in 0x2b6aea0. This is a bounded caller set.

The previous split build produced a 1,697-byte object with 324
differences outside the fields. In the new build wire.rs decodes
the address at the concrete SliceReader and Configuration types.
replay.py specializes the generic method from header.rs at its existing
consumer, wrapping the returned byte array directly in Address. It
compiles wire and node separately with embedded bitcode and PIE
relocations at one and 16 codegen units respectively. Both use default
simplifycfg settings. The four-unit consumer links them with ThinLTO
and max-phi-entries-increase-after-removing-empty-block=0. This is a
compiler probe. Neither the original crate graph nor the source names
are established. The saved object now includes the inlined address
reader. It writes the short-read count before the tag, updates both
cursor fields before loading input+7 into rbp, and stores that word
at output+0x123 before writing the last five bytes. The parent error
path reloads r15 before setting the sentinel.

## Implementation and comparison

Two clean builds agree. bodies.bin contains the untouched positive
body followed by the same-size negative. records.json preserves source
symbols, target instructions at every reference, digests, raw differences,
helper comparisons, call-site rows, traces and unwind records. Of 1,697
bytes, 1,641 match raw and all 1,637 outside 15 fields match. Only
four-byte PC32, PLT32 and GOTPCREL operands with addend -4 are masked.
The replay checks the object role, position, zero field, instruction and
signed target displacement for each. It verifies the BlockParent name
at 0x60f7f5, range at 0x451270, hash callback at 0x2e4c0d0, dynamic
slots and _Unwind_Resume. Both timeout drop calls resolve to 0x2c98b20.
The zPLR CIE comparison checks the personality slot separately. All 63
linked CFA and 48 parsed LSDA bytes match. See the header pair for the
budget, underflow, variant and cleanup paths.

Disabling simplifycfg-sink-common in node alone leaves the full extent
and 65 differences outside fields. Controls reject one flip at every
byte, truncation, an incorrect extent, altered CFA and LSDA, a tag
bound of two and skipping timeout cleanup. The hash, timestamp, tag,
optional QC and drop helpers qualify in this build. The vector decoder,
QC and timeout helpers measure 554/555, 653/985 and 902/1183. No extra
helper credit is requested.

## Inventory and limitations

inventory.py compares pinned source slices against all 192 owned FDEs
in codec-closure/inventory.tsv, counting each target interval once.
The 101,429 bytes include 97,981 raw equal bytes. All 97,517 bytes
outside the fields agree. There are 103 raw and 89 normalized windows,
178 distinct source digests and 11 groups with reused bytes. The groups
are reported separately in inventory.log. They include cases with
different destination lists, including 0x2dd2980 and 0x4de6210.
Equal source bytes alone do not establish equal reference semantics.

The raw count includes linked slices. For 72 raw windows the registry
also pins an earlier source with relocation records. Against the same
FDEs those slices match 21,402 of 22,629 bytes raw and all 21,265
outside 341 zero-filled fields. The script checks the original hash,
position, type, width and addend, then rejects flips at both ends of
each fixed region's byte list (144 controls). Those comparisons overlap
the 192 windows and contribute no additional coverage.

Across all 192 bodies, 1,637 decoded external RIP-relative and rel32
branch operands include 978 current masks, those 341 earlier fields,
and 318 more already fixed in the supplied bytes. For grouping alone,
inventory.py clears these displacements in a temporary copy and retains
the operand offsets and forms. It finds 151 distinct patterns including
27 shared groups. For instance the two 599-byte peer-map bodies differ
at callback field +17 and call fields +27, +107, +247 and +490. The
last pair reaches 0x23a3800 and 0x515d170. The grouping does not
relax any byte comparison or establish semantic equivalence.

All 978 masked fields coincide with decoded instructions. Four shufpd
displacements with addend -5 have a trailing immediate. The check uses
the opcode, RIP ModRM, disp32 and immediate because this Capstone version
reports a two-byte displacement there. The references lead to 329 owned
entries, 255 other FDEs, 43 _Unwind_Resume sites and 351 remaining
RIP-relative targets. This checks field geometry and destinations.
It does not independently reproduce placements in prior linked or
placed sources or validate every transitive call, vtable, data object
or exception record. The external FDE count includes repeated sites.
A field in 0x5824570 reaches the 304-byte 0x57dbf80 without an exact
registry extent at the reference revision. The following comparison addresses the body without changing its owner.

## External release at 0x57dbf80

The call at 0x5824812 (E8 69 77 FB FF) is in the decoder for vectors
of 400-byte elements. FDE 0x1378860 covers [0x57dbf80, 0x57dc0b0).
The callee checks a capacity, releases 32-byte elements and passes
base+24 to 0x57e26f0. The vector at +376 has pointer and length at
+384 and +392. The normal loop and the unwind loop decrement strong
counts and call r13 at 0x57dbff9 and 0x57dc0a5. The load at 0x57dbfc9
uses slot 0x64e4cb8, whose RELATIVE addend 0x5a8e7c0 identifies the
slow path. Unwinding from parent drop visits 0x57e36f0. The binder
checks that site, panic and allocator slots and the resume PLT.

release.py compiles the MIT Block projection from
RE-008-node115-consensus-writer-depth/cleanup.rs using the same jemalloc
shim as the header. payload.rs adds the trailing vector and keeps Vec
and Parent drop glue addressable. arc.rs supplies an upstream Arc
consumer. The stand-in is Vec of Arc of byte vector. The original
payload and generic parameters are inferred. The separate arc rlib
uses one unit. The consumer uses four and ThinLTO, opt-level 3,
checked overflow, v0 symbols and disable-phi-elim-edge-splitting.
This is a probe. The default differs in eleven fixed bytes, swapping
r14 and r15. release.bin contains the positive and default bodies.
release.json records their full differences and fields.

Two positive builds agree. There are 279/304 raw equal bytes and
268/268 equal outside nine four-byte PLT32 or GOTPCREL fields with
addend -4. The 63 linked CFA and 36 LSDA bytes agree. The same
per-byte, truncation, extent and unwind controls reject mutations.
This is supporting Rust drop glue. It earns no serialization window.
The next questions are the differing peer map call and independent
validation of the historical placed and shared sources.
