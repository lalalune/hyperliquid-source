# RE-009 #3923 · Pending timers and the ready queue in replay

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 3e8dd86817. Static comparison only. Can one Rust layout
account for both pending map representations and the queue drained after
each scan?

## Evidence

All addresses are ELF virtual addresses. Each range is an entire .eh_frame
FDE with an exclusive end. The two finalizers at 0x5486720 and 0x54897e0
each call both drains. The actual call sites, FDE records, input hashes,
symbol names, unmodified object comparisons and unwind bytes are in
[census.json](census.json). [offline.log](offline.log) records the builds.

| Drain and call sites | Pending scan | Ring loop → predicate | Tree iterator | Quorum lookup on both paths |
|---|---|---|---|---|
| 0x5afa030..0x5afa1ee at 0x5488e0c and 0x548bf4b | 0x4de0540..0x4de0907 | 0x57f1690 → 0x57d44d0 | 0x51520f0 | 0x5377df0 |
| 0x5afa1f0..0x5afa3ae at 0x5488dd2 and 0x548bf13 | 0x4de1d80..0x4de2147 | 0x57f14a0 → 0x57d3eb0 | 0x51515f0 | 0x53779c0 |

Each scan takes the pending map at tracker +0x60 and seven words of
context. The budget is the initial map length at tracker +0x78 minus
1000 with saturation. A distinct mutable count starts at zero. These
fields have different addresses even when both are zero. The names
of the time, delay and registry inputs are inferred from the predicate
work in [RE-008](../RE-008-digest-quorum-store-115/README.md) and the
[budget mapping](../RE-017-node115-replay-budget-map-identity/README.md).

At 0x4de055f the capacity niche selects the B-tree. Its initial descent
uses child offset 0xe8. At 0x4de0786 the iterator returns a row until the
dword at stack +0x10 is zero. The scan rechecks the representation and
tests the remaining length with an unsigned comparison against 32 after
either traversal. A tree with 31 survivors converts to a ring, while
32 keeps the tree. A preexisting ring stays a ring. The two paths use
0x5b86860 to collect rows and 0x51dc470 for tree teardown. At 0x4de08c6
two 16-byte stores install the new descriptor, with head zero. Cleanup
at +936 and +938 also installs the replacement before unwinding.

The drain then replaces the ready vector at tracker +0x48 with (0,8,0).
The first scan at 0x5afa0f0 and the compaction loop at 0x5afa18e test
row +0x20, keeping nonzero values in order. The stride is 104. Removed
rows pass row +8 to 0x5b0d830. Both cleanup paths use the memmove slot
0x64df568 and vector drop 0x5b10e60. That destructor also calls 0x5b0d830.
The panic slot 0x64df4c0 resolves to 0x1680cab. Both functions resume
through 0x63f0a50. No vtable loads were identified in the compared bodies.

## Implementation and comparison

[dprobe.rs](dprobe.rs) uses the MIT queue algorithm from
[the initial drain probe](../RE-009-node115-part-abci-04-proof/README.md)
and the hybrid retain pattern in
[the retain study](../RE-001-i3917-bridge-retain-predicates/README.md).
The earlier drain comparison treated the scan as external. Here the
drain passes the seven references to an implemented scan. The predicate
and destruction of the two collection descriptors remain external.
The nonzero date word and two trailing words model a 12-byte value with
a niche. Payload fields outside the tested reads are layout assumptions.

The same source builds twice per profile with rustc 1.95.0. No Cargo
dependencies. The scan matches at 16 codegen units and the drain at two.
These are separate object comparisons. In exploratory builds one common
shrink call produced a 725-byte scan and a direct retain in the caller
produced a 522-byte drain. Neither is counted.

| Complete bodies | Raw equal per body | Equal outside seven disp32 fields | Equal after specified placements |
|---|---:|---:|---:|
| Both 967-byte scans | 945 | 939/939 | 967/967 |
| Both 446-byte drains | 424 | 418/418 | 446/446 |

Zero raw-equal, four relocation-qualified, zero unmatched for these four
FDEs. Register only 0x4de0540 and 0x5afa030, 1,413 bytes total. The other
two use distinct call targets and get no additional credit. All seven
fields per body are actual PLT32 or GOTPCREL fields with addend -4.
The verifier checks each symbol role, decodes the native instruction and
computes S+A-P with the specified address or GOT slot. Placements are
conditional on the recorded edges. The saved bodies are untouched.
The CIE and LSDA agree after resolving the personality to 0x5cad7b0.
Only the drain object has four extra trailing DW_CFA_nop bytes.

Changing the demotion bound to include 32 alters both length compares.
Subtracting 999 changes offset 32 of the drain. Testing the second
collection length produces 449 bytes. Per FDE the verifier also rejects
a changed opcode, each perturbed displacement and a truncated LSDA.

## Reproduce

Run from the repository root on Linux x86-64 with Capstone, pyelftools,
rustc 1.95.0 and a writable work/ directory. No object is linked or run.

```sh
d=research/work-items/RE-009-abci-replay-pending
python3 -u "$d/verify.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_digest_quorum_store_115
# Only to regenerate the registration and catalogue
bash "$d/register.sh"
make catalogue
make verify catalogue-check
```

No gate change. This leaves full predicate and extraction semantics,
callee and data identity, linked unwind pointers, exact types and the
component denominator open. Next compare 0x51520f0 and 0x51515f0 with
the timer tests and quorum calls inlined into ExtractIf::next.
