# RE-001 #3925 | Indexed creator result at vault creation on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2d65fbbc2e27abef5b81df19bac953bd982b7eb6, component vaults.

RE-001-node115-part-vaults-03-proof established the caller copies, slot
calculation and tags. Its child tests inject status and index, including
synthetic status 2 and 255. RE-010-node115-override-lookups used the first
lookup in a different consumer. Both helpers already have catalogue windows.
This packet binds the actual producers to the three creation branches and
supplies the missing physical-row input to the probe in an offline adapter.
The production node and shared crates are unchanged.

## Observations

See offline.log for all three direct xrefs, state offsets and skip targets.
verify.py reads five .eh_frame FDEs and their CIE encodings, checks complete
linear decode and local jump boundaries and checks selected operands on the
indexed path. Each caller saves RDX at stack +0x50 and copies 16+4 bytes
to +0x80. JNO after negating the capacity reaches caller +0x334, with
the ring and that copy passed in RDI and RSI. The two lookup bodies agree
byte for byte after resolving and masking only the five four-byte RIP
displacements to GLOB_DAT memcmp at 0x64dfb50. All five widths are 20.

Relative to either lookup entry, +0x2a computes capacity minus adjusted
head. At +0x30 unsigned length minus this span selects the split path
only on positive excess. There the first comparison uses physical row
zero. Equal goes directly from +0x5a to +0x1cb with EAX zero and R14
still the first span. Greater selects the head segment, less selects the
wrapped segment. CMOVG at +0xef and +0x18d restores the old search base
when the midpoint key exceeds the query. Final negative comparisons add
one via a sign bit. The second search adds its local result to R14 at
+0x1c8. Every path returns R14 in RDX.

## Interpretation and limits

For valid rings with unique ascending logical keys, AL is 0 for a hit
and 1 for a miss. RDX is a logical rank or insertion point. In particular
a pivot hit returns the first span, even though the matched physical slot
is zero. A miss with rank below length must still skip mode rejection.
Caller +0x348 tests status first, then checks rank, wraps head plus rank
once and reads a dword at row +0x18 with stride 0xd0. Mode 2 yields
0x81 and other modes yield 0x18.

ring.rs projects synthetic physical rows into CreatorLookup::Indexed and
calls check_creation_address from src/node115-vault-address/probes. Its
parent supplies caller_address. Capacities 1 through 9 cover every valid
head and length, with odd final key bytes and every intervening gap.
Expected ranks follow from key parity and expected slots use modulo.
Modes 2 and 0x102 distinguish full dword comparisons. This checks the
inferred adapter against the child, without executing the capture. No
claim for malformed metadata, duplicate keys, tree path, downstream
creation, compiled byte identity, new memberships or gate credit.

## Evidence

- Change types: non-ui
- Test results: make doctor and make verify passed on the base before packet completion. Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, Rust 1.95.0. Three child tests passed. Full suite deferred to integration.
- Proof of change: 2,640 composed searches including 120 pivot hits and 1,155 in-range misses. In-memory mutations shorten the pivot comparison and change the wrapped rank source register. Both fail the operand checks after decoding.
- Runtime logs: offline.log contains the raw static verifier and Rust adapter stdout. Cargo output is excluded. Replay from repository root with a materialized ELF and work/ directory.

```sh
P=research/work-items/RE-001-node115-nested-vaults-025-proof
bash "$P/check.sh" >work/025.replay
sed -n '1,14p;/^child /p' work/025.replay | cmp - "$P/offline.log"
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
