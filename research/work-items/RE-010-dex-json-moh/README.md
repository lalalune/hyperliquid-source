# RE-010 #3920 · MainOrHip3 pretty JSON writer

DEX registry, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 14aeaea01a with sibling [MessagePack packet](../RE-010-dex-moh/).
Can Rust reproduce the remaining JSON serializer of the same field,
including the late test of ss and the final variant copy?

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0, populate the sibling probe's locked cache if cold.
Then run

~~~sh
q=research/work-items/RE-010-dex-json-moh
python3 -Bu "$q/census.py" >work/json-moh.log
cmp "$q/offline.log" work/json-moh.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
for pair in '44f3d00 44f3dc9' '449f3b0 449f7b7'
do
  set -- $pair
  objdump -d -Mintel --start-address=0x$1 --stop-address=0x$2 artifacts/node/115/hl-node
done
~~~

[census.py](census.py) imports the sibling's staging, Rust build and
comparison functions. It uses the same parent MIT source and Cargo.lock
from 0804ea93f0, substituting [metadata.rs](metadata.rs) for the enum's
derived Serialize implementation. The JSON path uses serde_json 1.0.154
and serde 1.0.229. Two fresh caches under work, Rust 2021, opt-level 3,
overflow checks, ThinLTO. Cargo command in each driver directory is
`cargo +1.95.0 build --offline --locked --release -j 5`.
CARGO_ENCODED_RUSTFLAGS selects `-C save-temps` and remaps the absolute
`src/node-runtime/vendor/serde_json-1.0.154` directory to the captured
`/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json` prefix. This takes
precedence over the sibling's RUSTFLAGS. No dependency edits or probe,
node or visor execution. Use `--write` to regenerate the two payloads.

## Evidence

ELF virtual addresses, ends exclusive. The 201-byte field writer at
0x44f3d00 references moh at 0x7d1b04, writes a colon and space at
0x44f3d46 and calls 0x449f3b0 at 0x44f3d5a. The reconstructed field
writer qualifies at 170/201 raw and 169/169 outside eight fields. Its
PLT32 relocation at +91 selects the measured DexMetadata symbol.
That caller is already registered and receives no new credit.

The callee spans 0x449f3b0..0x449f7b7. The overflow test at 0x449f3c6
distinguishes the first qword equal to 2^63 (Main) from Hip3. Both
variant names have four bytes. The Main arm writes the two maps, guard
and asset set. At 0x449f4e4 the Hip3 arm reads counts at +0x30 and
+0x78. It emits limits, schema and state before checking the first
count at 0x449f671. At 0x449f69a the qword at +0x90 is compared
with 2^63 + 1, skipping the call to 0x45015a0 on equality. The
second count gates the field at +0x48. A nonzero error return skips
subsequent writes. Success copies 16 bytes from rsp to rsp+0x10 at
0x449f6c5 and calls 0x45016b0 with the copy at 0x449f6d3.

## Implementation and comparison

The Rust projection retains the borrowed fields and offset assumptions of
the sibling. A separate non-inlined count function with a retained
function pointer keeps the option count independent of the later
presence test. Its pointer is retained only by the driver. The count
contributes to the generic serializer's field total. The pretty JSON
specialization eliminates the call. These choices constrain code
generation without establishing the original Rust syntax. Both arms
return a compound to a single end call on the match expression. Binding
the result to a named temporary first produces the same length but a
0x38 stack allocation and final copy to rsp+0x20. The four differences
at decimal offsets 13, 797, 802 and 813 survive relocation masking.

[census.json](census.json) records the frames, raw objects, original
RELA fields, conditional placements and negative result. [bodies.bin](bodies.bin)
contains only the unplaced writer. Its 1,031-byte STT_FUNC compares
at 904 raw equal and 891/891 outside 35 four-byte fields, all with
addend −4. The 12 PC32 fields cover eight keys, two panic messages
and two Locations. The 21 PLT32 calls and two GOTPCREL references
are checked against their observed destinations. The two panic sites
use ser.rs at lines 747 and 664, column 42. Both Location records
resolve through RELATIVE relocations to the same path at 0x449ad3.
The panic GOT slot 0x64df730 resolves to 0x1680e60. The writer's
76-byte FDE has matching CIE and CFI after pointer placement and no
LSDA. An opcode flip or an omitted relocation fails comparison.
A redirected field survives masking and fails fixed placement.
Changing the first byte of a key or message breaks data equality.

## Results and limitations

[offline.log](offline.log) gives both builds and the named temporary
control. Nine of fourteen distinct direct callees qualify with unwind
checks. The two map entries give 341 vs 344 bytes, limits gives 404 vs
407 and asset set and df helpers give 196 vs 51 each. No credit for
helpers, deeper data, indirect implementations, vtables or whole-link
layout. This manual serializer produces different MessagePack code from
the sibling. These are separate build witnesses. Original types, a
single build reproducing all three writers and the component denominator
remain open. No gate change. Next compare the two short field helpers
with the collections retained as independent serializer consumers.

## Replaying the historical scope

The three field registrations here and in [the MessagePack build](../RE-010-dex-moh/)
block the old scope test on 3dc4885888. Its line 65 requires every
candidate to remain unregistered, including the approval operation
0x4527670 already registered by 076e57ecf5. Reproduce with
`python3 -B research/work-items/RE-007-node115-dex-registry-scope-closure/verify.py`.
The verifier now checks exact owned FDEs and counts only unregistered
candidates alongside the owned set. The historical names, scope.json
and offline log are unchanged. It also checks the three full debug
frames reassigned by e78dd1f76b to action-wire. Assets registration
of 0x2d2e980 stops traversal there. The two former children 0x2369600
and 0x2d32af0 still reproduce from their FDE ends, caller sets, field
names and strings. Neither counts as registered through that edge.

On this base the check reports 609 owned windows, no open operation,
five open codecs (50,573 bytes) and 108 unregistered callees, including
53 with registry-only callers. Those are traversal results, not a
component denominator. In-memory changes to a candidate end, owner
or dependency, the transferred frame bounds or owners, the sweep
extent or owner, and removal of either sweep edge all failed verification.
