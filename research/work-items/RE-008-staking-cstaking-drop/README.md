# RE-008 #3928 CStaking drop and proposal rows

Staking, Linux x86-64 node #115, ELF virtual addresses.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision 44136e308d. This packet uses the existing
[offline Rust state harness](../RE-008-alt-state-type-decoders/) and the
[EpochState comparator](../RE-008-staking-epoch-bytes/).
The question left by the [sequence readers](../RE-008-staking-cstaking-bytes/)
was why the compiled destructor occupied 1,213 bytes against 1,236.

## Evidence

| Caller FDE | E8 site | Complete drop FDE | FDE record | LSDA |
|---|---|---|---|---|
| 0x19123b0..0x1914762 | 0x191263c | 0x18a2700..0x18a2bd4 | 0x10922a0 | 0x1a9590 |
| 0x1e91e20..0x1e93668 | 0x1e9228e | 0x1db02e0..0x1db07b4 | 0x10b86d4 | 0x1caab4 |

The first caller also calls the CStaking sequence visitor at 0x19129fe.
In both destructors the profile map at +0xd0 and proposal map at +0x130
use the high-bit sentinel for tree storage. The small arms call 0x24ff2f0
and 0x24fe800 at body offsets +0xc2 and +0x119. Each reloads capacity
after the deque drop. The second deallocation shifts capacity left five
and adds four times that result, giving 160 bytes per row. The loop at
0x24fe876 biases the base by 0x58, loads the first string capacity at
0x24fe8a4 from that pointer minus 0x38, and advances 0xa0 at 0x24fe898.
The first string therefore starts 32 bytes into the row. The cleanup
edges at +0x440 and +0x458 reach the corresponding complete map drops.

## Implementation and comparison

Use the validator set iteration from the sequence comparison. Specialize
both uses of the proposal map on the harness's Hash32 key. This fits the
observed 32-byte prefix and the independent
[160-byte proposal row](../RE-001-node115-foundation-rmp-row-cleanup/).
Neither a particular hash type nor its wire encoding follows from drop
glue. The User key implies a 152-byte stride and yields 1,235 bytes at
the same import limit. With Hash32 and the default ThinLTO limit the
compiler keeps both capacities across the calls, producing 1,214 bytes.
Limiting imports to 45 instructions for the final crate recovers both
reloads. The flag describes a reproducer, not recovered build metadata.

Two locked builds agree on the cgu.00 STT_FUNC and comparisons. Each
target has 1,074/1,236 bytes raw equal and 1,048/1,048 equal outside
36 PLT32 and 11 GOTPCREL four-byte fields. All have addend -4. Using
the observed destination minus four minus field VA reproduces each
entire body. The operand scan includes both tail jumps. The 83 CFI
bytes, 144 LSDA bytes and personality-adjusted CIE agree. Each end is
followed by INT3. Of twelve same-length FDEs, four match after masking.
The other two hits 0x4876b70 and 0x5637af0 are outside this lane and
remain unplaced here. Register only 0x18a2700. The distinct 1,342-byte
form already compared at 0x2dfb4d0 receives no additional credit.

## Reproduce

Linux x86-64, rustc 1.95.0, pyelftools 0.33, Capstone 5.0.7.
Run from the repository root using fresh work directories. The script
copies the source and Cargo.lock, retaining the full feature, release
optimization, overflow checks, ThinLTO and v0 mangling. It saves objects
and suppresses final linking. No captured binary or candidate is run.

~~~sh
p=research/work-items/RE-008-staking-cstaking-drop
bash "$p/build.sh" drop-a
bash "$p/build.sh" drop-b
bash "$p/build.sh" drop-default default
bash "$p/build.sh" drop-user user
python3 -B "$p/verify.py" work/drop-{a,b,default,user}/objects >work/drop.log
cmp "$p/offline.log" work/drop.log
python3 -B "$p/helper_checks.py" >work/drop-helpers.log
cmp "$p/helpers.log" work/drop-helpers.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x18a2700 --stop-address=0x18a2bd4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1db02e0 --stop-address=0x1db07b4 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x24fe800 --stop-address=0x24fea15 artifacts/node/115/hl-node
~~~

Use --write on the verifier to regenerate census.json and bodies.bin.
On a base without the registration run `python3 -B "$p/register.py"`
then `make catalogue`. The census retains both raw targets, control
bodies, relocation symbols and destinations. The verifier rejects each
omitted field, truncation, shifted boundaries and one bit flip per byte
after placement. Substituting the profile deque call for the proposal
call survives masking and fails placement.

## Results and limitations

Of 25 distinct compared helpers per copy, 11 match outside their own
fields including both tree and both deque drops for these maps.
[Helper checks](helpers.log) bind the 14 differences per copy to separate
qualified catalogue windows by target digest, address and end. These
independent builds do not establish recursive placement in this build.
The allocator and panic GOT pointees are checked, the unwind PLT edge
is bound by address, and no vtable is referenced directly. External
implementations, transitive data, callers and the component denominator
remain open. No progress gate changes. Next compare the proposal map
cleanup in the much larger CStaking map reader at 0x182ac30.
