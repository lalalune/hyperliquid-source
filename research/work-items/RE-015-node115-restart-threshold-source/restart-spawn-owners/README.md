# RE-012 #3927 · Restart worker allocation and owner selection

Node-runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 90b70f73050140740ae78e2f823fa097fc50a066.

## Reproduce

From the project root with Python assertions enabled run
`bash research/work-items/RE-015-node115-restart-threshold-source/restart-spawn-owners/replay.sh`.
[Offline log](offline.log) includes tool versions, inputs, FDEs, relocations,
ELF VA disassembly, both build profiles and controls. Only local Rust runs.

## Evidence

[Last-owner release](../restart-shared-unwind/README.md) left the two
metadata sources unresolved. In the 742-byte spawn FDE at 0x2b3c9d0
the call through 0x64e0848 returns a tag and base in RAX and RDX.
For tags 0 and 1 the pointer comes from base+528 and base+544
respectively. Only a non-null pointer takes the metadata load eight
bytes later and two locked increments of the same counter. Each
increment tests signed greater than zero using the arithmetic flags,
trapping via 0x2b3ca5a on failure. When absent, RDX retains the shifted
tag and must not be treated as metadata.

The image at rsp+128 stores identical RAX/RDX pairs at offsets 32
and 128. At +48 it stores the old nonzero count from the xadd retry
loop on 0x64fee40. The header is 204, stage tag zero, waker absent.
The 256-byte copy precedes dispatch at 0x2b3cb6a. The inferred task
ID and shared ownership names describe use, not recovered types.

## Implementation and comparison

Previously the Rust Stage and detach projections needed a manually
initialized task. src/node115-restart-delay/src/spawn.rs now builds
them together with two Arc owners in destruction order. Relaxed ID
allocation models atomic uniqueness until wrap, with no ordering claim.
The supplied owner abstracts runtime selection. Normal live counts only.

25 tests per profile. All 16 rows agree across dev, release and the
instruction-derived model. Columns give initial seed, presence, ID,
next counter, initial header, strong count, detached header and count
after fixture disposal. Each seed runs two consecutive allocations per
presence case. Five controls reject changed retry, pointer offset,
increment, metadata store and zero ID. The original control run exposed
a missing-key exception on displaced metadata. Replay now explicitly
rejects a missing store.

## Limits

No native layout, allocation failure, scheduler, actual last-reference
timing, payload type or complete compiled body claim. No masks, new
registration or gate. Next resolve tag selection and missing runtime
behavior inside 0x5cf2b50.
