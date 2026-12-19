# RE-001 #3914 · AgentTracker MessagePack reader and byte visitor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
L1-shared, base 8faabd0d99. Can one build reproduce the 14,105-byte
reader and its shorter copied-byte visitor? The [previous build](../RE-001-node115-agent-map-default/)
matched the 13,730-byte reader and 3,055-byte visitor elsewhere.
The [owner inventory](../RE-001-i3914-l1-shared-denominator/inventory.tsv)
assigns all three ranges below to L1-shared by type.

## Evidence

All coordinates are ELF virtual addresses with exclusive ends. Direct calls
at 0x1851b1a and 0x199d4b6 reach 0x1a59020. The reader compares the keys
user_to_main_agent, user_to_extra_agents, agent_to_user, address_to_nonce_set
and user_to_pending_agent_removals. It calls 0x180fd00 at 0x1a5a22c.
The second reader at 0x4a92560 calls 0x47e7620 at 0x4a9374b.

| FDE | Bytes | Raw equal | Equal outside fields | Fields | LSDA bytes |
| --- | ---: | ---: | ---: | ---: | ---: |
| [0x180fd00,0x18108d2) | 3026 | 2762 | 2752 | 67 | 148 |
| [0x1a59020,0x1a5c739) | 14105 | 13382 | 13349 | 189 | 408 |
| [0x47e7620,0x47e81f2) | 3026 | 2768 | 2752 | 67 | 148 |

The third row uses the first row's object body and earns no additional
registration. The two registered functions cover 17,131 bytes, with 16,144
raw equal and 16,101 equal outside the checked fields. Neither is raw equal.
The full FDE programs after the pointer fields and the complete object
exception tables agree with #115. The five dispatcher jump tables have
the same label offsets as their source tables.

## Implementation and comparison

[seq.rs](seq.rs) uses the locked RE-008 state types, including the earlier
IndexMap default change in a temporary build directory. The two controls
change one choice at a time. A plain vector of ExtraAgent produces a
3,055-byte visitor matching 0x2f94e10. The Serde-transparent Extras
wrapper produces the shorter visitor. Its stack frame reserves 0x328
bytes instead of 0x338. Cleanup retains the nested vector pointer for
release after the 56-byte element loop. Both variants decode the same
wire shape. The wrapper is a source hypothesis.

With only the wrapped reader retained, the dispatcher is 14,100 bytes.
Retaining a sequence use of IgnoredAny also keeps the boolean argument
of its shared any_inner specialization. At 0x1a5972b the five bytes
`ba01000000` pass 1 in EDX before the call to 0x19ccaf0 at 0x1a59730.
That callee's 1,553 bytes also match outside fields. The additional
entry point is a compilation control. The original crate layout is unknown.

[check.py](check.py) compares full post-ThinLTO STT_FUNC bodies, decodes
the FDEs independently of the start index, follows the source call
relocation to the exact visitor and checks each direct helper in the
same probe. [census.json](census.json) preserves the raw differences,
hashes, destination VAs, GOT bindings, control sizes, CFI and LSDA.
Four-byte PC32, PLT32 and GOTPCREL operands are excluded. In each
visitor only, two GOTTPOFF fields at offsets 480 and 1167 also require
the exact register-preserving IE to LE rewrite and displacement -1104.
Controls reject wrong registers, changed ordinary bytes, omitted call
fields and shorter or longer bodies. A redirected call survives byte
masking and fails the separate destination comparison.

The visitors match all 14 distinct internal direct callees each. They
share the Expected method at 0x5c4f180 and refer to the same 35-byte
expectation and empty hash control bytes. The checker verifies the
vtable layout, target method address, TLS callback addresses, overflow
Locations, memcpy and unwind import bindings. The parent matches 30 of
33 internal direct callees. Three drops remain unequal, listed as
source/target bytes in [offline.log](offline.log). These are the
pending-removal option at 0x1891110 (203/328), AgentTracker at 0x18a1ab0
(1182/1259) and main-agent map at 0x188bfc0 (172/300). No helper credit.
In particular the pending-removal value in seq.rs is only a probe. The
target drop at 0x18a1dcd calls 0x246fa80 on entries 56 bytes apart,
whereas the probe frees 64-byte entries without that nested drop.
Reader agreement therefore does not establish the pending-removal type.
Transitive call targets, remaining data and vtable contents, allocator,
TLS placement, CIE/personality linkage, the full component denominator
and whole-ELF identity stay open. Next isolate the drop at 0x18a1ab0.

## Reproduce

Run at the repository root with Linux x86-64, rustc and Cargo 1.95.0,
Python 3.12.3, pyelftools 0.33 and GNU binutils. Use fresh output names.
The harness builds offline with the locked vendored dependencies, release
optimization, overflow checks and ThinLTO. The reader uses eight codegen
units and the driver two. The linker is true. No captured code executes.

```sh
D=research/work-items/RE-001-agent-seq-180fd00
(cd "$D" && sha256sum -c MANIFEST.sha256)
bash "$D/build.sh" l1visit84a
bash "$D/build.sh" l1visit84b
python3 -B "$D/check.py" work/l1visit84a work/l1visit84b >work/seq84.log
cmp "$D/offline.log" work/seq84.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$D" --verify
readelf -Wwf artifacts/node/115/hl-node | grep -E 'pc=000000000(180fd00|1a59020|47e7620)'
objdump -d -Mintel --start-address=0x1a59020 --stop-address=0x1a5c739 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x180fd00 --stop-address=0x18108d2 artifacts/node/115/hl-node
```

For regeneration append --write to check.py, refresh the manifest,
use --register in place of --verify and run make catalogue with the
packet staged. No progress gate changes.
