# RE-008 · #3926 · What does the listener drop when its send fails?

Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Consensus, reference checkout 81ebbc40f1. Static comparison only.
One new candidate, the whole 622-byte function at 0x2c995f0. No gate change.

## Observations

The [listener queue model](../RE-008-listener-queue-channel-115/README.md)
left its payload drop stubbed. In controller FDE 0x2af8be0..0x2af9c09,
the LEA at 0x2af93a7 passes Location 0x6448250 for
`node/src/consensus/server.rs` line 613 column 50. The call at 0x2af93b6
enters 0x2ceda40..0x2cedc4d. The closed-channel path compares the first
word against 0x8000000000000004. The other path through that comparison
calls 0x2c995f0 at 0x2cedc15 before decrementing the auxiliary count and
returning zero. A second call at 0x2cedc3a releases the payload on unwind.
These two direct edges establish a use, without assuming exclusive callers.

Inside 0x2c995f0, let H be 2^63. A nonnegative signed first word selects
the vector path. Each 432-byte element is released at offsets 0 and 376.
A first word of H+1 selects a reference count at the pointer in the next
word. H selects a box whose release passes size 400 to sized deallocation.
H+3 needs no release. This describes the observed dispatch on the modeled
inputs, without asserting that other bit patterns are valid Rust values.

The nested dispatch uses the six signed relative entries at 0x60b66c.
The switch goes to 0x2c996bd, 0x2c9971d, 0x2c996fa, 0x2c997d3,
0x2c9972b and 0x2c99772. The object supplies each destination as the
section-relative PC32 addend minus the entry offset. The comparator
reconstructs and compares all 24 bytes in target coordinates.

## Reconstruction and limits

[The probe](event.rs) uses the independently authored message layouts
from [batch 17](../RE-008-node115-consensus-identity-batch-17/source/messages.rs)
at 64667fec4e. A four-variant 64-byte event holding a boxed Outbound, Arc,
delivery vector or plain words suffices. The 188-byte Task cleanup from that
batch outlined the box and vector paths. Here the same ownership pattern
inlines both. The delivery header is a transparent wrapper to preserve the
observed separate release call. Its destructor releases its real field once.
The inferred names and the contents of non-dropping fields remain unproven.

| FDE, end exclusive | Raw equal | Equal outside RELA | Placed equal |
|---|---:|---:|---:|
| 0x2c995f0..0x2c9985e | 553/622 | 550/550 | 622/622 |
| 0x230c050..0x230c092 | 48/66 | 46/46 | 66/66 |
| 0x22fdb10..0x22fdc10 | 236/256 | 236/236 | 256/256 |

Only the first row is proposed for consensus. The second confirms the
376/56 split from the [pair cleanup packet](../RE-002-node115-tokio-pair-cleanup/README.md)
with specific field types. The third is an existing twin window.
The second row calls the same header and vector helpers as the loop,
including vector cleanup on unwind. The third releases Arc fields via
the same GOT slot as the event. These comparisons add no helper credit.

[Records](census.json) retain the unplaced hashes, symbol names, FDEs,
relocation fields, endpoint assignments and control differences.
[The object excerpt](bodies.bin) contains the unmodified event section.
Only actual four-byte PC32, PLT32 and GOTPCREL fields are excluded in
the middle column. For placement the checker writes S + A − P into a
copy using recorded target role addresses, including GOT slots, then
checks the full result. It resolves the three RELATIVE slots and the
unwind PLT import. This checks a proposed placement, not an independent
link. The CIE comparison omits the personality reference. FDE comparisons
cover range, augmentation length and CFI instructions ignoring trailing
zero padding. All three exception tables agree byte for byte.

Two builds agree. A one-unit build at optimization level 3 misses 263
non-relocation bytes. At level 2 it misses 15 in the ordering of loads
and size arithmetic. Both still emit 622 bytes. The verifier rejects
one-byte truncation and extension per FDE, 944 one-bit text mutations
and six changed switch entries. The [offline log](offline.log) preserves
the results. No probe or captured binary ran.

## Reproduce

Run from the checkout root on Linux x86-64 with Rust and Cargo 1.95.0,
Python 3.12 and pyelftools 0.33. [Build script](build.sh) uses the locked
Links dependency cache offline, ThinLTO, overflow checks, two codegen
units, opt-level 3 and inline threshold 225. The checker reuses frame
parsing from the [server Links packet](../RE-008-node115-server-links/census.py).

```sh
d=research/work-items/RE-008-node115-listener-event
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/build.sh" >work/listener-event.log
cmp "$d/offline.log" work/listener-event.log
```

Open gaps include the caller body, helper implementation identity,
original concrete types, personality, indirect calls and whole-image
placement. In particular the compiled wrapper is 44 bytes versus 443
at 0x2313280. Can the header destructor inline its parent cleanup while
retaining the same delivery call boundary?
