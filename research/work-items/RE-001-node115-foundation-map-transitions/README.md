# RE-001 #3906 | Collection calls in two L1Map inserts

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9f757598e451611aa7126ef988a698cb2985461c. MIT probe.
Three rust-alloc comparisons, no first-party credit or gate change.

## Observations

These are complete half-open .text FDEs at ELF virtual addresses. The
[log](offline.log) records the instructions leading into each call,
object identities, unwind bytes, destinations and helper comparisons.
[windows.json](windows.json) binds each displacement to the compiled
symbol and target referent. [bodies.bin](bodies.bin) contains the three
linked Rust functions in table order.

| Caller FDE and call site | Callee | Raw equal | Equal outside RELA fields |
| --- | --- | ---: | ---: |
| 0x4dd8960 at 0x4dd8a28 | [0x5ba6080, 0x5ba6381) | 721/769 | 713/713 |
| 0x4dd8960 at 0x4dd8b4a | [0x515e5f0, 0x515e77f) | 365/399 | 363/363 |
| 0x4dd6a10 at 0x4dd6bdc | [0x5156af0, 0x5156cc8) | 416/472 | 412/412 |

The callers index the ring through the same
[mutable access](../RE-001-node115-loc-edge-4dd8e5d/) in
[base/src/l1_map/entry.rs](../RE-001-node115-loc-edge-4dd6f27/).
At 0x5ba61c4 the tree iterator indexes 20-byte keys at +8. At 0x5ba61e0
the value stride is 36 and the value base is +0xe4. The byte loaded
from +0xf0 at 0x5ba61fb is compared with 2 at 0x5ba621d. The output
cursor advances by 56 at 0x5ba6252. A bool at value offset 12 supplies
this end-of-iteration niche in the Rust witness.

Both tree constructors first collect the deque into a vector. Empty
input skips allocation, one row skips sorting, and the sort choice
changes at 21 rows (0x515e70e, 0x5156c32). The leaf allocations at
0x515e64d and 0x5156b57 request 632 and 408 bytes. The latter constructor
calls 0x5b4ca90 at 0x5156bfc. Its caller also uses 0x5b6ebc0, linking
both directions to the [subscriber layout](../RE-001-node115-foundation-subscriber-retain/).
This motivates the separate 16-byte sender and tail witness.

## Reproduction

From the repository root on Linux x86-64 with rustc 1.95.0, Python,
pyelftools and Capstone as recorded in the log. All builds and checks
are offline. No probe or captured binary is run.

```sh
p=research/work-items/RE-001-node115-foundation-map-transitions
bash "$p/build.sh"
python3 -B "$p/check.py" >work/re001-map-transitions/replay.log
cmp "$p/offline.log" work/re001-map-transitions/replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
for bounds in 5ba6080:5ba6381 515e5f0:515e77f 5156af0:5156cc8 4dd8960:4dd8eb1 4dd6a10:4dd7004
do
    objdump -d -Mintel --start-address=0x"${bounds%:*}" --stop-address=0x"${bounds#*:}" artifacts/node/115/hl-node
done
```

[build.sh](build.sh) uses the [locked dependencies](../RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.lock)
and [sender definition](../RE-001-node115-foundation-subscriber-drops/up.rs).
Following the [upstream sort experiment](../RE-008-node115-lifecycle-btreemap-from-vecdeque/),
[rows.rs](rows.rs) instantiates both collections in an rlib. This gives
[main.rs](main.rs) direct calls for insertion sort and indirect calls to
driftsort_main via 0x64e53a8 and 0x64eba80. Compiling rows as a local
module instead produces direct PLT32 calls to driftsort_main and lengths
398 and 471. Those two controls fail the extent test.

Two ThinLTO builds give identical linked files. All 1,488 bytes outside
38 four-byte PLT32 or GOTPCREL operands agree, with 1,502 of 1,640 equal
raw. The [shared scanner](../RE-001-node115-foundation-header-index/verify.py)
checks every operand, GOT addend or PLT import, and rejects truncation,
extension and a low-bit flip at each of the 1,640 positions, including
the fields. LSDA bytes agree, as do the FDE instructions after removing
trailing zero padding. Absolute unwind placement, CIE and personality
identity remain open.

## Limitations

The row layouts, upstream compilation boundary and domain names are
inferences. Neither enclosing insert is registered here. The helper
comparison logs lengths and differences outside source relocations
without giving those callees credit. In particular 0x51e3660 differs
at 770 unmasked positions, 0x4cc44d0 is 1,482 bytes against 2,126,
and both allocator bodies differ in length. Transitive relocation,
data, vtable, unwind and whole-ELF closure remain open. Next isolate
the sender destruction path inside bulk_push at 0x4cc44d0 with the
owning lane, and the key copy at the small-map miss in 0x4dd8960.
