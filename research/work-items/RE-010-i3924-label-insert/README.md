# RE-010 #3924 · Vacant insertion on the central spot deployment path

Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 527778d0d6. Static dependency comparison for action-dispatch.
The single new window belongs to foundation, dependency vendored-crates.
No first-party allocation, twin credit or acceptance change.

## Evidence

At 0x2c559e7 the [deployer label handler](../RE-010-i3924-spot-deploy-label/)
passes rsp+0x38 and rsp+0x20 in RDI and RSI. The call at 0x2c559f1
reaches [0x26f7950,0x26f7d31). The caller writes tag 0x1a2 without
using the returned pointer. The earlier store wrapper was 73 bytes.

The callee probes groups of sixteen control bytes. At 0x26f7a23
the capacity path passes one additional element in R8D. At 0x26f7b00
the entry stride is 56. Three words from the value go at offsets
0, 8 and 16, a hash at 24 and a 20-byte key at 32. After incrementing
the length it reads the selected bucket index, checks the new bound
at 0x26f7b3c and returns entries plus 56 times the index. This agrees
with the vendored IndexMap VacantEntry::insert returning a mutable
reference to a String. The specific key name and original crate
version remain inferred. Layout alone does not determine either.

## Implementation and comparison

[support.rs](support.rs) instantiates an ordinary insertion upstream.
[example.rs](example.rs) takes the vacant method address and exposes
fallible reservation and entry insertion as other users. Rust 1.95.0
(59807616e), edition 2021, overflow checks, ThinLTO, optimization 3.
The support rlib uses eight units and shared generics. The consumer
uses two units, shared generics disabled, inline threshold 920 and
import limit 800. The separate sharing choices keep reserve_rehash
and grow_one as GOT references. A single crate with fallible reservation
previously produced 973 bytes and direct calls. With these two crates
but without the entry user the 993-byte body matched with four extra
frame padding bytes. Changing the final consumer to three units gives
974 bytes. These configurations demonstrate sufficiency only.

[verify.py](verify.py) builds IndexMap 2.10.0 and hashbrown 0.15.2
from the locked [agent probe](../RE-010-node115-agent-set-insert-core/probe/)
and tikv-jemallocator 0.6.0 from the locked [label probe](../RE-007-node115-dex-registry-deployer-label/probe/).
The latter dependency is cached under work/. Only the compiler runs.
Two fresh map and consumer builds must agree. [bodies.bin](bodies.bin)
is the unplaced FUNC. The one FDE gives 923/993 raw-equal and 921/921
outside the following four-byte RELAs with addend -4. Conditional
placement from these bindings gives 993/993 without masks.

| Decimal offsets | RELA | Destination |
| --- | --- | --- |
| 67, 128, 283, 646, 868, 891, 906, 915 | PC32 | seven panic Locations, one repeated |
| 213, 416 | GOTPCREL | 0x64e6240 to 0x3ee4af0 and 0x64e6238 to 0x43bbe90 |
| 719, 793 | PLT32 | finish_grow 0x231dc90 |
| 882, 897, 924 | GOTPCREL | overflow and bounds slots 0x64df520, 0x64df848, 0x64df620 |
| 940, 981 | GOTPCREL | handle_error 0x64df498 and sdallocx 0x64df4a0 |
| 989 | PLT32 | _Unwind_Resume stub 0x63f0a50 |

All seven 24-byte Locations agree, including line and column. Their
pointer relocations resolve to the exact compiler paths at 0x43b901
and 0x44b746. Location addresses are layout inputs. The growth target
has 29 slots in .got. The [outside insertion](../RE-002-node115-indexmap-unique-payload-link/)
at 0x4ef58a0 pairs its call at 0x4ef597d with the growth call at
0x4ef5bcb. Reusing this pair selects the matching slot. All 28 other
slots fail, as do 993 single-byte mutations per build. Helper extents
are checked separately. The existing [rehash](../RE-002-node115-hashbrown-reserve-link/),
[growth](../RE-002-node115-vecdeque-growth-link/) and
[allocation](../RE-002-node115-alloc-vector-link/) windows retain their credit.

At the observed VAs, all 80 FDE bytes at 0x1132504, 32 CIE bytes
at 0x103d604 and 40 exception bytes at 0x230314 agree, including
padding. Six call-site records include landing pads +946 and +962.
[census.json](census.json) retains raw text, symbols, bindings, both
frames, the placed records and the three-unit control. The sparse placement does not
link the earlier caller's store wrapper to the new object.

## Calling the method directly

[caller.py](caller.py) recompiles the MIT label probe with the
same dependencies and shared-generics choices, without the store
wrapper. The engine reference follows the frozen flag test. The
extra 16-byte key and writer address come from the
[class lookup probe](../RE-010-i3924-class-lookup-chain/). This
consumer uses three codegen units, inline threshold 50 and default
import limit. The 16-byte key produces a second 363-byte hash that
fails outside the relocation field. Follow the caller's PLT32
references to select the actual key, lookup and insertion.

| ELF VA | FDE VA | Object | Ordinary rust-lld | Sparse |
| --- | --- | ---: | ---: | ---: |
| 0x2c55890 | 0x118cd6c | 359/395 | 370/395 | 395/395 |
| 0x2b6e540 | 0xd7ea14 | 359/363 | 363/363 | 363/363 |
| 0x26fe810 | 0xd46e1c | 268/300 | 279/300 | 300/300 |
| 0x2b41610 | 0xd7de98 | 471/471 | 471/471 | 471/471 |

Both builds agree on all four objects, direct edges and unwind
comparisons. The linked hash and writer are exact. LLD reproduces
the caller's references at +151 and +215. At +354 the direct
reference now names the **same** vacant insertion symbol as in the
993-byte comparison. This build emits just 81 bytes for it. LLD
retains the short implementation at its own address. The conditional
comparison instead uses the node's layout inputs, including the
0x26f7950 entry address. No code is spliced into the link.
[caller.json](caller.json) records both comparisons, four find
Locations, the short method and wrong-key control. No extra windows
for this second probe. Next resolve the inlining difference so a
single compilation reproduces all five bodies. External panic,
allocator and duplicate-check implementations remain open.

## Reproduce

Linux x86-64, Python 3.12, pyelftools 0.33 and rustc 1.95.0.
Run from the repository root. See [offline.log](offline.log).

```sh
p=research/work-items/RE-010-i3924-label-insert
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p"/*.rs
python3 -B "$p/verify.py" | cmp - "$p/offline.log"
python3 -B "$p/caller.py" | cmp - "$p/caller.log"
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
