# RE-001 #3906 · Spot range constructor and the two stable sorts

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 3aff542653. Static analysis only. The
[map-arm probe](../RE-001-foundation-spot-range/) compared the
constructor as an unregistered helper. This packet joins five paths,
checks the constructor's destinations and resolves the different sort
calls made by it and its tree collector. Only the complete .eh_frame
range [0x2da7d40, 0x2da7f0e) is registered. Addresses are ELF VAs.

## Observations

The field loads at 0x1a5e53c and 0x1eebf29 reference spot_to_range,
ensure_order_bucket_guard and the Hyperliquidity derive label.
[ranges.py](ranges.py) follows each dispatcher and the direct
calls from five previously compared readers.

| Dispatcher → call | Reader | Item call → callee | Builder call |
|---|---|---|---|
| 0x1923450 → 0x1923585 | 0x27b7180 | 0x27b7322 → 0x1bba6d0 | 0x27b73d0 |
| 0x2d88950 → 0x2d88b85 | 0x27be710 | 0x27be83d → 0x22a83b0 | 0x27be950 |
| 0x1923450 → 0x1923633 | 0x27f36d0 | 0x27f379d → 0x18caef0 | 0x27f3840 |
| 0x2d88950 → 0x2d88a41 | 0x2803960 | 0x28039e3 → 0x1de8960 | 0x2803ac6 |
| 0x1923450 → 0x1923948 | 0x280c9a0 | 0x280ca93 → 0x2648420 | 0x280cb20 |

The Spot and Range literals and both order_sz and points loads are
checked. The constructor compares qwords 40 bytes apart at 0x2da7d8c.
On duplicate, the signed JLE at 0x2da7dd0 skips deallocation for
nonpositive capacities. At 0x2da7de7 the builder compares against
64 before choosing deque or tree. These observations support the
SmallMap model of Spot to Option<Range>. They do not identify all
application types.

## Implementation and comparison

Two clean builds of the [Rust roots](../RE-001-foundation-spot-range/src/lib.rs)
per profile share a locked dependency build staged by the existing
map-json packet. Using the annotation dependency build gave 472 bytes.
The map-json profile at four units gives 420/462 raw bytes and
418/418 outside eleven four-byte PLT32 and GOTPCREL fields with
addend -4. Zero raw-identical builders. The checker verifies all
destinations, the stable sort pointer, unwind import, CIE/personality,
CFI and 44 LSDA bytes. Both one-byte shifts and 462 individual flips
fail with destination checks, including the sign branch and 64/65
threshold. One of two nearby 462-byte FDEs passes masking.
See [census.json](census.json), [bodies.bin](bodies.bin) and
[offline.log](offline.log) for raw hashes, differences and fields.

| Direct helper | Raw equal | Units |
|---|---:|---:|
| 0x239e9f0 tree collection | 342/376 | 10 |
| 0x24cf590 deque shrink | 336/362 | 4 |
| 0x26cc060 insertion sort | 191/191 | 4 |
| 0x36e7630 stable sort via 0x64e8458 | 251/278 | 4 |
| 0x2dddcd0 vector cleanup | 124/132 | 4 |
| 0x2de25b0 deque cleanup | 78/94 | 4 |

The four-unit collector was 2,822 bytes. At ten units the symbols for
its Vec conversion, node bulk build and insertion sort also qualify
at 0x22c3b30, 0x1d18080 and 0x26cc060. The collector calls through
0x64e5150 to 0x36ed410. Its sort matches the builder sort under masking.
The field at +192 instead resolves to 0x3e71cd0 for the collector and
0x3eb6c90 for the builder. Both 1,710-byte inner sorts match their
respective Rust callees outside fields. The 273-byte deque loop at
0x24fe430 also qualifies.

The collector sort needs four units (326 versus 278 bytes at ten),
the two sorts' cleanup at 0x36d06a0 needs ten (132 versus 137 at four)
and collector cleanup at 0x242b9e0 needs four (137 versus 132 at ten).
Within each alternate profile every same-name candidate of the
required length must agree. None of these helpers receives credit.
A single linked graph, further sort recursion, vtables, allocator,
panic implementations and final placement remain open. No identity
gate change. Next distinguish the quicksort callees of both inner sorts.

## Reproduce

Linux x86-64 from repository root with locally cached Cargo inputs,
binutils, Python, capstone, pyelftools and rustc 1.95.0. [check.sh](check.sh)
builds in fresh directories by default. Neither probe nor capture runs.

```sh
p=research/work-items/RE-001-node115-range-builder-2da7d40
bash "$p/check.sh" >work/range-replay.log
cmp "$p/offline.log" work/range-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x2da7d40 --stop-address=0x2da7f0e artifacts/node/115/hl-node
```

To regenerate use `python3 "$p/ranges.py" OUTPUT/a --write` with
the neighbouring a10 build present. Register via
`python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --register`,
then run `make catalogue` and `python3 tools/byte_window_overlaps.py`.
