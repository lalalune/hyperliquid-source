# RE-001 #3929 Three metric line writers at 0x14c3370, 0x14c34f0 and 0x14c3670

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository reference e63905d80d5631b48e37149b4cbfe6f6b5a4beb7.
Foundation with ABCI consumers. Static only. No gate requested.

## Evidence

ELF VAs with exclusive ends. The [ABCI observer](../RE-008-abci-step-observer-writer-115/README.md)
uses the first writer. [Its second liner](../RE-008-abci-step-observer-flush-115/README.md)
uses the next. The third has a different caller.

| Writer | Caller and call instruction | Serializer | Raw equal | Fixed |
|---|---|---|---:|---:|
| 0x14c3370..0x14c34e5 | 0x1547530 at 0x15489bb | Stats 0x1548f40 | 336/373 | 329/329 |
| 0x14c34f0..0x14c3665 | 0x1547530 at 0x1547d71 | Sample 0x15492c0 | 336/373 | 329/329 |
| 0x14c3670..0x14c37e5 | 0x1545900 at 0x1545c5b | Delta 0x1545eb0 | 337/373 | 329/329 |

All three allocate 128 bytes, call their serializer at +81, dispose
of errors or append LF on success, grow on a full buffer and call
0x14c37f0 at +253. At 0x1547bea the observer stores r13 at rsp+0x180
and at 0x1547d66 passes that slot's address in rdx. The second writer
loads rbx from [rdx] at +17. The others take the record pointer directly.
Instantiating the generic writer with a reference to Sample reproduces
this extra indirection. A direct Sample changes six fixed bytes at
+11, +13 and +16 through +19, matching the first writer's unplaced
bytes instead. This discriminates the argument layouts. Concrete source
names, time format and ownership of the borrowed data remain inferred.

Count each complete emitted body once under foundation. All three are in
the foundation mapping and share its liner and its three registered
metric serializers. The first remains an ABCI entry dependency. The
[scope replay](../RE-001-node115-error-object-tables/README.md) checks
each incoming edge and excludes a second ABCI count. Stats and Delta
compile to identical unplaced bytes in **distinct** STT_FUNC sections
with different serializer relocations. The three target-aware keys
differ. Only one of the three had entered the previous working set.

## Reproduce

Run from the repository root on Linux with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, rustc and Cargo 1.95.0. Only compilation and
static ELF reads are used. Neither probe nor node runs.

```sh
d=research/work-items/RE-001-node115-metric-frames
python3 -B "$d/census.py" > work/frame.log
diff -u "$d/offline.log" work/frame.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

[census.py](census.py) verifies the MIT [JSON writer probe](../RE-012-node115-json-line-writer/README.md)
and uses its locked offline build for dependencies (Cargo.lock SHA-256
5c89e3a522092b86793ae815d5cf83f67d1ec30f068c16c6f15cdd804ebbff67).
It reuses the base modules up to their formatting fixtures, adding
[three record models](metrics_extra.rs), the [writer](frame.rs)
and a [compile-only root](probe.rs). The dependencies include chrono
0.4.38, serde 1.0.229, serde_json 1.0.154 and tikv-jemallocator 0.6.0.
The probe uses edition 2021, opt-level 3, overflow checks, ThinLTO,
save-temps and two codegen units. Four units give three 378-byte
functions. A separate binary crate produced 373 bytes with reordered
growth and allocation failure blocks. Equal length alone failed.

## Implementation and comparison

Two fresh rustc compilations agree. [bodies.bin](bodies.bin) contains
three original unplaced object sections in table order. [census.json](census.json)
retains target bytes, raw counts, all 33 bindings, per-symbol hashes,
negative build bytes, both FDEs per row and exception data. Only
four-byte PLT32 and GOTPCREL fields with addend -4 are excluded.
Check each destination separately and resolve GOT RELATIVE addends.
The 64-byte FDEs agree outside CIE, PC and LSDA pointers. The latter
two decode to the expected addresses. Each 28-byte exception table
agrees. CIE and personality closure remain open. Truncation, extension
and one flipped bit per byte including all masked operands fail.
Swapping the serializers also fails the destination check.

The same objects reproduce three shared dependency functions outside
12 fields, each destination checked. These add no first-party members.

| Helper | Raw equal | Fixed |
|---|---:|---:|
| io::Error drop 0x14c4d00 | 189/209 | 189/189 |
| RawVec reserve 0x14cac50 | 130/142 | 130/130 |
| finish_grow 0x14cab60 | 217/233 | 217/217 |

The local drop in the caller object matters because a second copy
has the same name. The reserve relocation selects finish_grow by
its full symbol before omitting the temporary-directory-dependent
LLVM numeric suffix from two JSON labels. No body bytes change.
Allocator internals, dynamic drops and unwinding across helpers are open.

Four same-build extents disagree. The append is 169 versus 171 bytes,
Stats 1320 versus 883, Sample 874 versus 516 and Delta 775 versus 326.
The [separate append comparison](../RE-012-node115-json-line-writer/README.md)
and serializer waves [4](../RE-001-node115-first-party-serialize-wave4-census/README.md),
[3](../RE-001-node115-first-party-serialize-wave3-census/README.md) and
[2](../RE-001-node115-first-party-serialize-wave2-census/README.md)
remain distinct. Replay checks those serializer object bytes against
their FDEs outside recorded relocations and verifies 26 ordered field
names from the model against PC-relative literal references. The
remaining Stats field uses helper 0x1554100. This supports the destination
assignments without claiming one linked build. Next recover the extra
two bytes of 0x14c37f0 while retaining the three exact writer shapes.
