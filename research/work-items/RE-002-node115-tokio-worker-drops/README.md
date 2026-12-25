# RE-002 #11389. Worker cleanups and the plain Tokio spawn

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, vendored-crates, Tokio 1.53.1.

The [80-byte layout probe](../RE-002-node115-tokio-spawn-monitor/)
matched the monitor spawn but its four candidate destructors missed
the 481-byte extent. The [project worker](../../../src/node115-base/src/worker.rs)
build also left an extra jump in both monitor cleanups. Can the same
worker driver produce those cleanups and the missing plain worker spawn?

## Result

All four complete .text FDEs match byte for byte after placement.
The [compiler pool](bodies.bin) and [placed pool](placed.bin) follow
the order below. The two sampler variants share a compiler section
and target address. That interval is counted once.

| Start | Function | Direct | Fields | Placed |
| --- | --- | ---: | ---: | ---: |
| 0x15bd700 | Plain monitor cleanup | 425/481 | 14 | 481/481 |
| 0x15bda90 | Sampler cleanup | 255/303 | 13 | 303/303 |
| 0x15bdbc0 | Traced monitor cleanup | 319/371 | 13 | 371/371 |
| 0x15c8d30 | Plain measured worker spawn | 361/446 | 21 | 446/446 |
| Total | | 1,360/1,601 | 61 | 1,601/1,601 |

The unplaced comparison has 1,354/1,354 matching literals. The 247
other bytes are 61 four-byte ELF fields and a three-byte register
rewrite for the GOTTPOFF initial-exec to local-exec relaxation.
The final comparison has zero masks. [Records](records.json) contain
both comparisons, all fields, decoded inputs and every shifted-target
control. Altering any one link input by eight changes the resulting
body. Each literal bit flip, omitted field or TLS instruction byte
mutation fails the unplaced comparison.

## Compiler experiment

The [worker build](../RE-002-node115-tokio-spawn-worker/) emits the
metrics Arc release in a different codegen unit. Its definition carries
`nounwind`. The spawn module sees a declaration. Use LLVM 23.1.5
`llvm-link --only-needed` to link those modules at their original
post-ThinLTO stage. Keep all Rust source unchanged. Running standard
LLVM optimization after this import lets the compiler remove redundant
cleanup work. The following lengths retain the unsuccessful variants.

| Pipeline | Plain cleanup | Sampler | Traced cleanup | Plain spawn | Plain monitor spawn |
| --- | ---: | ---: | ---: | ---: | ---: |
| Separate module, default O3 | 486 | 316 | 376 | 591 | 678 |
| Linked, no-op | 486 | 316 | 376 | 590 | 679 |
| Linked, function-attrs and simplifycfg | 481 | 303 | 371 | 590 | 679 |
| Linked, default O2 | 481 | 303 | 371 | 446 | 511 |
| Linked, default O3 | 481 | 303 | 371 | 446 | 511 |

The linked O2 and O3 builds agree on all seven spawn sections, the
four outer cleanup sections and their relocation records. The checker
also confirms the other six previously compared spawn addresses. This
does not identify the original module partition or optimizer sequence.

## Independent placement checks

Before calculating any field the resolver receives an ELF copy with
all four subject ranges zeroed. The code reader refuses requests for
any of those functions. Only after constructing the placed sections
does the checker compare them with the original FDEs.

* The other four spawn callers identify their cleanups through four
  direct calls each. The [plain monitor poll](../RE-001-node115-foundation-worker/)
  identifies the worker spawn at its +461 field.
* The two [supervision](../RE-001-node115-foundation-supervision/)
  references at 0x15b73c0+1647 and 0x15b8e40+314 agree on the reporter
  destructor. Two other traced cleanups identify the instrument
  destructor. Both destinations match their compiler bodies outside
  fields.
* A unique 30-byte release FDE supplies the metrics Arc GOT entry.
  The 715-byte crash watcher cleanup has one matching FDE. Its
  compiler references identify the allocator and Timer calls, the
  two scheduler Arc slots, panic cleanup and unwind. The independent
  plain and traced monitor spawns supply shared symbols, data references
  and TLS displacement. Only the register encoding comes from the
  worker's own TLS load.
* The [published measured task probe](../RE-002-i11389-tokio-metrics-spawn/)
  has a single matching 211-byte cleanup FDE. The multi-thread
  allocator's vtable poll thunk selects the worker poll path. The
  common callback at vtable offset 24 identifies its current-thread
  constructor and corresponding spawn wrapper. These two resolutions
  use disjoint code and data.
* For compiler PC-relative fields write the independently determined
  symbol, PLT or GOT address plus the recorded addend minus the field
  address. The single TLS operand instead takes the context offset
  agreed by the two monitors. The checker applies the register-preserving
  instruction rewrite from the original compiler register bits.

This result is limited to the four placed functions. The newly built
measured-task cleanup still has 201 bytes against 211. Its local Timer
helper has 210 against 136. The caller placements use separate evidence
as described above. Other helper bodies, allocator internals, unwind data,
all original source types and whole-node equivalence remain open.

## Offline reproduction

Use the [traced worker build prerequisites](../RE-002-node115-tokio-spawn-worker/#offline-replay)
with LLVM 23.1.5 `llvm-link` also present. Keep the original P01
Cargo.lock (signal-hook-registry 1.4.8). From the repository root,
after preparing the paired release dependency directory `$dir`, run

```sh
set -eu
here=research/work-items/RE-002-node115-tokio-worker-drops
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/rebuild.py" "$dir"
```

[rebuild.py](rebuild.py) uses 16 codegen units for both Rust worker
crates. The final compiler commands are

```sh
llvm-link --only-needed "$spawn_bc" "$release_bc" -o linked.bc
opt -passes='default<O3>' linked.bc -o stage.bc
llc -O3 -filetype=obj -trap-unreachable -no-trap-after-noreturn \
    -x86-relax-relocations=false -relocation-model=pic -function-sections \
    -data-sections -o module.o stage.bc
```

The [log](offline.log) records two offline compilations with
independent output directories. Neither the node nor a probe runs.
