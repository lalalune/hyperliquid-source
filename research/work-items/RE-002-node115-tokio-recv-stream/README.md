# RE-002 #3929 · H2 RecvStream cleanup

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static ELF comparison. Neither node nor probe executable was run.

## Original failure and new build

The [Body cleanup](../RE-002-node115-tokio-hyper-body-wake/) recorded a 109-byte local RecvStream cleanup against a 108-byte FDE at 0x2e898b0. In the [control builds](controls.log), ThinLTO import limits 80, 160, 250 and 350 all kept the first indirect call through the GOT to `RecvStream::drop`. Giving the H2 package 256 codegen units makes that call direct to `OpaqueStreamRef::clear_recv_buffer`. Both callees span 682 bytes. The compiler emitted each form independently.

The [Hyper harness](../RE-002-i3929-hyper-fork-tracing-log-census/harness/) with the [bounded sender lockfile](../RE-002-node115-tokio-bounded-send/Cargo.lock) builds Hyper 0.14.16 and H2 0.3.26. Rust 1.95.0 with ThinLTO, 256 H2 units, 64 Hyper units and 32 final units emits **24 distinct objects**, each containing a 108-byte RecvStream cleanup and an 81-byte FlowControl cleanup. The [checker](compare.py) takes each unmodified section from its own ELF object. It checks the link map, symbol table, section extents, relocation types and local linked bodies. The executable SHA-256 was `558a4c60d528165f234c9c1c30fad8d5ad10691581bea78cb1b6f5742bff3bfe` in both builds.

## Why the old aliases stay retired

A [prior audit](../RE-001-node115-foundation-fde-twins/rule-h-component-before.json) retired 23 aliases of a single [forwarder source](../RE-011-i3922-forwarder-response-drops/) at 0x174def0. All 23 differ from that source's node reference at +90. The earlier canonical row remains in place, and every retired ID stays absent. Each new comparison has an independent object, compiler section and helper instance. The [records](records.json) include the previous IDs for traceability.

The [build records](local.json) show the compiler object and linked address of every pair. All 24 wrapper sections have identical bytes before relocation. Each wrapper calls its **own** local FlowControl section at +90. The checker rejects all 552 cross-object pairings. All paired FlowControl sections agree outside their five relocations, and each resolves all five to the same common destinations within its own executable. These facts distinguish separate compiler copies of one type from unrelated functions with similar bodies.

In each ELF the 24 wrappers also share these endpoints. The helper comparison counts use the original unlinked compiler bytes.

| Operand | Local role | Node #115 | Raw agreement |
| --- | --- | --- | --- |
| +8 | OpaqueStreamRef::clear_recv_buffer | 0x1799710 | 594/682 |
| +17 | OpaqueStreamRef::drop | 0x179ba40 | 1,267/1,469 |
| +42 and +71 | Arc::drop_slow | 0x179b6a0 | 135/175 |
| +79 and +104 | panic_in_cleanup | 0x1680cab | 12/20 |
| +98 | _Unwind_Resume | 0x63f0a50 | PLT symbol only |

The 36-byte panic message agrees in both executables. The helper comparisons also agree on all non-relocation bytes. None of these helpers or FlowControl copies gets an additional comparison window.

## Boundaries and limits

The [compiler bytes](bodies.bin) compare against the remaining 23 complete node FDEs at 1,833/2,484 raw positions and 1,748/1,748 positions outside the 184 four-byte fields. The retained linked copies agree at 1,824 raw positions. No target operand enters a build or comparison source. All 184 fields remain unresolved. **Zero functions are raw-equal.**

Pairing uses increasing wrapper addresses in each ELF after independently validating both graphs. Any permutation of the typed pairs gives the same unlinked comparisons. The order is bookkeeping and cannot recover original codegen-unit identities or predict layout. The control at 0x174def0 consumes its own local pair without adding a window. Compiler flags, exact original dependency graph, and higher-level caller semantics remain open.

## Offline replay

Run from the repository root with Rust 1.95.0, cached Cargo dependencies, LLVM's linker, GNU readelf and objdump, Python 3.11 or newer, pyelftools 0.33 and Capstone 5.0.7. Use fresh directories for builds.

```sh
p=research/work-items/RE-002-node115-tokio-recv-stream
(cd "$p" && sha256sum -c MANIFEST.sha256)
for tag in a b
do
    python3 -B "$p/compare.py" --build --target-dir "work/recv-stream-$tag"
done
python3 -B "$p/controls.py" work/recv-stream-controls --build
```

Omit `--build` to recheck retained outputs. The first root reused dependency builds from the smaller harness controls. The second started empty. Both matched all retained build provenance under `--strict-local`. Default replay validates each build against its own link map and objects and compares regenerated deterministic evidence. [Offline results](offline.log) include 1,824 literal flips and 192 omitted-field failures over the full set, including the control.
