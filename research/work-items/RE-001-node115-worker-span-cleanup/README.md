# RE-001 · #3906 · Traced worker destruction on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Question and scope

Which cleanup sections implement the traced constructor, handoff and monitor,
and do their exception paths agree with the independently compiled
[worker](../RE-001-node115-foundation-worker/)? The earlier same-extent
scan reported an occupied overlap at `0x14f0200`. The [peer report](../RE-002-i3929-harness-same-extent-census/peer-comparisons.tsv)
records the repeated comparisons. Each interval keeps one registry owner.

## Observations

The worker ThinLTO objects contain five copies each of three drop sections
and one instrumented drop implementation. Copies of a section agree in code,
relocation roles, exception data and frame instructions. Searching complete
`.text` FDEs at the four lengths gives the following census. Every byte
outside the compiler's four-byte PLT32 and GOTPCREL fields must agree.

| Compiler symbol family | Bytes | FDEs | Fields per body | LSDA bytes per body |
| --- | ---: | ---: | ---: | ---: |
| Option of tracing span Inner | 35 | 25 | 1 | 0 |
| tracing Span | 123 | 24 | 4 | 28 |
| Instrumented pinned boxed future | 149 | 5 | 7 | 40 |
| Instrumented Drop implementation | 305 | 1 | 4 | 36 |

Three task paths connect to the worker evidence. All five call the
305-byte implementation at `0x14fb5f0`. The task and its span converge on the
same inner cleanup. The table gives virtual addresses in hexadecimal.

| Context | Task | Span | Inner |
| --- | --- | --- | --- |
| Constructor | 14f0160 | 14f0200 | 14f0990 |
| Handoff | 15dbdd0 | 15dd4a0 | 15df160 |
| Monitor | 15f10f0 | 15f3b40 | 15f5ac0 |
| Unassigned | 146df30 | 1470890 | 1472b60 |
| Unassigned | 15bc3f0 | 15bdf70 | 15bf410 |

## Reconstruction and limits

[The verifier](verify.py) extracts the compiler sections from the Rust 1.95.0
worker probe. For these five tasks, the first subsequent matching Span
section predicts the span address. For the 24 spans, the first subsequent
matching Inner section predicts the cleanup address. No span in this set
selects `0x17b0520`. This ordering rule came from exploratory analysis of
#115. It is a retrospective check on this image. The candidate search and
placement still work with all 640 measured operand bytes set to `0xa5`.

The inverse relative relocations for three whole-body anchors supply the
GOT slots for [Arc drop_slow](../RE-002-node115-tracing-subscriber-link/)
at `0x5cffff0`, [panic_in_cleanup](../RE-002-node115-sysroot-call-link/)
at `0x1680cab` and [sdallocx](../RE-002-node115-jemalloc-source-link/)
at `0x635de30`. The dynamic symbol, JUMP_SLOT and PLT stub yield
`_Unwind_Resume` at `0x63f0a50`. Each displacement is the selected destination
plus the compiler addend minus the field address.

For unwind comparison, use the target's CIE, FDE and LSDA addresses,
the CIE back-reference and the unique relative slot of
[rust_eh_personality](../RE-002-node115-std-vtable-link/) at `0x5cad7b0`.
Check the re-encoded CIE and FDE bytes including CFI and padding against
the complete records. The 55 FDEs occupy 2,420 bytes. All 30 distinct
compiler exception tables match, including 908 bytes and 131 call-site
entries. These comparisons use the observed section layout.

The unplaced [compiler bytes](compiler.bin) match 4,317 of 4,877 bytes,
including 4,237 of 4,237 outside relocations. All 55 qualify, zero are
raw-equal and zero fail. [Templates](templates.json) retain the fields.
[Predicted bytes](placed.bin) match 4,877 of 4,877 after computing 160
fields. This is a diagnostic only. [Records](records.json) keep both hashes,
offsets, operands, raw differences and unwind details for each FDE.

At `209ea4ebac` 33 extents were already registered with identical unplaced
compiler hashes. The 22 additions use only unplaced ET_REL code, 20 inner
cleanups and two Span drops. These cover 946 dependency bytes, 842 equal
before masking and 834 of 834 equal outside 112 relocation bytes. The two
Span drops at `0x43558f0` and `0x5bcc3b0` use the fresh worker build. Their
different calls to `0x43570d0` and `0x5bcc500` are verified separately.
The [prior retirement](../RE-001-node115-upper-twins-7/) remains in effect.

Shared code shape does not establish the original Rust type of each copy,
its caller, all dynamic dispatch implementations or full worker identity.
No first-party credit, component denominator or gate changes.

## Offline replay

Use a populated offline Cargo cache for the three existing locked harnesses.
The two builds used the unchanged worker probe, checked overflow, ThinLTO
and 16 worker codegen units. [Offline output](offline.log) includes both
object replays, the archive replay and the mutation tests. No target or
probe executable runs. New evidence code is MIT. The probe retains the
upstream Rust, tracing 0.1.41 and allocator licenses of its input packets.

```sh
p=research/work-items/RE-001-node115-worker-span-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
for run in a b; do
    out=work/worker-span-$run
    bash "$p/build.sh" "$out"
    python3 -B "$p/verify.py" --objects "$out/objects"
done
python3 -B "$p/verify.py"
python3 -B -m pytest -q tests/test_worker_span_cleanup_115.py tests/test_foundation_worker_paths_115.py
```
