# RE-002 · Testing three proposed signal-hook Vec drops

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The harness same-extent census had compared three complete 195-byte FDEs with the drop glue for a vector of `(i32, signal_hook_registry::Slot)`. The unlinked section for that candidate had seven differences outside relocation fields at each site. A new control with an eight-byte offset and a 192-byte stride reproduced its compiler bytes, including the same seven differences. This rules out that particular code shape. The original records and their negative comparisons remain available in `RE-002-i3929-harness-same-extent-census`.

## Physical layout

This MIT probe adapts the project's `RE-001-node115-foundation-vec-drop-variants` harness. It takes pointers to the compiler's `drop_in_place::<Vec<Entry<P,N>>>` functions. The only field requiring destruction is a potentially panicking member at byte offset 8P. Each entry occupies 8(P + 1 + N) bytes. The member is a stand-in for opaque drop work. The comparison establishes the vector drop shape only. The actual field types, destructor implementation and dependency responsible for the elements remain unknown. No signal-hook source identity is claimed.

| FDE start | Member offset | Stride | Prior raw | Compiler raw | Local executable raw | Outside relocations |
|---|---:|---:|---:|---:|---:|---:|
| 0x22fa780 | 88 | 576 | 166 | 173 | 173 | 171/171 |
| 0x36ceaa0 | 24 | 144 | 166 | 173 | 173 | 171/171 |
| 0x38eb4f0 | 24 | 144 | 166 | 173 | 173 | 171/171 |
| 0x3d82cb0 | 24 | 144 | 175 | 175 | 175 | 171/171 |

Only the first three comparisons are proposed updates. The fourth FDE is a corroborating control. In 970ef220acda6505bca816bdcd1d81b67ca85233 the existing `node115-alt-l1map-library-3d82cb0` uses the same narrow compiler bytes from its own independent probe. Its ownership and comparison remain unchanged.

Independent disassembly checks support these layouts. At 0x2784a20 the initial member address uses +88 and both cleanup iterations advance by 576. Its callee 0x231c200 uses that stride and calls 0x22fa780. For the other layout, 0x36e5c20 calls both 0x3e11100, which advances by 144, and 0x36ceaa0. A separate path at 0x3887210 calls 0x38eb4f0 and 0x356d9c0, where two 144-byte steps pair with loads at +24. Its callee 0x3dc0f90 also advances by 144 and calls 0x3d82cb0. The member-offset inference uses both this context and the code-shape tests. Offsets in `records.json` under `witnesses` identify the instructions relative to each disjoint function.

## Comparisons

Two clean offline builds produced identical post-ThinLTO objects and identical local executables. The comparison reads those files before opening the captured node. Compilation and linking use only the Rust source, toolchain and locked dependencies. The script scans complete .text FDEs of the compiled lengths, finding exactly these four relocation-qualified results across seven layouts.

`bodies.bin` contains the unmodified compiler sections. `records.json` records the original object relocations, raw differences, controls and provenance. `local-link.json` separately compares the functions from the real local executable. Each result has six unresolved four-byte operands at offsets 49, 95, 145, 177, 185 and 191. These correspond to two destructor calls, two deallocations, unwinding and panic during cleanup. Both the object and the local link yield 694/780 matching bytes in all. None of the four FDEs is raw-equal. Every byte outside the 24 relocation bytes per function matches. No target-derived address is inserted into a candidate.

The script rejects member displacements changed by eight bytes, competing strides including the length-changing cases, all other layouts, 684 individual flips outside relocation fields and 24 omissions of a relocation entry. Only the four compared vector bodies are in scope.

## Offline replay

Use rustc 1.95.0, an offline Cargo cache for the lockfile, GNU readelf, Python 3, pyelftools and Capstone. From the repository root run

```sh
packet=research/work-items/RE-002-node115-signal-vec-layout-probes
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --target-dir "$scratch/$tag" --build
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The executable's link layout may depend on local tool versions. Pass `--output-dir` with a fresh path to inspect fresh results if the local link comparison changes. Both the capture and the compiled probes are read statically.
