# RE-002 · #11364 · Which build omits the opening row at 0x5a4e770?

One new object-backed match for `node-runtime` on Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. The shared checkout
advanced during analysis. The two selected wave6 registry rows were unchanged.
Local origin/main `4777e4091375cc1917d6a0fa6e9704853f30d3d7` retains this
[open case](../RE-002-i11364-build-variants/README.md). No network or submission.

## Evidence

[Bulk results](../RE-002-node115-unwind-comparison/results.tsv) bind both callers
to record `6354b22bf051138f`, equal only for the second. The
[earlier investigation](../RE-002-i11364-callsite-windows/README.md) left
the first caller open. One wave6 build now emits both records and the exact
same Arc symbol serves both callers. All addresses below are original ELF VAs.

| Entry and extent | Incoming instruction | FDE | LSDA | Literal code equal |
|---|---|---|---|---|
| 0x5a4e770 + 132 | 0x5a44528 | 0x13a6f08 | 0x3e6a20, 12 B | 108/108 |
| 0x2c9b1b0 + 132 | 0x2cee0ce | 0x1193638 | 0x273288, 16 B | 108/108 |
| 0x5a8e7c0 + 57 | both +0x20 via 0x64e4cb8 | 0xfc5154 | absent | 49/49 |

The 132-byte unlinked bodies are identical. Both target jumps use `ff 25`
and a GOT displacement. The first table is `ffff0108450569004a3a0000`.
The twin adds the no-pad row `[0,69)`, giving
`ffff010c00450000450569004a3a0000`. Both protect the five-byte
`call` at +0x45 with landing pad +0x69 and end with [74,132) without
a pad. Both omit the type table and have zero actions. The call at +0x3b
goes via 0x64df4a0 to 0x635de30 in both. The tail jump leaves no caller
return PC. No runtime behavior was tested.

## Implementation and comparison

[build.sh](build.sh) copies the [wave6 harness](../RE-012-i3927-node-runtime-first-party-logic-wave6/harness)
and its lockfile into ignored scratch. It retains the root drop and adds a
private counterpart in `dep` using [probe.rs](probe.rs), adapted from wave6.
A `Vec<u8>` payload models the helper's buffer release at +0x13 and 40-byte
Arc allocation release at +0x31. The old six-word payload produced a 30-byte
helper. A direct noinline Drop method in dep yielded a 133-byte caller with
an indirect cleanup call. A private noinline helper called by the drop
method preserves the five-byte direct call. Both unwinding cleanup bodies
are stand-ins. Their target destinations remain distinct at 0x5a4fc50
and 0x2c9cbf0. Resume targets 0x63f0a50.

With one dep codegen unit, the caller sees a `noinline nounwind` definition
of Arc::drop_slow. The root sees only a declaration lacking `nounwind`.
Changing **only the dep codegen-unit count** to 16 (apart from the output
suffix) separates the dep caller and Arc into units 0 and 2. The caller
then sees the declaration and gains the extra row. Caller and Arc code stay
byte-identical across builds before linking. This establishes a sufficient
build condition in this probe. The node's actual crate partition, payload
type and compiler options remain unknown.

[records.json](records.json) preserves both sides' code, CIE, FDE, LSDA,
types, relocations, sampled xrefs and post-ThinLTO IR lines. Object offsets
are section relative. Text links give field offset, ELF kind, symbol, addend
and node destination. Only the four-byte displacements at caller offsets
34/61/70/93/120/128 and helper offsets 21/51 are excluded from literal
comparison. Kinds 9 and 4 are GOTPCREL and PLT32 with addend −4.
The verifier checks destinations and dynamic RELATIVE bindings separately.
It compares the CIE personality field (+19) by symbol through DW.ref and
0x64efa28 → 0x5cad7b0, FDE CIE reference (+4) by CIE content, initial PC
(+8) by function binding and LSDA pointer (+17 when present) by table.
No CFA padding, opcode, LSDA or type masks.

## Reproduce

From repository root with cached locked crates, Linux x86-64 rustc/cargo
1.95.0, llvm-dis 23.1.5, Python 3.14.10 and Capstone 5.0.7. The log used
a scratch Cargo cache populated from the six locked registry archives
and their local sparse-index entries. An existing populated Cargo home works.
Set JEMALLOC_OVERRIDE to an installed libjemalloc.so if its path differs.
This skips the native build. The linker is /usr/bin/true. Only build tools
and host build scripts run. Neither target nor harness is executed.

```sh
p=research/work-items/RE-002-node115-i11364-pair-a
sha256sum artifacts/node/115/hl-node
bash "$p/build.sh"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

[Offline validation](validation.log) records two single-job frozen release
emissions sharing cached dependencies, the split control, source hashes
and object hashes. Three complete registry/FDE/symbol intervals, zero
raw-equal code bodies, three equal outside relocation fields, zero unmatched.
Three normalized frames equal including padding. Both present LSDAs equal
raw. Swapping the callers gives `call-site-ranges` both ways. In-memory
changes to the landing pad, CFA, jump opcode and Arc relocation addend
are rejected. The twin and helper were already matched and earn no new credit.

No registry edits, progress gate, linked layout or whole-section claim.
Repository-wide checks belong to the coordinator. Next, test whether the same
placement with the shared helper also resolves the wave7 caller 0x5a4c620.
