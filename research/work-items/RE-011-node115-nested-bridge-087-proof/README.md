# RE-011 #3917 · Bridge digest cleanup in node #115

Linux x86-64 ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `35e1f98ed210f6f29a098700b47c42a10d8479a0`. Which owned
buffer does the caller protect across the two digest calls?

## Evidence

Change types: non-ui

Proof of change: [batch 3](../RE-011-node115-bridge-identity-batch-3/)
already placed the 696 text bytes including both cleanup blocks.
[Selector output](../RE-001-node115-bridge-selector-output/) records
target unwind data. This packet independently compares the compiler's
exception table and frame records to bind the calls to those blocks.
Only this README, verifier, output and manifest change.

The [child manifest](../../../src/node115-bridge-preimage/permutation-adapter/Cargo.toml)
exposes shared permutation source. The parent calls permute directly on
its padded block. The [native path](../RE-005-node115-bridge-preimage/)
instead reaches 0x5cda380 via update and finalize. The verifier resolves
four static RIP-relative permutation calls via RELATIVE slot 0x64ecb70.
These are possible edges. The prior selected 64-byte path uses only one.
The existing batch 3 probe instantiates the bridge method with opaque
digest helpers. It supplies the caller's Rust ownership and unwind model.
Neither the probe nor the adapter establishes production linkage.

### Observed placement

The preceding dispatcher FDE at 0x12aa5a4 supplies its CIE, text end,
frame end and PC-relative LSDA. Its omitted LPStart/type table and
ULEB call-site length give 188 bytes at 0x33e35c. Assuming adjacency
and four-byte alignment predicts 0x33e418, 0x12aa5f8 and 0x4526e40
before reading the compared records. Index row 83036 agrees.
The [standard library comparison](../RE-002-node115-std-vtable-link/)
identifies rust_eh_personality at 0x5cad7b0. A unique RELATIVE pointer
to it supplies the indirect CIE reference.

The object uses three PC32 relocations with zero addends, computed as
symbol minus field address, plus an absolute 64-bit personality reference.
Recompute the backward CIE distance and record length after removing
four terminal DW_CFA_nop bytes for four-byte alignment. No masks.
The 32-byte shared CIE differs at four bytes before placement. The
72-byte object FDE differs at 12 retained bytes plus four trimmed bytes.
The 44-byte LSDA including padding already agrees. After placement
32/32, 68/68 and 44/44 match respectively. The shared CIE is context.
The caller still has 72 raw text differences across 18 RELA fields.
We check its object and placed text against batch 3, with no new text
membership. ELF types 2, 4 and 9 denote PC32, PLT32 and GOTPCREL.

### Observed routes and interpretation

The seven contiguous action-zero entries cover all 696 bytes. Lookup
uses the return PC minus one. Intern at 0x4526eb1 selects 0x45270cc
with capacity from rsp+0x1b8. Update at 0x4526fd6 and finalize at
0x4527007 both select 0x45270d9 with capacity from rsp. The intermediate
memcpy has no pad. R14 loads from rsp+8 at 0x4526fc1 and survives
through finalize under the SysV callee-save contract. Both pads save
RAX in RBX and converge at 0x45270e0. Zero size skips deallocation.
Otherwise the call through 0x64df4a0 receives R14, size and zero.
Both paths pass RBX to _Unwind_Resume.

This binds the two digest cleanup edges to the encoded preimage allocation
rather than the earlier formatted string. In particular the state copy
reuses the old string descriptor area. Changing LSDA byte 21 or 32
individually from 99 to 8c hex routes a digest call to the valid string
pad. The independent route check rejects each mutated table.

Runtime logs: [offline.log](offline.log) contains compiler bytes, RELA,
helper edges, comparison counts, cleanup instructions and controls.

Test results: Python 3.12.3, Capstone 5.0.7 x86-64 detail, pyelftools
0.32, rustc 1.95.0 Linux AMD64. The verifier runs Cargo rustc with
two jobs, locked offline release and save-temps using the existing
batch 3 manifest. Six parent tests pass including 64 reference vectors.
An existing global-constants unused import warning remains.

```sh
p=research/work-items/RE-011-node115-nested-bridge-087-proof
make doctor
make verify
cargo +1.95.0 test -j2 --release --offline --locked --manifest-path src/node115-bridge-preimage/Cargo.toml --target-dir work/n87tests
python3 "$p/verify.py" >work/n87replay
cmp "$p/offline.log" work/n87replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```

No captured execution, signing or claim that either helper actually
unwinds. Adjacency is local to this pair. No general linker model,
helper equivalence, full-suite result or gate change. Coordinator
candidate for metadata review only is the 68-byte FDE and 44-byte
LSDA. A separate follow-up could compare dispatcher cleanup ownership.
