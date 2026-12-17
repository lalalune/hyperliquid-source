# RE-007 #3920 · DEX accessor callers and symbol prefix resolution

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main 7dd8555d5 plus the batch 2 selector ordering change.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers GNU objdump 2.42, Python 3.12.3, the census, two rustc 1.95.0 builds, five rejected mutations and the component tests.
- Proof of change: The name lookup's tail caller at 0x446aef0 was absent from both the closure and the window registry. [Comparison](records.json) measures its complete 120-byte .text FDE. The new `pdi_by_symbol` tests cover missing, leading, repeated and non-ASCII delimiters, case, and the empty suffix.
- Runtime logs: [Offline checks](offline.log) use only static target reads and reconstructed Rust.

From the repository root run

```sh
make fde-index
d=research/work-items/RE-007-node115-dex-registry-identity-batch-3
python3 -B "$d/census.py"
python3 -B "$d/compare.py"
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
objdump -d -Mintel --start-address=0x446aef0 --stop-address=0x446af68 artifacts/node/115/hl-node
```

## Observations and inference

[Sites](sites.tsv) rechecks all 373 closure FDEs by decoding from each
unwind start. Each Location column lists ELF VA and decoded RIP-relative
LEA sites. Other paths come from relocated l1/src Location records in the
same FDE. The five 113-byte plain indexing windows, two name lookups and
three asset lookups use the existing RE-007 logic matches. The 29 Exchange
or book projections have separate receiver or book operations. In particular
0x2753a70 uses asset / 10000 and the Exchange pointer at +0x7c8. Two
account scans and two Exchange collection builders also inline the length
check. Of the remainder, 160 have another l1 path and 170 are unresolved.
These are evidence categories. An inline reference alone cannot identify
the original module of the enclosing function.

[Edges](edges.tsv) records 349 branches from 139 FDEs to those 14 accessors
and scans. The scan covers direct E8/E9 and RIP-relative FF15/FF25 with
R_X86_64_RELATIVE slots, checked against objdump instruction starts.
328 go through slots. Register calls, other encodings, indirect dispatch
and code outside FDEs remain open. No claim of exhaustive ownership.

At 0x446af1f the CharSearcher setup includes ':' twice. The direct call
at 0x446af38 reaches 0x43cd290 (registered sysroot next_match).
On success the wrapper selects the original pointer and match start,
otherwise the empty slice (pointer one, length zero). It jumps via
0x64e6a68 to 0x446af70. This supports splitting on the first colon.
The name and placement of the wrapper in the source are inferred.

The comparison uses the crate's prefix parser, a second char search user
to preserve the outlined searcher and an external name lookup adapter.
The adapter projects the result onto Option<Pdi>. The target result slot
is forwarded unchanged and its concrete error ABI is outside this proof.
bodies.bin contains only object output. Zero raw-equal, one qualified,
zero unmatched of one new window. 113/120 raw bytes agree and all 112
outside PLT32 +73 and GOTPCREL +116 agree. Both destinations and the slot
relocation are checked. Link layout, helper builds and the whole ELF remain
open. Next resolve the exact spot branch and result ABI of 0x446ad60.
