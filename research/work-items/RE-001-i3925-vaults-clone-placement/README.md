# RE-001 #3925 · Vault clone placement and owner reconciliation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The captured ELF is only read. No gate edits.

The [receiver replay](../RE-001-i3925-vaults-clone-receivers/) identifies all
13 fields of Vault and distinguishes a single-key writer from a value writer.
The [inventory review](../RE-001-node115-vaults-binary-inventory/) at
6badd27b2ab accepted the [six changes](reviewed.tsv). Three 415-byte
`user_states` writers now belong to foundation/vendored-crates. Their code
and evidence are unchanged. The three clones below move from
foundation/rust-core to vaults, with the prior rows preserved as
`prior_candidate`. The two inlined cases remain probable under R2b.

| Start | Rust body | Bytes | Relocations |
| --- | --- | ---: | ---: |
| 0x51d10d0 | [184-byte value](../RE-010-node115-vault-clone-51d10d0/) | 818 | 18 |
| 0x50f8a80 | [row loop, main-u4](../RE-010-node115-exchange-state-clones/) | 1,282 | 20 |
| 0x561de40 | [row closure, main-u8](../RE-010-node115-exchange-state-clones/) | 955 | 20 |

The offline Rust 1.95.0 builds reproduced the original unlinked bodies.
The original comparisons check the exception tables, symbol destinations
and referenced Locations. The two row comparisons also check CFI. Local
crate and LLVM hash suffixes vary. For those rebuilds the verifier checks
the symbol family, full operand metadata apart from the symbol string,
and referenced object content. Each PC32, PLT32 or GOTPCREL field starts
at zero and receives S + A − P using explicit target addresses in
[placement.py](placement.py). The two overflow Locations at 0x64a0dc8
and 0x64a9878 both name core/src/iter/adapters/enumerate.rs 141:17.
The helper addresses and GOT layout are observed bindings. No instruction
bytes are taken from the target to construct the candidate.

[Results](records.json) and [offline log](offline.log) show 3,055 equal
bytes after placement, zero masks. One change per field and one fixed-byte
change per body break equality. The tests also exercise a valid but wrong
GOT helper, invalid field kind, bounds, symbol and addend. The [audit](../RE-001-node115-agy-vaults-identity-closure/)
checks coverage of all destinations and unwind records. This does not
establish a linked node build or recursive identity of called functions.

Run from the repository root with the offline dependencies available.

```sh
P=research/work-items/RE-001-i3925-vaults-clone-placement
python3 -B "$P/placement.py" --build work/i3925-clones
python3 -B "$P/placement.py"
python3 -B tools/run_tests.py --only tests/test_vaults_clone_placement_115.py tests/test_node115_vault_clone_51d10d0.py
```
