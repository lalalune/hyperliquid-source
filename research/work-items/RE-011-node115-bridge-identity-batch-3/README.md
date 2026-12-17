# RE-011 · #3917 · Bridge agent builder

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `e5d26817451df6906db5982c29db6ad3cdbb7a6f`. Can independently
compiled Rust reproduce the whole agent builder including the failure and
cleanup paths? All addresses below are original ELF VAs.

## Evidence

[Native selector export](../RE-001-node115-bridge-selector-output/),
[caller fields](../RE-005-node115-bridge-caller-source-fields/) and
[preimage evidence](../RE-005-node115-bridge-preimage/) establish the
prior observations. Both 0x44d6cd8 and 0x44d72ed reference the GOT entry
for 0x4526e40..0x45270f8. This comparison checks the full decoded FDE.

* 0x4526e5a calls the dispatcher before formatting the Bridge2 key.
  0x4526eb1 consumes the formatted string. The normal and landing-pad
  paths release its allocation. The two-word return is modeled as u128
  following [the intern analysis](../RE-001-node115-shortstring-intern-cid-key/).
* 0x4526eda selects mode 2 for chain byte 3 and mode 3 otherwise.
  The lookup writes a tag and 20 bytes. Zero reaches the unwrap site
  for l1/src/bridge_request.rs line 83 column 78. A nonzero tag selects
  the address. The caller test does not establish valid producer tags.
* 0x4526f31 passes the address and dispatcher output to 0x4302cd0.
  Two digest calls surround a 224-byte state move. The native result
  holds an owned one-byte string, the digest at +24 and a chain ID
  at +56 with the high 24 bytes zero. Four u64 limbs model these stores.
  The [builder](../../../src/bridge/src/request.rs) keeps the existing
  borrowed payload API intact. [Tests](../../../src/bridge/tests/agent_builder.rs)
  use synthetic addresses for Local and Sandbox.
* [probe.rs](probe.rs) instantiates the trait with opaque imports for
  the dispatcher, intern, lookup, encoding and sponge calls. The request
  storage size is a probe assumption. The wrapper never reads that
  storage itself. The direct encoding adapter and the opaque imports
  do not establish helper equivalence. No captured or probe execution.

## Reproduction

Run at repository root with Python 3.12.3, GNU binutils 2.42 and
rustc 1.95.0. Cargo.toml pins opt-level 3, overflow checks, one codegen
unit and ThinLTO. The verifier uses the saved object before final linking.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-3
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4526e40 --stop-address=0x45270f8 artifacts/node/115/hl-node
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```

[Offline test log](offline.log) and [raw comparison](records.json).
An initial forwarding wrapper used a 0x278 frame instead of 0x298.
Taking the concrete method address preserves its own calling convention.
Two fresh builds agree. The unplaced object has 624/696 equal bytes,
all 624 outside 18 four-byte RELA fields. A first placement using only
dynamic symbol names picked the memcpy JUMP_SLOT rather than GLOB_DAT
at object offset 438. The verifier now distinguishes these bindings.

[verify.py](verify.py) blanks the FDE before resolving symbols. It maps
helper entry VAs to unique GOT slots, checks the unwind PLT jump and
uses the pair encoder entry, unique template and source Location.
Binding labels omit compiler symbol hashes. Each displacement is computed
as destination plus addend minus field VA. All placement edits reverse
to [compiler output](body.bin). Six code mutations, an omitted mask and
18 individual addend shifts fail. [Placed output](placed.bin) matches
696/696 bytes with no masks. Over this one previously unregistered FDE
the counts are one raw-equal, zero normalized-only and zero unmatched.

This checks placement given known target helper identities and layout.
It does not recover linker order, original Rust types or complete data
and helper bodies. At this base, 11 of the 31 selected closure intervals
(23,091 bytes) still lack an exact registry interval after this entry.
The component denominator and identity gate remain open. Next examine
0x44d7b10 and its calls through the two bridge2.rs Locations.
