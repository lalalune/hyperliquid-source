# RE-011 #3918 | Pretty JSON for the empty EVM database variant

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component evm. Source base e1bf4c8c95. Static question from
RE-011-node115-evm-function-ownership — what do the two NoEvmDb references
represent in the serialized EvmState?

## Observations

ELF VAs, exclusive ends from .eh_frame. Each entry has one direct E8 scan
hit. Both 589-byte parent FDEs already have windows. At parent +84 a
RIP-relative LEA addresses evm_db. The call at +102 takes that six-byte
key and the state pointer. On success, +126 adds 0x1b20 to the state
pointer and +133 loads the adjacent twelve-byte block_hashes key.

| Parent | First key | Call | Entry interval | Following entry |
|---|---|---|---|---|
| 0x275d970 | 0x5f6fbb | 0x275d9d6 | [0x25adba0, 0x25adc87) | 0x25aa300 |
| 0x518d4f0 | 0x91f38a | 0x518d556 | [0x50978d0, 0x50979b7) | 0x506db20 |

The first call in each entry writes the key. The compound tag 1 branches
to the panic at +173. The normal path tests capacity minus length against
one and calls reserve on the low side. It appends the two bytes 3a 20,
passes NoEvmDb (length seven) and zero fields to the variant writer,
returns its error pointer on tag 2 or ends the variant and sets the
writer byte at +32 to one. No database contents are read here.

| Entry | Key writer | Struct variant | End | Reserve |
|---|---|---|---|---|
| 0x25adba0 | 0x26077c0 | 0x2506770 | 0x262d130 | 0x231e050 |
| 0x50978d0 | 0x510d230 | 0x4fcde40 | 0x51318d0 | 0x5963a10 |

Each panic uses GOT slot 0x64df730 (RELATIVE to 0x1680e60). Both
Location records point by RELATIVE to 0x449ad3. The object filename
matches all 59 bytes of the vendored serde_json ser.rs path, line 664
column 42. census.json retains the bytes, caller contexts, comparisons,
operand offsets, bindings and FDEs.

## Interpretation and comparison

These are SerializeMap::serialize_entry instances specialized to the EVM
database marker. The empty struct variant agrees with the reader model in
RE-011-alt-evm-decoders. db.rs uses serde to write the marker and keeps
the end operation out of line. The surrounding state and block-hash
container only supply call context. A trial retaining SerializeStruct's
serialize_field instead produced 327 bytes with an extra raw-value branch.

Two fresh ThinLTO builds give one identical STT_FUNC stored once in
bodies.bin. Two disjoint ELF instances match outside their own eight
four-byte object operands each (four PLT32, three PC32, one GOTPCREL,
addends -4). Raw equality is 201/231 and 202/231. Both have 199/199
unmasked bytes equal, three literal matches, bijective symbol bindings
within the instance and matching 56-byte FDEs except CIE and PC
references. Neither has an LSDA. Zero raw-equal functions, two
relocation-qualified instances, one distinct compiled implementation.

## Reproduce

Run at repository root with Linux x86-64, rustc 1.95.0, Python 3.12
and pyelftools 0.33. census.py extends the MIT harness and locked Cargo
inputs in RE-011-node115-evm-json-pretty-22eab20, using the repository
vendor directory, serde 1.0.229 and serde_json 1.0.154. The build uses
cargo +1.95.0 rustc --release --offline --locked -j5 with -Csave-temps
and -Ccodegen-units=1 on the final crate and the same serde_json path
remap as that packet. Only the independent Rust tests run.

~~~sh
D=research/work-items/RE-011-evm-db-entry-25adba0
python3 -B "$D/census.py" > work/db-entry.log
cmp work/db-entry.log "$D/offline.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_evm_json_pretty_22eab20_115
make verify catalogue-check
~~~

Use --write --register followed by make catalogue to regenerate.
offline.log includes two formatting tests, the short and long bounds,
opcode, omitted and repeated operand, swapped helper and bad filename
pointer controls on each copy. This checks the call boundaries only.
The finish wrapper, actual database layout, block-hash representation,
callee equivalence, CIE and final linker placement remain outside the
comparison. No gate change. Next compare the corresponding MessagePack
state writers at 0x275dbc0 and 0x518d280.
