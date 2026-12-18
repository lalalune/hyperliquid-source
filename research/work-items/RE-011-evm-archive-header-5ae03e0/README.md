# RE-011 #3918 | Alloy Header pretty JSON, 0x5ae03e0

EVM allocation, vendored-crates dependency. Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a530fdfb43. Which fields does the pretty writer share between a
sealed header and an element of the ommers vector?

## Evidence

All ranges use ELF virtual addresses with exclusive ends. The sealed
header at 0x5b63d50 calls 0x5ae03e0 at 0x5b63e58. The ommers entry
at 0x5087400 calls the same function at 0x50875af. Both edges are
decoded from enclosing FDE starts. No indirect caller census.

The complete 0x5ae03e0..0x5ae09b1 FDE has thirteen direct key literals.
Ten others are inside 201-byte serialize_field helpers. offline.log
lists each key in emitted order with its owner and string VA. These
include sha3Uncles and miner. The first fifteen keys end with nonce.
The eight trailing keys are conditional. For example baseFeePerGas
tests the first word at 0x5ae0738, withdrawalsRoot tests the byte
at +0x27c and parentBeaconBlockRoot tests +0x29d. Skipping the
corresponding writes fits omission of None. slotNumber is delegated
to 0x5b66aa0, whose first PC32 operand references 0x93e478. The
independent 23-element reader at 0x4056950 is described in
RE-011-evm-json-header-4056950.

## Implementation and comparison

header.rs models the record in RE-011-alt-evm-decoders/harness/l/src/lib.rs
with Serialize, optional quantity handling and conditional omission as
in src/node115-db/vendor/alloy-consensus-2.1.1/src/block/header.rs.
difficulty.rs formats the four model limbs as one quantity. Reuse the
MIT header writer context and lock from RE-011-node115-evm-reth115-json-22eb100
and Vec writer and borrowed Data model from RE-011-evm-pretty-transfer-5af7500.
The additional hash, data and optional hash fields retain separate
map entries. Without the extra users the experiment gave 1467 bytes.

One relocation-qualified dependency body, zero raw-identical or
unmatched in this selection. 1297/1489 raw and 1281/1281 outside
52 disjoint PC32, PLT32 or GOTPCREL fields of width four and addend
-4. census.json retains target hex, raw differences, references, key
bytes, panic Locations, CFI and helper results. No LSDA. Of 22 unique
helper destinations, 17 agree outside their own fields, including
all ten delegated key writers. The other five differ in length.
No helper credit. A same-width slotNumbeX rename preserved the main
writer bytes and failed in the delegated key check. Short, long,
shifted, omitted-field and individual unmasked byte flips also fail.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, rustc
1.95.0 (59807616e), LLVM 22.1.2, serde 1.0.229 and serde_json 1.0.154,
release opt-level 3, overflow checks, ThinLTO and two final codegen
units. From repo root with fresh scratch paths run

```sh
H=research/work-items/RE-011-evm-archive-header-5ae03e0
W=work/iter71
mkdir -p "$W"
for f in b c renamed; do bash "$H/build.sh" "$W/h$f" "$f"; done
for f in b c; do
    python3 -B "$H/census.py" "$W/h$f" "$W/hrenamed" > "$W/h$f.txt"
    cmp "$H/offline.log" "$W/h$f.txt"
done
bash "$H/test.sh" "$W/hb"
(cd "$H" && sha256sum -c MANIFEST.sha256)
```

Use --write with census.py to regenerate, then python3 -B "$H/register.py"
before make catalogue. The four offline Rust tests exercise the
independent harness only, including empty and full optional tails,
minimum and maximum quantities and the buffer implementation.

## Limits

No exact upstream commit or whole dependency identity inferred. Data
is a layout probe for the in-memory JSON writer. Ownership, nested
payload agreement, remaining helper, vtable, CIE and link closure
remain open. No captured execution or gate request. Next compare
the payload edges of the shared 0x50788c0 and 0x509b360 entries to
the fixed-size hash writer.
