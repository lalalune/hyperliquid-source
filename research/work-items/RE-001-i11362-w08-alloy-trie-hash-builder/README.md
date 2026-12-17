# RE-001 / #11362 / #3929: owner of node #115 `0x430d990`

Source owner: **vendored `alloy-trie`, `src/hash_builder/mod.rs`**. The routine
is strongly identified as **`HashBuilder<K>::update`** by its source locations,
trace messages, helper call and both callers' behavior. Assign it once to
`dependency:vendored-crates:alloy-trie`, with `foundation` only as the existing
research allocation. Do not count it as first-party implementation bytes.

- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Checkout base: `3797a550d5b676d999f98f3fb6c40b7f18112f28`.
- Fetched `origin/main`: `55710c1d70090f32f07ae1040f0c28e1297a34e4`.
  No merge, switch, rebase, reset or push. Relevant parser/provenance/reference
  source paths have no diff between those commits. No README ownership finding
  for this address was found by `git grep` on that fetched revision.
- Scope: one 25,942-byte FDE and its direct static call/data relationships;
  caller contexts are supporting evidence, not added coverage claims.
- Status: source module ownership observed; method identity strongly inferred;
  exact generic parameter, instantiating crate/CGU and vendored revision unresolved.
- Only this new packet is changed. No catalogue, registry or gate update.

## Binary observations

`measurements.json` is regenerated directly from the authenticated ELF. Addresses
are ELF VAs, not runtime addresses or nearest exported symbol names. No operands
are normalized or masked.

The decoded FDE is at VA `0x129950c`, CIE `0x103d604`, LSDA `0x333b6c`.
It describes `[0x430d990,0x4313ee6)`, length **25,942**, file offset `0x430c990`.
Its body SHA-256 is
`a0d980cc1943b0ecdd536909909f6c5da4b0889f6ab4f2fbcb65ee3708db6fae`.
Independent GNU readelf agrees (`readelf-fde.txt`; its initial record number is
an offset within `.eh_frame`, not the FDE VA). All 4,776 instructions decode
contiguously. All 604 direct branch destinations stay inside the FDE and land on decoded
instruction starts; one return is at `0x4313a7c`. The trailing instruction is a call in cleanup/error code;
we do not mistake a nearby return or the next start for the FDE end.

The body has 44 RIP-relative references to valid path/length/line/column records:

| Embedded path suffix | Reference sites |
| --- | ---: |
| `alloy-trie/src/hash_builder/mod.rs` | 35 |
| `alloy-trie/src/nodes/branch.rs` | 2 |
| `alloy-trie/src/proof/retainer.rs` | 2 |
| `alloy-trie/src/mask.rs` | 1 |
| `alloy-trie/src/nodes/leaf.rs` | 1 |
| `nybbles/src/nibbles.rs` | 1 |
| `keccak-asm/src/state.rs` | 2 |

For example, instruction `0x430da7f` references Location `0x6485530`:
its stored pointer is zero, but its **R_X86_64_RELATIVE** addend is `0x446886`.
The 72 bytes there are the embedded build path ending in
`z_vendor/alloy-trie/src/hash_builder/mod.rs`; the record states line 259,
column 29. Reading the zero pointer as a file address would give a false result.
Every record retains raw bytes, relocation fields and its referencing instruction.
Embedded paths are artifact evidence, not accessed filesystem locations.

Referenced string prefixes include `updating merkle tree`,
`prefix lengths after comparing keys`, `scaling state masks to fit`,
`pushing leaf node`, `pushing branch node hash`, `pushing extension node`, and
`popping empty state masks`. Prefix extraction is bounded to 96 bytes and can
include adjoining strings; it does not assert their precise source lengths.
These are the messages of `HashBuilder::update` in the licensed local comparison
source `src/node115-db/vendor/alloy-trie-0.9.9/src/hash_builder/mod.rs`.
That source is corroboration, **not a claim that target #115 uses 0.9.9**.

The 186 call sites comprise 66 direct, 119 RIP-relative, and one dynamic call.
Of the RIP-relative calls, 92 resolve to ELF relative-addend destinations and 27
resolve to dynamic symbols (22 `memcpy`, five `memset`). The unresolved dynamic
call is `[rax+0x60]` at `0x430dcf4`; no vtable/type ownership is inferred from it.
All sites and resolved destinations are retained. Three direct calls at
`0x430dfb4`, `0x431102c` and `0x4312b8e` target `0x430d1b0`, previously compared as
`HashBuilder<K>::resize_masks` in
`../RE-002-i3929-alloy-trie-census/census.json`. That prior symbol association
is corroborative only; this packet does not rerun or credit its build.

## Callers and instantiated ownership

Scanning all 83,719,936 bytes of `.text` for E8/E9 rel32 and FF15/FF25 RIP-relative calls/jumps, then
validating candidate instruction boundaries from their enclosing FDEs, finds:

| Caller FDE | Call site | Interpretation |
| --- | --- | --- |
| `0x430d830..0x430d986` | `0x430d86b` | `HashBuilder::root`: builds a zero succeeding key, calls update, clears key/value, extracts root and handles the empty-root case |
| `0x4313ef0..0x43140ec` | `0x4314042` | `HashBuilder::add_leaf`: compares incoming/current keys, conditionally updates, sets key/value and logs old/new values |

The complete small caller disassemblies are in measurements. Both use a
40-byte key at object offset `0x1b0`, consistent with update's initial load;
this is a local field observation, not a recovered complete Rust layout.
There are no `.rela.dyn` RELATIVE addends equal to update's entry address.
This does not exclude computed indirect callers or unrelocated pointer encodings.

Both callers in turn have validated callers in FDEs starting `0x43140f0` and
`0x43144e0`. Each references `alloy-trie/src/root.rs:42:17`. The latter also
references `alloy-consensus/src/receipt/receipt2.rs:88:9`,
`alloy-primitives/src/log/mod.rs` and `alloy-rlp/src/encode.rs`.
The exact call edges and relocated path records are in `user_edges` and
`user_paths`. This supports ordered-root computation with an inlined receipt
encoder for the latter caller, not ownership of update by alloy-consensus.

**Ownership rule:** charge the generic routine to its defining source module;
record callers and inlined dependencies as uses. A monomorphized library body
can be emitted in another crate. No target symbol/debug record here identifies
its exact `K`, instantiating crate or codegen unit; proximity and caller types
do not establish those. No first-party type or node component is proved by
this bounded call walk. An exact `K = AddedRemovedKeys` claim would require
additional target-backed type/layout evidence even though the public root
implementation uses `HashBuilder::default()`.

## Reproduce and checks

From repository root, without network or executing the captured artifact:

```sh
python3 research/work-items/RE-001-i11362-w08-alloy-trie-hash-builder/replay.py
(cd research/work-items/RE-001-i11362-w08-alloy-trie-hash-builder && sha256sum -c MANIFEST.sha256)
```

The default replay compares deterministic measurements and rejects a one-byte
corruption of the in-memory ELF before parsing. `--write` regenerates measurements
in this packet. Python 3.12.3, Capstone 5.0.7 (X86, MODE_64, detail enabled,
skipdata disabled), pyelftools 0.33; GNU tool versions and exact check commands
are in `checks.json`/`checks.txt`. Repository parser dependencies and licensed
comparison-source hashes are pinned there. Replay uses `tools/fde_extents.py`
and `tools/elf_index.py` with bytecode writes disabled.

`make -j2 doctor verify` passed, including artifact signatures, imported source
pins and existing packet manifests. `make -j2 reproduce` passed for both retained
inventories. Verbose logs remain under `work/w08/`; compact evidence is retained
here. No builds were required. Final full suite/catalogue is coordinator-owned
and is not claimed here.

## Limits and next question

This is ownership evidence, not a recovered implementation, byte-equivalence
comparison, exact version claim or complete component denominator. The FDE and
linear decode agree, but full CFG reachability, exception semantics, all dynamic
edges, tracing metadata closure and complete object layout remain unproved.
The static caller scan covers the stated encodings in `.text`; it is not a
whole-program indirect-call proof. Raw instructions and strings are evidence;
no inferred target source was copied and no captured code was executed.

Next: establish the target generic type and instantiating crate using further
caller/type or build evidence, then compare a licensed `HashBuilder::update`
implementation under that proven configuration. Keep all full-scope acceptance
gates unchanged.
