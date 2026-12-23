# RE-012 #3927 | Who owns the remaining pairs when a gossip batch is cancelled?

Component node-runtime. Linux x86-64 node #115 in
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 9f99720ab7. Static ELF virtual addresses, half-open ranges.
One set C private callee in the [inventory](../RE-012-node115-node-runtime-function-inventory/inventory.tsv).
No gate change.

## Evidence

The poll [0x5a82670,0x5a89535) forms a pointer to frame+0x228 and
loads the byte at frame+0x2c9 at 0x5a82888. The six signed offsets
at 0x939af8 are relative to the start of that table. [Records](census.json)
include all six destinations, selected poll bytes, calls and FDEs.
At 0x5a841f9 the pointer and count from +0x2a0 and +0x2a8 become
a four-word iterator at +0x228. The first two words hold the pointer,
the third holds R12 and the last is the pointer plus 16 times count.
The flag at +0x2c8 is cleared. A cleanup at 0x5a849bd checks this
flag before calling 0x5a41650 on +0x298. At 0x5a84a65 the poll clears
the flag, writes 2 through a saved pointer and calls the destructor
at 0x5a84a79. Other cleanup edges call 0x5a3d370 then 0x59d3250.
These are selected blocks. Complete reaching definitions remain open.

The FDE [0x5a49ed0,0x5a49fb2) dispatches on byte +0xa1. The
following actions are relative to the destructor argument.

| Tag | First action | Then |
| --- | --- | --- |
| 3 | Release +0xa8 at 0x5a4a380 | Clear +0xa0 |
| 4 | Dispatch on +0x2c8 | Release iterator at +0 then clear +0xa0 |
| 5 | Release iterator at +0 | Clear +0xa0 |
| Other | Return | No flag write |

For tag 4 the inner value 3 releases +0x128. Value 0 decrements
two strong counts via +0xb0 then +0xb8. Remaining values skip those
actions. This is the batch drop [0x5a3d370](../RE-001-i3929-paired-state-release/)
inlined at +0xa8. The outer tag and flag above correspond to poll
offsets +0x2c9 and +0x2c8. The nested selector is a different byte
at poll offset +0x4f0.

| Four-byte field | Linked relocation | Node destination |
| ---: | --- | --- |
| 75 | GOTPCREL | 0x64e4f98 → 0x5a8d7c0 |
| 101, 181 | GOTPCREL | 0x64e4fa0 → 0x5a8b3e0 |
| 115 | PLT32 .text | 0x5a4a380 |
| 129 | PLT32 .text | 0x5a3c400 |
| 137, 194 | PLT32 .text | 0x59d3250 |
| 202 | GOTPCREL panic_in_cleanup | 0x64df4c0 → 0x1680cab |
| 222 | PLT32 _Unwind_Resume | 0x63f0a50 |

The first slow release has a pad at +156 to decrement the second
reference. The iterator is released on unwind at +190. The final pad
clears +0xa0 before resuming. The 40 bytes through the LSDA action
table and the CFI streams after FDE augmentation agree.

## Implementation and comparison

The independent [Rust probe](model/src/lib.rs) extends the batch
model. An early empty-vector return before moving the vector into
its iterator retains the flag across the acquisition and the loop.
Removing the early exit gave +0xa0 for the selector in an earlier
one-unit build. A single model unit with the exit gave 302 bytes,
including inline iterator teardown. Placing the outer future in its
own module with two units gave 226. This establishes a compatible
ownership pattern. The exact predicate, original module boundaries,
acquisition logic, retained context, item meanings and polling code
are inferred or modeled. No original type or compiler partition claim.

[Two-build output](offline.log) shows 197/226 equal raw bytes and
190/190 equal outside nine linker fields. [The verifier](census.py)
binds the actual section addends, including the send instance among
two linked copies, the GOT referents and resume import. It rejects
452 single-byte low-bit changes and nine wrong relocation kinds.
Increasing the batch context by one word preserves the length but
changes fixed positions 40 and 124 by eight. [bodies.bin](bodies.bin)
contains the unchanged direct symbol.

The pair at 0x5a51340 and releases at 0x5a8d7c0, 0x5a8b3e0 and
0x5a8e7c0 also compare outside relocations. They receive no credit
here. The iterator is 249 against 252 bytes, acquisition 541 against
156 and send 440 against 340. The [related iterator](../RE-001-node115-consensus-pair-iter/)
and existing copy registration do not close this link. Parent and
certified payload drops beyond the release edges, CIEs, final data,
vtable and executable layout remain open. The iterator's
exceptional loop explains the length difference. The node keeps its
current pointer in R14 and moves it into RDI before the direct call
at 0x59d331c. The probe carries the pointer in RDI and omits this
three-byte move. Its field at +202 resolves to the 97-byte pair
drop. The target field at +205 resolves to 0x5945d90, whose 103
bytes include an extra panic call. The same build contains a separate
103-byte instance matching that helper outside its five fields, with
matching CFI and LSDA. It is not the iterator's callee. Both pair
variants remain supplemental. Next identify which acquisition state
accounts for the much smaller 0x5a4a380.

## Reproduce

From repository root on Linux x86-64, rustc 1.95.0, Python 3.12.3,
pyelftools 0.33. [build.sh](build.sh) uses the locked local dependencies,
release overflow checks, opt-level 3, ThinLTO, three dependency units,
two model units and --emit-relocs. No captured binary or probe runs.
Only independent tests execute.

```sh
p=research/work-items/RE-012-node115-gossip-drain-drop
bash "$p/build.sh" work/drain-a
bash "$p/build.sh" work/drain-b
for opt in '' -O; do
    python3 -B $opt "$p/census.py" work/drain-a work/drain-b >work/drain-check
    cmp "$p/offline.log" work/drain-check
done
CARGO_HOME="$PWD/work/drain-a/home" CARGO_TARGET_DIR="$PWD/work/drain-a/target" \
    cargo +1.95.0 test --manifest-path "$p/model/Cargo.toml" --release --offline --locked -j4 --lib
python3 -B -m pytest -q tests/test_node_runtime_high_cache_pair_115.py tests/test_register_census_delta.py tests/test_node_runtime_function_inventory_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration add --write to the census command and capture its
output in offline.log, then run python3 -B "$p/register.py" and make catalogue.
