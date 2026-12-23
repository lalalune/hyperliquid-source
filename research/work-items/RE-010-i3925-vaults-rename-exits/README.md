# RE-010 #3925 | Subaccount rename and validation at 0x366b0d0 and 0x366b350

Vaults, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 99ca2fd252. Can one Rust build recover both membership
failure blocks, both exceptional exits and the 0x158 residual stores?
Can the call from rename to validation be placed without either body?

## Reproduce

Repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU objdump 2.42, rustc 1.95.0 (59807616e, LLVM
22.1.2). Use a fresh relative output directory. Static analysis only.
Neither the target nor the independent build output executes.

```sh
set -eu
p=research/work-items/RE-010-i3925-vaults-rename-exits
d=research/work-items/RE-001-i3925-vaults-subaccount-modify-cleanup
for dir in "$p" "$d"; do (cd "$dir" && sha256sum -c MANIFEST.sha256); done
# Only for a cold cache
cargo +1.95.0 fetch --locked --manifest-path "$d/harness/Cargo.toml"
out=work/rename-exits
bash "$p/build.sh" "$out"
python3 "$p/check.py" "$out" >"$out/replay.log"
cmp "$p/offline.log" "$out/replay.log"
bash "$p/control.sh" "$out"
python3 "$p/control.py" "$out" >"$out/control.log"
cmp "$p/control.log" "$out/control.log"
python3 -m pytest -q tests/test_vaults_i3925_subaccount_modify_{cleanup,narrow}_115.py
```

The MIT cleanup harness and Cargo.lock supply the independently
authored types and method signatures. build.sh substitutes lookup.rs
in a disposable copy of l1/src/sub_account.rs, changes the input borrow
and sets the l1 crate to three codegen units. Release, opt-level 3,
overflow checks, ThinLTO and saved object files. The script retains
the external ABI stubs and the two 100-byte length gates. Use --write
on check.py to regenerate evidence. object.bin and placed.bin store
rename then validation, in address order. records.json retains symbol
bindings, slot types, offsets, hashes and unwind bytes.

## Evidence

ELF virtual addresses, exclusive ends. The call at 0x2c03e05 through
GOT slot 0x64e6a58 identifies the start of the rename FDE. The create
function at 0x366a620 calls validation at 0x366a988. Both builds agree
on linked ELF bytes, STT_FUNC sizes, object bodies and relocation
records. Each complete .text FDE has one masked and one placed hit.

| Function | Range | Object equal | Placed equal | Fields |
|---|---|---:|---:|---:|
| modify_sub_account | 0x366b0d0..0x366b350 | 615 | 640 | 7 |
| validate_name | 0x366b350..0x366b4f9 | 385 | 425 | 10 |

Missing master at 0x366b106 jumps to 0x366b201. Exhausting the
64-byte rows at 0x366b123 jumps to 0x366b248. Both write tag 0xeb
with the two addresses. The second block reuses the child address
pointer from the scan. The previous 573-byte build shared one block
between the failures. The new source returns success inside an if-let
on the first matching child and falls through to the second error.
It moves a supplied name into that row. Absence leaves the row intact.

## Implementation and comparison

The early length check borrows a String with as_ref. Conversion to
&str follows the check and precedes validation. On the >100 path
the target stores the action pointer at result +8 alongside tag 0x158.
It loads the data pointer at 0x366b1c4 only on the accepted edge.
The other 0x158 site stores capacity and length at +8 and +24. These
are compiler residuals in the model. No semantic error payload is
inferred. Validation checks 1 through 16 bytes then compares lowercase
names, so its stricter limit excludes reaching the later overlength
path with an unchanged input.

control.log compares complete alternative builds. The predecessor's
instruction metric normalizes size annotations and branch, call and
RIP offsets. It is diagnostic only. The 644-byte builds load the data
pointer before branching and store pointer and length at +8 and +16.
Selecting three units follows experimentation. The original compiler
partition and source spelling remain unknown.

| Borrow | l1 units | Size | Matching instructions / 157 | Landing pads |
|---|---:|---:|---:|---|
| as_deref | 256 | 644 | 155 | +600, +605 |
| as_deref | 3 | 644 | 155 | +600, +605 |
| as_ref | 256 | 607 | 110 | +576 |
| as_ref | 3 | 640 | 157 | +596, +601 |

### Placement and controls

The rules below were developed from prior #115 observations. check.py
zeroes both target functions together before resolving any operands.
Only the four bytes at each PLT32 or GOTPCREL field are masked initially.
Each zero object field receives destination minus field VA minus four.
The final comparison has no masks.

* The create function supplies the validation entry, shared release
  slot 0x64df4a0 and resume PLT 0x63f0a50. The latter reaches the
  _Unwind_Resume JUMP_SLOT. The release slot resolves to 0x635de30.
* Create calls the 205-byte lookup at 0x4716880. Seven 205-byte FDEs
  call its 363-byte helper 0x4717440. Three also share its 300-byte
  probe 0x3ee6c20. Among these only 0x4717a10 references the adjacent
  map.rs Location at 820:30 instead of 762:26. This selects the
  inferred mutable lookup. The other two choices fail raw equality.
* The lowercase call uses the unique relative slot referencing a
  3233-byte FDE, 0x64df650 to 0x141cc40. The bcmp GLOB_DAT selects
  0x64df9f8. These bindings use the prior batch-1 observations.
* The CIE personality slot comes from create. Moving the personality
  reference, CIE backlink, PC and LSDA pointer gives equal CIE/FDE
  bytes. The LSDA header and complete call-site table match in each
  function. Rename's lookup lands at +601, validation at +596.
  This distinguishes the optional and known-present drop paths.
* Shifted starts, truncation, altered bindings and single-bit changes
  at every non-field byte are rejected. Field mutations pass the
  masked check and change the raw body.

## Results and limitations

1065 raw-equal bytes in this pair. The validator object equals the
batch-1 candidate at offset 695 and represents no new interval. On
2026-12-22 the rename object was registered as one relocation-qualified
window, node115-i3925-vaults-rename-366b0d0 (640 bytes, seven fields).
The cleanup replay now expects that window. Batch 1 keeps the validator.
A fresh build on another Linux host gave identical objects and placed
bytes; only the linked image digest and the source FDE positions in
records.json depend on the host's C runtime objects. No gate changes.
The map methods remain ABI stubs in this harness. After prediction,
five separate RE-002 helper windows compare raw-equal at their
respective destinations (1238 bytes across the two lookups, hash,
probe and release). The 3233-byte lowercase helper differs in raw
bytes and agrees outside nine four-byte fields from its own
linked-comparison.json. records.json identifies each file and offset. RE-002-node115-indexmap-vector-reads-link also cites the
rename caller for the get_mut inference. This cross-check is not an
independent type proof. There is no duplicate dependency credit.
Dynamic providers, transitive unwind behavior, integrated linkage
and the original build graph remain open. Next pursue the 1649-byte
creation function at 0x366a620.
