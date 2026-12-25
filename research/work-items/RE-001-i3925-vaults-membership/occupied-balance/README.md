# RE-010 #3925 · Occupied vault balance writeback

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 7ef4d1e74e48c7b8aef4c7b720451b557a89e6e9. MIT.

## Evidence

Change types: non-ui

Proof of change: before.txt records E0599 on the prior packed adapter.
Movement::apply_occupied in src/node115-vault-weight-update/membership.rs
joins insertion, signed balance arithmetic, overflow observation and store
on a supplied occupied index. BaseLedger already models logical arithmetic.

Runtime logs: target.txt records full FDE disassembly in ELF VAs. The calls
at 0x4472f1b and 0x447dbbb target 0x3ee6740. At 0x3ee67b7 the reverse
bucket supplies the row index. At 0x3ee67cb the stride is 152 and the
20-byte comparison uses offsets 128 and 144. Calls at 0x4472f67 and
0x447dc07 target 0x4717ed0. Its occupied path at 0x4717f80 checks the
index against context+0x70, then 0x4717f6d uses the stride and base at
context+0x68. Membership growth at +0x128 precedes add at 0x44730bf or
subtract at 0x447dd5f. Both overflow paths select saturated i64 results,
report through 0x64e4ea8 (relative relocation to 0x4524e40), then rejoin
before the row+72 stores at 0x44730cd and 0x447dd6d. The report hook
checks zero first argument and metadata 0x648b9c0 or 0x648ba50. Unchanged
row+32 zero status bypasses position membership changes at +0x110.

Test results: results.txt records 27 Rust tests including invalid input
nonmutation, and 1,560 comparisons per debug and release profile. Each
compares 1,818,960 bytes across three-row buffers, 320-byte context,
nodes, insertion status and report snapshots. The 336 overflow reports
per profile observe pre-store balance and post-insertion length. Synthetic
cases combine every row index with both directions, zero and nonzero
position, zero through signed maximum units sampled at four values,
adjacent saturation boundaries, empty, duplicate, nonfull and full leaf.
Moving stores by eight bytes changes 768 credit and 792 debit snapshots.
Changing saturation immediates changes 168 each. See regression.txt for
earlier insertion comparisons on this revision.

## Reproduce

From repository root with make fde-index output, default linker. The
optional baseline requires the base object and should fail compilation.

~~~bash
d=research/work-items/RE-001-i3925-vaults-membership
q=$d/occupied-balance
bash "$q/baseline.sh"
bash "$q/target.sh" | diff "$q/target.txt" -
bash "$q/check.sh"
for i in internal-split leaf-split leaf-write; do
    bash "$d/leaf-write/check.sh" "$d/$i"
done
~~~

Static comparison extends the MIT leaf-write replay. Interpret both writers
through return, including occupied row resolution and membership helpers.
Hook hash, successful bucket lookup, allocation, memcmp, copies and report.
Detached slices, key check and None on invalid inputs are adapter choices.
No target execution, compiled comparison, normalization, registration or
gate. Vacant creation, reporting internals and unwinding remain open.
Next replace the occupied bucket hook with a target-backed probe of
0x3ee6740 given a supplied hash, including collisions and wrapped groups.
