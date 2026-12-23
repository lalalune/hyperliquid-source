# RE-011 #3918 · Nested vault user timestamp to 0x0802 output

Component evm. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
At 5ee3ad0b34f999f4f5fc225950ade41f68d73e13 the timestamp
callback still required external user selection and date arithmetic.

## Reproduce

From repository root, cached Cargo dependencies, versions in offline.log

~~~sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-lockup
bash "$q/replay.sh" >work/lockup.log && diff -u "$q/offline.log" work/lockup.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

Change types: non-ui
Proof of change: src/evm/src/address_reads/vault_lockup.rs exported by address_reads.rs now supplies the time callback for execute_vault_precompile.
Test results: src/evm/tests/vault_lockup.rs plus six adjacent suites passed 14 tests per profile. Two rustc probe builds each passed 11,228 table-derived cases and rejected a one-nanosecond corruption.
Runtime logs: offline.log includes static disassembly, GOT edges, raw calendar tables and offline outcomes. No captured execution.

ELF VA 0x38e0c29 calls through 0x64e6e90 to the complete FDE
[0x44acdc0,0x44ad02c). NEG overflow on payload+80 identifies the
tree. Root and height are at +88/+96. The search compares 20-byte
keys at node+0x218, count at +0x2f6, children at +0x2f8 and values
at +48*i. The other arm calls 0x45578e0 and selects deque slot
72*i+24 after wrapping. Null root or miss writes 0xf6401a and
zero clock. At 0x44acf02 both hits load date and clock from value
offsets 36,40,44. Payload+120 feeds 0x15ed960. See sibling packets
vault-duration, vault-user-index and vault-clock for compiler evidence.

The signed nanosecond cap limits whole-day carry to 106752.
The two wider day guards before 0x44acfe1 cannot reject this range.
The date helper [0x16290d0,0x16292fc) preserves low flags within
year and otherwise uses 146097-day cycles. Its upper year is 262142.
Zero return selects 12 bytes at 0x4679d0. Text file offsets are VA
minus 4096. Read-only table offsets equal VA.

## Implementation and comparison

Rust advances by year lengths and derives year flags arithmetically.
vectors.py independently bisects cumulative starts from 0x46bcaa
and reads flags at 0x46be3b. Cases span years -400 through 399 and
262141 through 262142, first and last day, seven displacements each.
probe.rs exercises the actual deque callback. Cargo tests additionally
cover wrapped slots, tree hits and misses, truncation, wrong storage,
duration saturation and big-endian output for epoch, rollover and
overflow. Snapshot errors are local diagnostics for unavailable data.

## Results and limitations

Valid dates and sorted user snapshots assumed. Semantic comparison
only, no masks or compiled identity claim for this callback. Existing
vaults and foundation registrations already cover the parent and date
FDEs. No new registration or gate. The amount is still supplied by the
caller. Next trace its call at 0x38e0c10 and compare user selection.
