# RE-001 #3906 · JSON pending withdrawal queue

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 50268e8fab. Which key layout accounts for the queue map's
end-of-input test and the distinction between two allocation strides?

## Evidence

ELF VAs, complete .eh_frame range [0x37644b0, 0x37647b0). At
0x404ee1a and 0x404ef9d the PendingWithdrawals reader calls 0x3c932a0,
which calls this visitor at 0x3c934d2. The parent references queue at
0x404f16d and the two-field struct description at 0x404f76c. The value
reader at 0x3fc89c0 calls 0x38a5ba0 at 0x3fc8a81. This sequence visitor
loads CWithdrawal at 0x38a5c4c and the user and wei field table at
0x38a5be6, then calls 0x3fe6960 for the record. It scales indices
by 32 at +0x58. This identifies the queue side of the parent.

0x37644b0 calls 0x3f48390 at +0x9d. The error test at +0xa7 precedes
a zero check of the first key dword at +0xb2. Zero exits to collection.
The reader calls 0x3f479f0 and 0x472e8c0. Growth via 0x64e66b0 resolves
to 0x43bbc60 with stride 40. Cleanup at +0x1d5 scales inner capacity
by 32. The collector at 0x3cb3940 can fail into duplicate key handling.

## Implementation and comparison

This MIT probe uses chrono 0.4.38 NaiveDateTime inside a Time newtype,
and Vec of RE-008-alt-oracle-hip3-template Withdrawal records. The
template's own Time yielded 878 bytes and split key parsing into two
calls. The chrono model gives the zero niche and reproduces the single
call. The inner record's exact type and the accepted date grammar remain
inferences. The template names the element Withdrawal, while the target
data says CWithdrawal.

Two clean builds produce identical evidence. One relocation-qualified
visitor, zero raw-equal functions. 706/768 bytes agree raw, 700/700
outside 17 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
census.json retains hashes, every binding, helper measurements and LSDA.
LSDA bytes agree. CIE and FDE bytes agree with personality, CIE reference,
initial PC and LSDA fields checked separately. Replay checks empty, key
error, missing colon, value error, growth and duplicate branches. A shifted
start and opcode flip fail comparison. Changing each displacement, replacing
the value reader with its inner visitor or substituting the 32-byte vote
collector passes masking and fails binding.

## Results and limitations

The key reader qualifies separately (178/197 raw), as do custom error
and Vec drop. No helper credit. Value reader 514/565, growth 88/100,
peek_error 207/102 and collector 459/453 differ in compiled/target bytes.
The panic Location is serde_json/src/read.rs 597:9 in the probe versus
570:9 in #115. No recursive helper, data, allocator, vtable or whole-ELF
closure. No gate change. Next isolate the value reader's sequence fallback.

## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Use fresh output directories at repository
root with assertions enabled. Cargo.lock and build.sh pin offline release
settings, ThinLTO, overflow checks, v0 symbols and sixteen codegen units.
Only objects and static target bytes are read. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-json-withdrawal-queue
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/q-21-$i"; done
python3 -B "$p/replay.py" work/q-21-1 work/q-21-2 >work/q-21-replay.log
cmp "$p/offline.log" work/q-21-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.
