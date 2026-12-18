# RE-001 #3906 · MessagePack integer vote map rows

Foundation. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 348714e4ad. Can two maps of equal row stride be distinguished
by the width of the wrapped value?

## Evidence

Complete half-open ELF virtual address ranges from .eh_frame.
Both visitors load Unvalidated at 0x7db279 for the two newtype reads.
Both call 0x2f65080 for the key and grow through different GOT slots
pointing to 0x43bbe20. The 32-byte stride agrees with the 0x8000
initial capacity limit, floor(1 MiB / 32).

| Range | Caller / site | Value reader | Model | Raw equal | Equal outside fields |
|---|---|---|---|---:|---:|
| 0x3751d30..0x3752076 | 0x3305dd0 / 0x3305f05 | 0x2f61fe0 | u32 | 771/838 | 770/770 |
| 0x3759c90..0x3759fbe | 0x317dab0 / 0x317dbe5 | 0x2f538d0 | u64 | 747/814 | 746/746 |

The first loads a dword at +0x134. Its collector and Vec drop are
0x3cc3dd0 and 0x36d81d0, shared with 0x374d8a0. That JSON reader
loads a dword at +0x168. The second uses 0x3cb9090 and 0x36d4ec0,
shared with 0x37502a0. The latter stores a qword at row offset 24.
The JSON callers lead back to the global vote reader at 0x4730610.
These links support the association. The original alias names and
complete set of consumers are unknown.

## Implementation and comparison

The MIT probe uses RE-008-alt-oracle-hip3-template L1Map with
Unvalidated wrappers around String and the two unsigned values.
Bare integers produced 926 bytes for both MessagePack visitors.
Importing the wrapper from alt_state_decode instead produced the
right lengths but direct calls at growth and only 482 and 472
raw equal bytes. The local wrapper produces indirect growth.
The JSON probes remain excluded at 804/843 and 723/778 compiled/target.

Both clean builds agree on both bodies and census. Two qualified,
zero raw-equal functions. 1,518/1,652 bytes agree raw, 1,516/1,516
outside 34 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
The replay checks zero hint branches at +0x33 and +0x30, key and value
failure at +0xe2 and +0x128, and duplicate branches at +0x1c0 and
+0x1b8. It verifies both literals and the unwind PLT. Swapping the
readers, collectors or drops between siblings and flipping each
displacement separately pass masking but fail target binding.
A shifted start and opcode mutation fail comparison. LSDA bytes agree.
CIE/FDE comparison checks the personality slot, CIE reference, initial
PC and LSDA pointer separately from all remaining bytes.

## Results and limitations

The u64 reader and both Vec drops qualify without registration.
The key reader measures 579/697, u32 reader 768/759, both collectors
457/455 and growth 88/100 bytes compiled/target. No allocator, recursive
helper, data, vtable or whole-ELF closure. No gate change. Next isolate
why the JSON key seed stays out of line.
## Reproduce

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12, Capstone 5,
pyelftools and GNU c++filt. Use fresh output directories at repository
root with assertions enabled. Cargo.lock and build.sh pin offline release
settings, ThinLTO, overflow checks, v0 symbols and sixteen codegen units.
Only objects and static target bytes are read. No candidate or capture runs.

```sh
p=research/work-items/RE-001-node115-foundation-unvalidated-integer-rows
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/units20-$i"; done
python3 -B "$p/replay.py" work/units20-1 work/units20-2 >work/units20-replay.log
cmp "$p/offline.log" work/units20-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used replay.py with --write. Registration uses the census.py
command with --register followed by make catalogue.
