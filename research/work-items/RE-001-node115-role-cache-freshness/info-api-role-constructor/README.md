# RE-012 #3921 Info API role-cache constructor comparison

Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Component info-api. Published capacity base 85fbfe5e1c5636ed127e6f0dc366c1dcae93c55f.
Objects built on f7aca70e92c586c746484495600a42e0d6f33265 using the
same sibling info-api-role-put inputs and Wave 21 hb16 harness.

## Reproduce

Run at root with fresh output directories, cached Cargo dependencies,
Rust 1.95.0, Python 3.12.3 and GNU binutils 2.42.

```sh
make fde-index
e=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-constructor
bash "$e/build.sh" work/constructor/a baseline
for i in c d; do bash "$e/build.sh" "work/constructor/$i"; done
python3 "$e/compare.py" work/constructor/{a,c,d}
```

No captured execution or driver execution. The driver passes an opaque
nonzero capacity to new.rs to retain a generic constructor. The actual
node limit and callers are checked in sibling info-api-role-capacity.
The temporary workspace uses ThinLTO, jemalloc, overflow checks and
saved objects. The std variant enables the existing locked foldhash
0.2.0 std feature in that workspace only. No package versions change.
Upstream lru 0.16.3, hashbrown 0.16.1 and foldhash retain their licenses.

## Evidence

ELF VAs throughout. offline.log preserves both compiler sections, the
baseline, target bytes, FDE rows, input lock hashes and relocation fields.
0x2aed824 and 0x2cb8e44 call 0x24a5d60. The ordinary path reserves
table space, allocates two 88-byte sentinels and links them at
0x24a5e23..0x24a5e2b. The comparison includes the cold seed path,
allocation failure, cleanup, resume and panic ending at 0x24a5e7d.

The baseline compiled to 291 bytes using process storage. The target
uses FS-relative reads and writes. Enabling std reproduced that choice.
Both TPOFF32 fields use -1400 inferred from 17 other occurrences of
the same seed immediate followed by the FS xor outside this function.
The offset falls in zero-filled PT_TLS. This is a layout inference.
The six GOTPCREL and three PLT32 fields use S - 4 - P. Unique GOT
slots follow ELF RELATIVE entries for the registered seed, init_slow,
malloc, allocation and cleanup error helpers. Direct destinations use
hashbrown-thinlto-capacity-link and hashbrown-wave21-link for reserve
and drop, and the PLT stub pointing to the _Unwind_Resume jump slot.
No linker layout recovery or unique foldhash version claim.

## Results and limitations

Two builds each matched 243/285 bytes raw and 285/285 after placement
without masks. Each rejected 11 shifted destinations and 285 single
byte changes. The FDE-selected exception table at 0x220060 matched
40/40 raw including padding and rejected all 40 byte changes. The
unlinked FDE is 60 bytes versus 56 in #115. Both encode 285 bytes
of code. No aligned FDE match, CIE, vtable or whole-ELF claim.

Controller candidates are vendored lru 0x24a5d60..0x24a5e7d with
placed digest 24174ca5483b5a3b298b275bc15bcb43294eb6114da0c779f0ee5029adb06f9f
and associated exception data 0x220060..0x220088 if uncovered.
No first-party credit or gate. Shared checks started on f7aca70e92c5
reported a packet digest mismatch for src/exchange/src/perp_trade_limits.rs
and stale research/catalogue/components.json. Next verify the wrapper
at 0x25055d0 through the instrumented lock initialization calls.
