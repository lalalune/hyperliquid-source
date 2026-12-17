# RE-001 #3906 · Which SystemClock flags and hooks reach the installed option?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference model `66a59fa420` from #11367. Foundation utilities.
This covers the single direct call at 0x5fd1a14, the 0xb8-byte temporary
and normal copy into distinct storage. Addresses are virtual, before load bias.

## Blocker and prior evidence

The [original work item](../README.md)
identifies the helper, registration, GOT slots and installer. Its model
passed 166 checks after #11367. The builder produced flat words, but
the copy tests replaced five words with preassembled dictionaries.
Passing the actual temporary to the copy raised AttributeError.
The old flag assertion also equated the input and installed flags.
[before.txt](before.txt) records the failed handoff and input flags.
The correction accepts the builder representation as well as the
existing expanded fixtures. The [old packet verifier](before-verifier.txt) failed after this fix
because its model assertion required 0x2000 in the temporary. That test
could not validate the observed flag operation. The verifier now requires
0x2400 and checks the same record after installation. Its manifest pin
was regenerated. The raw excerpts, records, and earlier logs are unchanged.
The original 0x2000 remains correct for the caller input alone.

## Static observations and source interpretation

[static.txt](static.txt) gives five FDE ranges and SHA-256 hashes,
selected instruction bytes, two R_X86_64_RELATIVE destinations and
seven rejected edits of private instruction copies.

- At 0x5fd1a02..0x5fd1a14 the installer supplies ESI = 0, EDX = 1 and
  ECX = 0x2000. The builder executes `or ch, 4` at 0x5fd0189.
  This sets bit 10 before the ECX store at 0x5fd024c. RSP+0x20 is the
  temporary, so RSP+0xd0 is its +0xb0 dword. The installed value is 0x2400.
- 0x5fd025c zeros the first inline payload. 0x5fd0261 writes the two
  live hook addresses at +0x18 and +0x20. Their GOT entries at 0x64ed8d0
  and 0x64ed958 resolve to 0x5fcc660 and 0x5fd4c30. The copy at 0x5fd0266
  passes the temporary to 0x5e332c0.
- Five consecutive 32-byte members begin at +0x08. Each manager at
  member+0x10 gates a clone call with EDX = 2 and a 16-byte hook-pair
  copy. The observed manager returns zero for op 2 without populating
  capture data. The final qword at +0xa8 carries type and verification.
  The dword at +0xb0 carries flags. No padding values are inferred.

The vendored RocksDB 8.1.1 `include/rocksdb/utilities/options_type.h`
defines verification 1 as kByName, 0x2000 as kDontSerialize and 0x400
as kShared. Its AsCustomSharedPtr template combines the flags at
lines 482–486. [clock.cc](clock.cc) instantiates this licensed header
with an inert type, then copies the option. The parse callback would
abort if reached. Upstream source remains under the vendor's COPYING
and LICENSE.Apache terms.

## Reproduce

From the repository root on x86-64 Linux with Python 3.14.10, Capstone
5.0.7, GCC 16.2.1 and rustc 1.95.0 (59807616e, LLVM 22.1.2).
Only newly compiled probes and local tests execute.

```bash
set -eu
export PYTHONPATH=.:tools PYTHONDONTWRITEBYTECODE=1
W67=research/work-items/RE-001-optiontypeinfo-systemclock-115/builder-copy
D35=src/node115-db/vendor/librocksdb-sys-0.11.0+8.1.1/rocksdb
K67=work/clock-builder-copy
mkdir -p "$K67"
python3 "$W67/verify.py" > "$K67/static.txt"
cmp "$W67/static.txt" "$K67/static.txt"
g++ -std=c++17 -O2 -include cstdint -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -I"$D35/include" -I"$D35" "$W67/clock.cc" "$D35/util/status.cc" -o "$K67/clock"
"$K67/clock" > "$K67/cxx.txt"
cmp "$W67/expected.txt" "$K67/cxx.txt"
for opt in 0 3;do
 rustc +1.95.0 --edition=2024 -Coverflow-checks=yes -Copt-level="$opt" "$W67/clock.rs" -o "$K67/clock-$opt"
 "$K67/clock-$opt" > "$K67/rust-$opt.txt"
 cmp "$K67/cxx.txt" "$K67/rust-$opt.txt"
done
sha256sum "$K67"/{cxx,rust-0,rust-3}.txt
python3 - <<'PY' >"$K67/model.txt"
from tools import optiontypeinfo_systemclock_115 as model
for flags in (0, 2, 0x400, 0x2000, 0x2400, 0xffffffff):
    src = model.build_record(0, 1, flags)
    dst = model.copy_record({}, src)
    pairs = ''.join(str(int(bool(dst[f"+0x{off:02x}"][field])))
                    for off in range(8, 168, 32) for field in ('manager','invoker'))
    print(f"{flags:08x} {dst['+0x00']:08x} {dst['+0xa8']} {dst['+0xac']} {dst['+0xb0']:08x} {pairs}")
PY
cmp "$K67/model.txt" "$K67/cxx.txt"
sha256sum "$K67/model.txt"
python3 tests/test_optiontypeinfo_systemclock_115.py
python3 research/work-items/RE-001-optiontypeinfo-systemclock-115/verify.py
python3 research/work-items/RE-001-optiontypeinfo-systemclock-115/control-lifetime/focused_verify.py
```

## Comparison and limits

[expected.txt](expected.txt) is the C++ output. Columns give input flags,
offset, type, verification, installed flags and five manager/invoker presence
pairs. [clock.rs](clock.rs) independently reconstructs the fixed layout.
No Cargo dependencies are needed. The two Rust builds and the model each
match all six C++ rows exactly. The Rust tests also cover all 32 manager
masks and preservation of both padding gaps. [offline.txt](offline.txt)
contains the focused replay.

Only hook presence is compared across processes. The actual node addresses
are checked statically. The C++ stand-in does not establish the identity
of the closure's machine code. General functor state, exception cleanup,
allocator behavior and clock invocation remain outside this comparison.
No binary match, byte credit or component gate is requested. Which of the copied flag
bits affect downstream option serialization remains open.
