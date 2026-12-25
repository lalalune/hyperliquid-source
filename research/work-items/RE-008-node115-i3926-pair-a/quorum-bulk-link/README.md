# RE-008 #3926 · Wide voter BTreeSet bulk construction

Consensus, node #115 Linux x86-64
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cfd72ceb4a7c509606040c438b9ad4f61fca5f7e. MIT replay. Rust
sysroot libraries retain upstream licenses.

## Reproduce

From repo root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7, GNU ar and rustc 1.95.0 (59807616e).

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
b=$p/quorum-bulk-link
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$p/quorum-grow-link/build.sh" "$w"
python3 "$b/check.py" "$w" > "$w/bulk"
cmp "$w/bulk" "$b/trace.log"
"$w/tests" --test-threads=1
```

The growth replay checks its prior trace and both builds of the
six-unit vote archive, including ThinLTO, PIE, overflow checks, -O
and import limit 80. No new dependencies or Cargo graph. Only the
original harness tests run as Rust executables. All comparisons
use static ELF data. The same trace reproduced in a fresh build.

## Evidence

Previously the allocator comparison stopped at reserve. Follow the
same wide set projection at relocation +0x5a9 to bulk_push. The
symbol ending 51910243a5cf3874E shares the section ending
48c620e1ef14709cE. Require its defined symbol, zero offset and
complete section size. In original target ELF VAs the collector
calls 0x1cdcdb0 at 0x22be369. The target FDE ends at 0x1cdd5f9.

The complete builder agrees at 2021/2121 raw bytes and 2121/2121
after placing all 25 recorded PC-relative fields with S+A-P and
no masks. trace.log retains both bodies and the 32-byte CIE,
84-byte FDE and 52-byte exception table. All 2257 individual
byte mutations across code, FDE and table failed equality.
The three assertion messages and four node.rs location records
agree including their relocated path. The replay follows the
allocator and panic slots, memcpy and memmove imports and
_Unwind_Resume PLT jump to its JUMP_SLOT.

At 0x1cdd06f the builder reads the 16-bit length at +230. A length
below 11 takes 0x1cdced0. Otherwise it walks parent pointers at
0x1cdd090 while the parent's length is at least 11. Both decoded
guards agree across 0, 10, 11, 12 and 65535. Each threshold mutation
to 12 changes the outcome at 11. Out-of-range values are operand
controls only. The 232 and 328 byte allocations and child array
at +232 are consistent with leaf and internal nodes for 20-byte
keys. This layout inference does not establish Rust type identity.

## Limits

No new registration. Existing dependency window node115-rsc-1cdcdb0
uses a representative layout. This comparison binds the actual
quorum archive call and data to that body. External implementations,
the 1696 versus 1177 byte collector mismatch and whole-program identity
remain open. Next resolve the large sort symbol across archive members
and compare its 326-byte target at 0x4f3cef0.
