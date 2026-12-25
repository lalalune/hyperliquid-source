# RE-012 #3921 | Vault payload release when no parked key matches

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base d2fce813225f42e06457e2f894da9071655bb8e8.
Only this packet changes. The preceding payload-reader-lifetime replay
avoided 0x2a4ab18. Here the static interpreter follows the call through
an initialized table, including a two-entry miss and the actual return.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3 and Rust 1.95.0
(59807616e), use the locked offline release builds and thin-LTO driver
from equal-count-selection via the parent replay.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/wake-bucket-miss
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Runtime logs: offline.log records target and exact FDE hashes, RELATIVE
  records, ELF VA, instruction bytes and successor for initial word 6,
  then case rows (initial word, list size, fixture number, Rust-compared
  output SHA-256) and rejected mutations. Both runs must reproduce it.
- Proof of change: in [0x2a4a560,0x2a4ac50) the old word after acquisition
  masks with −14 at 0x2a4a6ec. Equality to 18 routes via slot 0x64e0fe8
  to [0x5bb2110,0x5bb2436) with RDI equal to the cache lock. The helper
  tags the address with bit zero, multiplies modulo 2^64 and uses the high
  four bits for our 16 buckets. Slot 0x64ec148 references the table pointer
  at 0x64fff28. The replay supplies synthetic table contents and checks
  the selected 64-byte bucket before CMPXCHG. Neither the untagged address
  nor a different tagged address matches. At 0x5bb23a2 the helper clears
  bit one of the cache word, releases the bucket and returns via 0x2a4ab1e.
  All bucket and list bytes are preserved at return.
- Test results: 75/75 rows per build across words 2, 3, 6, 7 and 18 and
  the 15 prior clock/leader cases. Word 18 retains a reader and skips
  the helper despite a matching key. Four controls change branch sense,
  key tag, bucket stride and clear mask in memory and fail independently.

The extra low bits are arithmetic probes. Reachability of every word in a
real schedule is unresolved. XADD uses checked local operands with flags
overwritten before use. The clock, allocator and provider boundaries of
the parent replay remain. Only reconstructed Rust runs natively. No table
initialization, contention, system effects, compiled helper comparison,
masks, registry entry or full gate. Next check matching waiter removal.
