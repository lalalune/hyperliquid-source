# RE-012 #3921 | Which waiter does the vault payload release signal?

Info API, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source/reference base 823c6548e4582cf9a8a6846247a6d5489dcb3729.
Only this directory changes. The preceding wake-bucket-miss comparison
reached the helper but never selected a waiter. This replay checks the
list mutation, external arguments and staged response on matching keys.

## Reproduce

Linux x86-64, Python 3.12.3, GNU readelf 2.42, rustc 1.95.0
(59807616e). Run from repository root. The parent chain builds the
locked selector twice offline in release mode and the thin-LTO batch
driver with overflow checks. Only reconstructed Rust runs natively.

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/wake-first-match
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Runtime logs: offline.log includes exact FDE hashes, relocation records,
  ELF VAs, bytes and successors for xK and xKxK, then layout, zero-based
  chosen index, wake address, fixture index and compared row SHA-256.
  K denotes lock address OR 1 and x the untagged address. Lists are
  synthetic, including deliberate collisions in the selected bucket.
- Proof of change: start with lock word 2 before acquisition in
  [0x2a4a560,0x2a4ac50). Follow 0x2a4ab18 to [0x5bb2110,0x5bb2436).
  Head matches update bucket+8 via 0x5bb2262. Later matches update
  predecessor+8 at 0x5bb22d3. Removing the tail writes the predecessor
  or zero to bucket+16 at 0x5bb22dc. The scan at 0x5bb2270 can find a
  second match, but only the first is removed. The comparison checks the
  entire synthetic bucket and list region, including retained next links
  in removed entries. The helper clears bit one in the lock and zeros
  the selected entry's qword +16 and dword +32 before the external edge.
- Test results: 90/90 Rust response rows per build across six lists and
  15 prior clock/leader fixtures. Five separate corruptions of tail
  displacement, predecessor store source, waiter store displacement,
  wake operation and count are rejected.

At 0x5bb228b or 0x5bb22e5 the replay supplies (10,50) equal to the
bucket timestamp, checking clock argument 1. At 0x5bb239c the verified
GLOB_DAT slot 0x64e06b8 identifies syscall. Arguments (202, entry+32,
129, 1) imply a private futex wake of one. The interpreter checks AL
and both unlocked words, supplies return zero and resumes at 0x2a4ab1e.
No syscall, captured code execution or real scheduling. Prior local XADD
and provider assumptions apply. No masks, compiled helper identity,
registry entry or gate. Next check timestamp advancement and nanosecond
carry on the later-clock branch at 0x5bb22f2.
