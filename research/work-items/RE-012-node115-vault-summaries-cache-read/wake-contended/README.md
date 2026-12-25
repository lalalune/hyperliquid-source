# RE-012 #3921 | Vault response during contended bucket release

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 93d4d00d4c941e6add9cab8a8baf2648b10a5b00.
Only this packet changes. Prior wake-first-match required the bucket
word to become zero and never entered the slow release.

## Reproduce

From repository root with Python 3.12.3, GNU readelf 2.42 and rustc
1.95.0 (59807616e) on Linux x86-64 run

```bash
p=research/work-items/RE-012-node115-vault-summaries-cache-read/wake-contended
bash "$p/run.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Parent builds the locked selector twice offline in release mode with
the thin-LTO comparison driver. Only reconstructed Rust runs natively.

## Evidence

- Change types: non-ui
- Runtime logs: offline.log records FDE hashes, ELF virtual addresses,
  relative targets, import, two raw instruction and successor traces,
  then hit, queue length, tail cached, fixture, CAS sites and success,
  remaining word, inner wake address, outer events and row SHA-256.
- Proof of change: the payload read at 0x2a4ab18 enters the wake FDE
  [0x5bb2110,0x5bb2436). Inject a separate synthetic bucket queue
  before the byte-checked XADD decrement. Miss 0x5bb23e5 tail jumps
  and hit 0x5bb23ee calls through relative slot 0x64ec150 to
  [0x5bb66b0,0x5bb678b), already compared in RE-002-node115-parking-lot-link.
  CAS at 0x5bb66df sets bit one. With a missing tail cache the loop
  follows +16 and writes reverse links at +8. A singleton first compares
  the untagged pointer against the tagged word at 0x5bb6735, fails,
  then retries with the observed value and clears the word. Longer
  queues advance the cached tail to its predecessor and retain the head
  pointer with bit one clear. Both zero the old tail dword +24 and
  request syscall(202, tail+24, 129, 1) via 0x64e06b8. Only the hit
  returns via 0x5bb23f4 for a second wake at vault waiter+32.
- Test results: 120/120 staged response comparisons per build across
  both exits, four queue layouts and 15 selector fixtures. Six mutations
  rejected cover backlink offset, tail source, tag mask, cleared field,
  wake address and operation. An initial fixture wrote a hit timestamp
  on misses. The miss now preserves the original scratch bytes.

Static single-thread interpretation with synthetic publication, stubbed
clock and zero syscall returns. No real scheduling, masks, new compiled
window, registry or gate claim. make doctor passed. make verify stopped
on tools/gas_auction_price.py digest drift and make catalogue-check
reported stale research/catalogue/components.json. Next check competing
word changes between decrement and release CAS.
