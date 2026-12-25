# RE-012 #3921 | Lost publication in the vault bucket slow lock

Info API, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source/reference 8bbde7efeb9677b740f90b961163a38801efddc0.
Previously wake-enqueue finished each competing acquisition before
starting the next one. This adds an independent Rust retry model in
src/node115-info-vault-summaries-select/l/examples/wake_retry.rs.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, GNU readelf 2.42,
rustc 1.95.0 (59807616e), standalone edition 2021, overflow checks on.

```bash
d=research/work-items/RE-012-node115-vault-summaries-cache-read
for p in wake-publish wake-enqueue wake-retry; do
    (cd "$d/$p" && sha256sum -c MANIFEST.sha256) && bash "$d/$p/run.sh" || exit 1
done
```

## Evidence

- Change types: non-ui
- Proof of change: ELF VA 0x5bb221b through RELATIVE 0x64ec160 enters
  [0x5bb6790,0x5bb68d9). On failure both 0x5bb687a and 0x5bb67cb
  transfer via JNE to 0x5bb67c0 with the observed word already in RAX.
  Bit zero now selects acquisition or queue construction. Rebuilding
  the waiter replaces its +16 link with the observed head stripped of
  both bits. Winning acquisition leaves the stale private link alone.
- Runtime logs: offline.log records target and FDE hashes, relocation,
  and a puap trace (VA, bytes, successor, RAX, bucket). Rows give
  initial tags, events, waiter, starting word and words at each CAS.
  Following the arrow are triples of expected operand, replacement,
  private link, then final bucket and wait address or zero on return.
  Each p publishes another waiter, u drops ownership at 0x5bb23ae
  (byte-checked XADD memory effect only), a takes ownership. Each
  uses a separate register set and shared memory before the next CAS.
- Test results: 24/24 per opt 0 and 3. Mutations redirecting each
  retry branch, retaining a tag in the link, dropping the release
  tag or omitting ownership all diverged on uap.

The initial held queue is assumed. Stop at 0x5bb68b7 or 0x5bb2221.
No captured execution, kernel calls, pointer-free spins, scheduler
proof, compiled identity, masks, new registration or gate. The lock
already has a vendor window. Next follow the wait flag after release.
