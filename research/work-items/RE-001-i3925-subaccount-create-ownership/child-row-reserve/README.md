# RE-010 #3925 · Subaccount child row allocation and retry

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 182798e7465d540736ff1f8a537a903de3e64e24. MIT.

## Reproduce

From repository root with work/ present, Python 3.12.3, binutils 2.42 and rustc 1.95.0.

```sh
set -eo pipefail
q=research/work-items/RE-001-i3925-subaccount-create-ownership/child-row-reserve
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | cmp - "$q/offline.log"
```

## Evidence

[Previous entry](../child-index96/) left spare row capacity. [Static replay](reserve.py)
starts at ELF VA 0x285d01d with state+0x968 full and a 32-bucket index
with room. The write at 0x26f6d0d precedes the capacity check. At 0x26f6e42
the proposed capacity is twice length capped at 0x155555555555555.
If the difference is at most one the entry goes straight to length+1.
Otherwise 0x26f6e82 calls 0x231dc90 with alignment 8 and stride 96.
On failure with unchanged full descriptor the second request at 0x26f6f59
uses length+1. At 0x26f6fe0 the error arguments are 8 and the last byte
request. Even here the new index and both control copies are visible,
with original row allocation, length and contents intact. No rollback
after this call is inferred. Success publishes the pointer then capacity,
writes the child, increments length and returns new base + 96*n + 8.

## Implementation and comparison

[Independent Rust](reserve.rs) predicts requests and row counts for n=0..27.
Use [row.rs](../child-index96/row.rs) for all live bytes and return offset.
Two optimized std-only builds per source compare equal. [Log](offline.log)
includes FDE hashes, resolved slots, raw instructions and cases in order
n, failed request budget, first/second bytes (0 absent), resulting capacity,
length, in-place flag and live SHA-256. Synthetic hash, allocation and error
hooks only. The moving hook poisons old storage. Check whole descriptor,
reverse index, mirrors, guard bytes and unused tail of the fixture.

## Results and limitations

137/137 passed including 54 fresh or moving successes, 53 in-place successes
and 30 error stops. Two budgets coincide at each of n=0 and 1 because
there is no retry. Both stride mutations and a changed retry increment
diverged on allocator requests. No captured execution, large capacity test,
compiled comparison, masks, registration or gate request. Next follow
index exhaustion via 0x64e6280 with row capacity still available.
