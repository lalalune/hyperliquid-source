# RE-010 #3925 · Replacing the subaccount child index

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference 5c0da8938c0a56207d38a469eb08b792a3c62ee4. MIT.

## Reproduce

From repository root with work/ present, Python 3.12.3, GNU binutils 2.42
and rustc 1.95.0. Only the independent Rust model executes natively.

```sh
set -eo pipefail
q=research/work-items/RE-001-i3925-subaccount-create-ownership/child-index-rebuild
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | cmp - "$q/offline.log"
```

## Evidence

[Row growth](../child-row-reserve/) had spare buckets. This replay holds
row capacity at 64 and exhausts growth at state+0x980. From ELF VA
0x285d01d through the join at 0x285d0c2, the child entry calls through
0x64e6280 at 0x26f6df4. The relative relocation resolves to 0x3ee0720.
On replacement, 0x3ee0c4e..0x3ee0c5a scales each existing index by
3 then 32 and loads its hash from the row start. This independently
connects the qword written by [entry](../child-index96/) to its consumer.
The call at 0x3ee0d6d reaches 0x3ddd030 and the tail jump through
0x64df4a0. The descriptor already points at the new allocation at release,
with the previous count. The caller probes again before adding the child.

## Implementation and comparison

[Replay](rebuild.py) adapts the project's settings-index-growth fixtures
to the actual child caller, row format, growth target and lookup ABI.
[Independent Rust](../settings-index-growth/index.rs) builds twice with
identical optimized std-only outputs. Compare every byte of the rebuilt
index, including unused zero-filled fixture slots, mirrored tags and
reverse qwords. Poison the released index. Query every key plus one miss
through 0x26fe6d0 and check the returned bucket's index. Hash, allocator,
memset, free and terminal error are hooks. [Raw log](offline.log) gives
FDE bounds and hashes, slots, old bucket count, mixed-hash flag, failure
flag, allocation and release/error arguments, resulting bytes and disassembly.
Release pointer is relative to old controls.

## Results and limitations

10/10 replacements and 236/236 readbacks passed across 4, 8, 16, 32 and
64 buckets with identical or split hashes. All five refused allocations
reached 0x3ee0d31 with (16,18*n+16), old descriptor, buckets, live rows
and next slot unchanged. Changing either factor of the 96-byte stride
diverged from Rust. No compiled window, masks, registration or gate claim.
Deletion, in-place reclaim and simultaneous exhaustion remain open.
Next test whether sparse deleted controls trigger the 0x3ee0990 hash
load without allocating or replacing buckets.
