# RE-010 #3925 · Child settings index replacement and release

Vaults, Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source and reference base 6678cb6ab33ac00f065c5ff38d2116eebd7cc8d0. MIT.

## Reproduce

From repo root with Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0.
Only independent std Rust runs natively.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-index-growth
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

[Row reserve](../settings-row-growth/README.md) had spare index capacity.
Here the rows have spare capacity but the index has none. [Static
replay](check.py) follows the vacant settings entry from ELF VA 0x26f6360
through 0x26f64ac via 0x64e63e0 into the catalogue's hashbrown reserve
FDE [0x3ed89a0,0x3ed9141). [Raw log](offline.log) gives FDE hashes,
relocation targets, focused bytes and full resulting index allocations
including zero-initialized unused buckets. Columns are old bucket count,
mixed hashes, forced null, boundary events and allocation hex or stop.

* With 4, 8, 16, 32 or 64 buckets at capacity the request is 18n+16
  bytes. The loop checks each old index against row length at 0x3ed8eb8,
  multiplies by 256 and loads the cached hash at row+224. The new index
  uses 8-byte backwards buckets and a mirrored control suffix.
* At 0x3ed8fed the replacement is installed. The old descriptor reaches
  [0x3ddd030,0x3ddd0d2) and tail slot 0x64df4a0 with old control minus
  8n, size 9n+16 and EDX zero. Poisoning this allocation in the free
  hook leaves all lookups intact. On null the error call at 0x3ed8fb1
  receives 16 and the requested size with original header, rows and
  index intact. No subsequent unwind or rollback inferred.

## Comparison and limits

Two optimized builds of [index.rs](index.rs) agree. The Rust model
places rows in old physical order then appends the child. 10/10 entire
index buffers agree with interpreted output, including all-collision
and split destinations. 236/236 queries through 0x4716f00 returned
the corresponding 256-byte row or null for an absent key. Five forced
failures stopped as above. Mutating stride, cached hash offset or free
size independently caused divergence. Hash results, memory primitives
and allocator outcomes are supplied. No compiled match, masks, registry
or gate claim. Next isolate in-place reclamation with deleted lanes.
Base make doctor and make verify passed. Base make catalogue-check
exited 2 on stale research/catalogue/components.json.
