# RE-001 #3929 · Client block cache deque collection

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, rust-alloc. Source base b3cb0dcbab. All addresses
are ELF VAs. Does the unmatched edge at 0x516ccbc collect the owned
deque behind the client cache map?

## Evidence

The [client cache packet](../RE-012-node115-client-cache-map/README.md)
reproduced BTreeMap::from_iter at 0x516cc90 but left this callee open.
The replay decodes its call to 0x5b99c80, checks the complete .text FDE
through exclusive 0x5b99ee5 and confirms the empty attribution in S3.
The input has capacity, pointer, head and length at +0, +8, +16 and +24.
The allocation guard compares length with 0x555555555555555. Two loops
at 0x5b99d50 and 0x5b99d90 transfer 24-byte rows from the first and
wrapped spans. Zero length skips both. The tail accounts for remaining
rows, drops both slices and frees the original allocation. The slice
drop at 0x57d76b0 decrements two atomic counts through row +8 and +16.

## Implementation and results

[cache.rs](cache.rs) collects VecDeque::into_iter into a Vec using
u64 and two Arc handles per row. This models the observed ownership
and stride. The Arc payloads are stand-ins. The 613-byte alloc
SpecFromIterNested symbol agrees at **572/613 raw bytes and 565/565
outside twelve four-byte PLT32/GOTPCREL fields**. All fields have
addend -4. The 48-byte exception table matches at 0x3fa248.
Four codegen units produced a 557-byte candidate and a 16-unit build
at inline threshold 175 produced 551. The retained build uses 16 units
and threshold 225.

The verifier checks each displacement, allocator and panic GOT addends,
and the resume import. Mutating the opcode, truncating the body, changing
the LSDA or changing any one field fails. [records.json](records.json)
contains exact symbol names, hashes, masks, destinations and differences.
[offline.log](offline.log) retains the comparison and negative results.

- Iterator drop 0x5b14990..0x5b14a64 agrees at 188/212 raw and 184/184
  outside seven fields. Its 32-byte LSDA matches at 0x3f2348. All seven
  edges use the same symbols as the collector. The compiled helper is in
  records.json under iterator_drop. S3 attributes it to rust-core, so it
  receives no window here.
- The local slice and vector drops measure 164 versus 180 and 268 versus
  94 bytes. The replay checks the earlier cache packet's slice with all
  seven destinations and the two Arc release slots (0x5a8d7c0 and
  0x5a8b3e0). It also checks the vector against the [Wave 20 linked
  body](../RE-002-node115-hashbrown-wave20-glue-link/linked-code.bin)
  at offset 32702. Neither helper receives new credit.

The pointee types, release bodies, CFI, final placement and cache update
remain unresolved by this comparison. No gate change. Next determine the
pointee layouts from the two release paths.

## Reproduce

Linux AMD64, rustc 1.95.0 (59807616e), LLVM 22.1.2, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. [build.sh](build.sh) uses the
locked genesis probe for tikv-jemallocator and saves ThinLTO objects.
Static only. Neither captured binaries nor probe programs run. Initial
generation used --record then --register before make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-cache-deque-collect
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/cache-deque-a work/cache-deque-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
objdump -d -Mintel --start-address=0x5b99c80 --stop-address=0x5b99ee5 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x57d76b0 --stop-address=0x57d7764 artifacts/node/115/hl-node
```
