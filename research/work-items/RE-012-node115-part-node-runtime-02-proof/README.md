# RE-012 #3927 | Numeric step sampler date buckets

Worker part-node-runtime-02, Linux x86-64 node #115, base
`1ea8993f74015a72e62f4db038bac89fd5754044`. Static ELF input
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only this packet changes. No registry or gate edits.

## Evidence

Change types: non-ui

Proof of change: [Earlier sampler analysis](../RE-012-node115-step-samplers/)
hooked date lookup. [Prior layout work](../RE-008-node115-l1map-entry-layouts/)
left 0x4dc46c0 unregistered because its source symbol was already used
for 0x4dc2420. This build specializes the repository's actual
`src/node115-base/src/l1_map.rs` with chrono NaiveDate and Vec<(u64,u64)>.
Only the numeric sampler is assigned this new symbol. The two users in
numeric.rs keep the entry function visible across codegen units.
allocator.rs reuses the MIT allocator ABI shim from the prior layout packet.
The comparison cdylib is never run. Rust tests use the normal allocator.

Test results: make doctor and make verify passed on the base. Four runtime
tests and four packet tests passed, including two upstream map tests.
The numeric test compares the diagnostic output in src/node-runtime/src/aux/steps.rs
with typed buckets over the 18 traced keys inserted in reverse order,
three synthetic dates and a gate at UTC minute six. The boundary test
keeps a 64-date ring on a hit, promotes on the next miss, keeps a
32-date tree and demotes at 31, preserving two pairs including u64::MAX.
Those sizes exercise the helper in isolation. No claim that the observed
18-key path reaches 65 dates.

Runtime logs: [offline.log](offline.log) contains disassembly, FDE and
branch checks, raw object and target hashes, relocation bindings, negative
controls and misses. [tests.log](tests.log) retains compact test output.
Replay from the root with fresh work/p02deps and work/p02build directories.

```sh
set -e
p=research/work-items/RE-012-node115-part-node-runtime-02-proof
bash "$p/build.sh" >work/p02full 2>&1
grep -E '^(running |test )' work/p02full
python3 "$p/verify.py" >work/p02replay
diff -u "$p/offline.log" work/p02replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

build.sh specifies all Cargo and rustc flags, including locked offline
builds with two Cargo jobs. Debug dependencies lacked ThinLTO bitcode.
The first release attempt used abort and conflicted with unwind, so the
comparison builds chrono separately with unwind and ThinLTO. The verifier
checks retained object bytes by default. Its --record mode writes those
hex files only from freshly compiled sections.

## Observations and inference

* In 0x5b298d0, the +0x240 dword feeds 0x4dc46c0 at 0x5b29b93.
  After 0x4da50b0, the +0x200 qword and key go into adjacent qwords
  in the push loop. In 0x5b2a130 the corresponding call at 0x5b2a3f3
  goes to 0x4dc2420 and the second store is one byte. These widths
  distinguish the numeric and L1 paths. Date, count and key meanings
  follow the earlier sampler evidence. Exact original Rust types remain inferred.
* 0x4dc46ed uses unsigned below 32 with the tree discriminator.
  0x4dc4784 calls 0x5b9ed90 on conversion. A successful ring search
  skips promotion. On a miss 0x4dc48b7 skips conversion through length
  63 and otherwise reaches 0x51652e0. The Rust runtime diagnostic
  currently materializes a BTreeMap. This evidence reconstructs the
  scratch map separately, without changing that public diagnostic.
* GNU readelf verifies actual .eh_frame extents. Capstone checks complete
  linear decoding and local direct branch destinations, without asserting
  all instructions reachable. Only four-byte PLT32 and GOTPCREL fields
  with addend -4 are normalized for candidates. The verifier substitutes
  the recorded destination per symbol, checks GOT relative addends and
  the unwind import, then requires full byte equality. Changing the
  63 immediate to 62 or redirecting the vector call to 0x5b908b0 fails
  the same equality check even inside a relocation field.

| Coordinator candidate | Raw equal | Outside RELAs | Fields |
| --- | ---: | ---: | ---: |
| foundation entry 0x4dc46c0..0x4dc4c68 | 1399/1448 | 1392/1392 | 14 |
| alloc Vec from_iter 0x5b9ed90..0x5b9f026 | 606/662 | 598/598 | 16 |

The shared search 0x57f6ed0 is already registered and matches 325/325
raw. Neither candidate is raw identical. The tree constructor differs
at 20 unmasked overlapping bytes and is one byte short. dying_next
differs at 769 unmasked bytes (PC32 data fields also excluded for that
miss). Binding destinations does not prove their implementations.
No simultaneous two-sampler link, LSDA, complete caller, allocator,
whole-node identity or runtime execution claim.
