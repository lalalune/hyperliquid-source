# RE-002 · Node 115 bytes 1.11.1 code block

Linux x86-64 node 115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [independent Rust probe](probe/src/main.rs) and [static linker](rebuild.py)
reproduce every byte of `[0x161b860,0x161dcf0)`. The 9,360-byte image has
47 complete .text FDEs, 9,003 body bytes and 357 linker padding bytes.
It ends exactly at the bzip2 internal error handler. SHA-256 is
`d1dbade74ae411b19e8004a5d2ac122b30f422262f4f547f535c242e7e009d92`.

| Scope | FDEs | Body bytes | Source fields | Negative controls |
| --- | ---: | ---: | ---: | ---: |
| Prior relocation-qualified windows now linked | 32 | 7,605 | 292 | 292 |
| Previously unregistered | 11 | 181 | 6 | 11 |
| Existing exact overlaps, no additional credit | 4 | 1,217 | 19 | 19 |

The new exact contribution totals 43 FDEs and 7,786 bytes. Existing overlaps
are two numeric formatters and two RawVec allocation methods. The
[comparison report](linked-comparison.json) lists IDs, complete extents,
original and linked hashes, source sections, per-field destinations and
corruption hashes. Each existing window was checked against the historical
start and exclusive end before emitting its start and length. New records
include both boundaries. No captured binary or probe executable was run.

## Source and placement evidence

* The [decoder probe](../RE-002-node115-tokio-codec-link/README.md)
  supplied the locked versions. This probe additionally retains Bytes
  and BytesMut splitting, shared memory conversions and Debug. Cargo
  resolved the new package name in a scratch copy of the lock. Its
  target-specific release build ran offline with the lock enforced.
  A metadata query across all platforms had requested uncached addr2line
  0.27.1. That package was unnecessary in this Linux release build.
  [bytes 1.11.1](BYTES-LICENSE) and [tokio-util 0.7.11](TOKIO-UTIL-LICENSE)
  retain their MIT terms. Rust library code retains its original terms.
* Four post-ThinLTO codegen units produce the methods in order. A few
  extra probe-only sections have no corresponding node FDE in this
  interval and are excluded whole. Each retained unlinked section has
  the expected size and shape. The FDE sequence includes every method
  in the interval. The complete result includes all instruction bytes,
  relocation fields and rust-lld alignment bytes without masks.
* The unique 1,000-byte .data.rel.ro group at 0x6403fc0 independently
  places five Bytes and BytesMut dispatch tables, one LayoutError table
  and 32 source locations. All 58 RELATIVE pointer entries agree with
  complete function starts or the independently located vendor paths.
  The grouped records distinguish repeated coordinates, paired conversion
  methods and identical short stubs. The 35 debug jump entries come from
  source RELA records. Their linked 140 bytes precede the unique 76-byte
  run of unmerged literals spanning the first two units.
* The eight-byte overflow literal has 85 whole-section occurrences. Two
  unique merged .rodata.cst8 values from rustc_demangle and std bracket
  exactly one. The short merged formatting string is unique at a C-string
  boundary in the earlier string area. Other merged literals each occur
  once. All placements are resolved before the corresponding code link.
* Imported functions use dynamic symbols. The allocator, std allocation
  and process abort placements reuse [jemalloc](../RE-002-node115-jemalloc-source-link/README.md),
  [std allocation](../RE-002-node115-openssl-io-link/README.md) and
  [process abort](../RE-002-node115-tracing-subscriber-link/README.md)
  witnesses. The [URL formatter proof](../RE-002-node115-url-text-link/README.md)
  resolves the duplicated Display GOT alias and supplies digit placements.
  The u8 LowerHex and panic overflow helpers are fully linked separately
  to distinguish equal-sized candidates. Other helpers require unique
  complete source shapes and unique GOT slots.
* Incrementing each individual source destination by one breaks the raw
  result. A one-bit change fails every field-free comparison. The 303
  controls on new exact coverage and 19 on overlapping records are
  retained separately in the report.

## Reproduction

Use Rust 1.95.0, GNU as, pyelftools 0.33 and a Cargo cache containing
the pinned releases. Run from the repository root. The [offline output](offline.log)
includes actual compiler versions and comparison hashes.

```sh
p=research/work-items/RE-002-node115-bytes-block-link
d="$(mktemp -d)"
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
git show c9023db81f3f540d9cb3966eb5583151779be133:research/byte-windows.json > "$d/base.json"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --cache "$cache" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

These results apply to this code interval. Other monomorphizations, the
historical Cargo graph, runtime behavior and whole-ELF equivalence remain
separate questions.

## Replaying against the integrated URL evidence

The first replay stopped in the Tokio codec digits check with
`ValueError: unexpected SHA-256 for linked-comparison.json`. The local URL
report (`0fc327267814e893f09872deb250dac6bc9af185bf69ae70f73bbb357746b401`)
used exclusive end addresses for eight records. Replacing each of those ends
with its length (end minus start) yielded the same parsed JSON as the
committed URL report
(`688ddfc0e1f40c990113c06f07989764b543db9f5aaf36acff0ea0c20c632f24`).
The tracing subscriber, OpenSSL I/O, Tokio codec and bytes rebuilds now pin
the committed inputs. Each replay reproduced its previous binary outputs
and identical comparison records. The final entries in the four offline
logs record the new report hashes. The original build logs are retained.
