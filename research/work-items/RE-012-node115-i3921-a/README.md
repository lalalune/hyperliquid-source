# RE-012 #3921 · How does userStarState select per-dex flags for one account?

Component info-api, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `45bdeafe4ff102700e1fd6186ba8396f6b380345`. Partial behavior evidence. MIT source.

## Reproduce

At repository root, with local locked dependencies and the pinned ELF present, run

```sh
p=research/work-items/RE-012-node115-i3921-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" > work/i3921-a-replayed.log
cmp "$p/offline.log" work/i3921-a-replayed.log
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42,
cargo 1.95.0 (f2d3ce0bd), rustc 1.95.0 (59807616e). build() runs
`cargo +1.95.0 build -j2 --locked --offline --manifest-path src/info-api/Cargo.toml --target-dir work/i3921-a/build --message-format=json`
then `rustc +1.95.0 --edition=2021 "$p/star.rs" -o work/i3921-a/star -L dependency=work/i3921-a/build/debug/deps`
with --extern bindings for info_api and global_constants from Cargo's artifact records.
Only the independent Rust harness runs natively. The Python interpreter reads ELF
bytes as data. No captured program runs. Initial make doctor completed, make verify
passed artifact authentication and import checks then failed on the existing
tools/elf_index.py packet digest mismatch. No shared edits or gate changes.

## Observation and novelty

The supplied lalalune #3921 checklist still has a concrete gap. On this main
src/hl-node/src/http_server.rs lacks a UserStarState arm and the info-api handler
reads a precomputed snapshot. The old remote snapshot 403 description is stale.
RE-015-node115-info-api-query-map identifies arm 54, resume state 55.
RE-001-i11361-w11n41-star-row supplied ranks and tree hits, and
RE-001-node115-residual-star-collect compared collector code. The earlier
RE-015-i3921-info-reply-bytes-115 verifier started with prepared reply maps.
This replay reuses its machine, allocator and response offsets plus tools/x86_115.py.
It now derives the map from the same synthetic memory as star.rs, including
both real lookup bodies, and carries it through service completion and serialization.

ELF virtual addresses. verify_path checks exact FDE endpoints, relative poll
pointers and E8 edges. Focused inspection can be repeated with
`objdump -d -Mintel --start-address=0x2a53d29 --stop-address=0x2a53d63 artifacts/node/115/hl-node`
and `objdump -R artifacts/node/115/hl-node | grep -E '064df(b50|9f8)'`.
The latter slots resolve to memcmp and bcmp, modeled by byte comparison.

* The interpreter enters 0x29738e0 with state +0xb3 set to 55 and a boxed
  future at +0xd0/+0xd8 (vtable 0x6442f90). It reaches 0x2974441,
  0x2980890 and via 0x6442960 the inner poll 0x2979370. The fixture starts
  the outer poll at state zero. The poll copies the 20-byte input into the
  context at +16. The hook at 0x29b09f0 bypasses locking and timing, connecting
  that address and the context's state pointer to R13 and R14 at 0x2a53d29.
  This register binding is inferred. Both wrapper call edges reach 0x2a53be0.
* That block loads [R14+0xb00], then +0x1338 and +0x1340 for base and count,
  stride 0x510. The hook interprets through the return to 0x2a53d63 and
  forwards the 32 bytes at frame+0x40. The collector calls 0x2f19330.
  Marker 2^63 at +0x378 or 2^63+1 at +0x408 skips a row. For the tree
  (2^63 at +0x408), 0x35bea90 scans 20-byte keys from +8, length u16 at
  +0xe6, edges +0x100, values +0xe8. Otherwise 0x455ada0 searches a
  sorted ring of 22-byte entries. Missing keys omit a dex. Tag 2 keeps its
  name with null. Other tested values carry reduce-only then deposit permission.
* Interpreted service code sets reply tag 56 at 0x2975594 and completion
  state 1. Its output goes to 0x2f00c30 and the arm 54 writer, with no
  reconstructed payload between them. Every case checks status 200 and
  exact JSON bytes against InfoApiServer::handle_post. The Rust projection
  uses logical binary search and a BTreeMap. In the duplicate-name controls
  the last retained value wins, including when it is null.

## Controls and limits

offline.log has both outputs for 24 cases covering empty, absent, first/last,
gaps, internal and child hits, wrapped and full rings, escaped names and duplicate
keys. In-memory target mutations shorten tree comparisons, change the null
test and shift the deque value offset. Each changes the body. Rust additionally
rejects invalid lengths, flags and overflowing counts. These checks protect
the fixture reader and make no claim about target behavior on invalid memory.

Synthetic fixed state only. Tests exercise small result maps, height one or
less and valid sorted inputs. No target request parsing, initial service
dispatch, timing, contention, suspension, cancellation, large result conversion,
transport or live engine integration is claimed. No byte comparison, masks,
registerable windows, identity or full behavior credit.
