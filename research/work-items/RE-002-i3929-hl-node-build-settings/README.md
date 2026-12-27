# RE-002 #3929: where #115 declares its global allocator, and how build settings change the linked `hl-node`

- Component ID: foundation (delivery area 3, release build)
- Target: Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source measured: main `33f2a2c0c2`, without and with the change below
- Claim status: observations, except where a sentence says "inferred"
- Excluded: byte equivalence of the node. No gate is requested. #115 was read, not executed.

## Observations in #115

- `__rust_alloc` (`0x15cebb0`, 39 B), `__rust_dealloc` (`0x15cebe0`, 28 B) and `__rust_realloc` (`0x15cec00`, 47 B) stand among code of
  the crate `base`. The closest functions with a first-party source location are `0x15a6680` before them (`base/src/crit_msg.rs`,
  `lu.rs`, `slack_alert.rs`) and `0x15d2ed0` after them (`base/src/lazy_mutex.rs`), then `0x15d5b00` (`base/src/production.rs`). Between them is
  code of public libraries, mostly of the HTTP and TLS client.
- No direct call or jump reaches the three. 4, 51 and 9 instructions use their `.got` slots (`0x64e1710`, `0x64e05a8`, `0x64e1718`).
  `measure.py` counts both by a scan over every byte offset of `.text`. All other uses are inlined.
- Our build shows the same only when a library crate declares the allocator:

| Uses of the shims | direct (alloc, dealloc, realloc) | through `.got` |
| --- | ---: | ---: |
| #115 | 0, 0, 0 | 4, 51, 9 |
| ours, allocator in `src/hl-node/src/main.rs` | 2, 51, 9 | 0, 0, 0 |
| ours, allocator in `src/node115-base` | 0, 0, 0 | 2, 50, 9 |

- Inferred: #115 declares its global allocator in the library crate `base`. The calls show that it is not the binary crate; the
  position shows which library. [RE-002-i3929-p01-openssl-bio](../RE-002-i3929-p01-openssl-bio/README.md) needed the same
  placement for one function. With it, std's `Cache::with_global` has the 15,901 bytes of #115's `0x5c6c280` (15,852 before).

## Change

`#[global_allocator]` moves from `src/hl-node/src/main.rs` to `src/node115-base/src/allocator.rs`, behind the feature `global-allocator`,
which only `hl-node` enables. Consequence: the `hl-node` library and all its tests now also allocate through jemalloc. No package is new
to the repository.

## Result

Unstripped `hl-node`, rustc 1.95.0, ThinLTO, offline and locked, the method of
[RE-002-i3929-linked-bodies-rerun](../RE-002-i3929-linked-bodies-rerun/README.md) with the rules below. "Equal": same bytes outside address
operands. "Direct": every operand also names equal data or an equal function. "Transitive": those functions meet the same condition in turn.

| Allocator in | First-party equal | direct | transitive | Rust library equal | direct | `Location` operands equal |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `src/hl-node/src/main.rs` | 501 of 7,238 (269,238 B) | 148 (46,620 B) | 34 (9,278 B) | 10,387 of 24,644 (4,817,647 B) | 4,253 | 4,773 of 6,122 |
| `src/node115-base` | 504 of 7,238 (270,553 B) | 148 (45,771 B) | 36 (9,492 B) | 10,386 of 24,631 (4,861,938 B) | 4,262 | 4,791 of 6,186 |

The change is made because of the calls to the shims. The number of equal bodies hardly moves: 3 more first-party functions, 1 fewer
library function, 44,291 more bytes in equal library functions.

C and C++ code is not comparable in these builds. They were made with GCC 16.2.1, #115 names GCC 13.3.0. Only 34 of the 1,165 jemalloc
functions are equal in either build, so `verify.py --elf` of [RE-002-i3929-hl-node-jemalloc](../RE-002-i3929-hl-node-jemalloc/README.md)
rejects both. Inferred: this also lowers "direct" and
"transitive", because Rust functions that reach C code fail with it.

**Older figures for other settings.** Measured on 2026-12-25 on another machine, main `3e800f3b43` with the two commits of #20822. Their
records are lost and they were not repeated, so take them as a hint only. First-party equal: 449 of 6,583 with `codegen-units = 16`, 452
of 6,575 without that line, and the same 452 with `--remap-path-prefix`, which changes file names only (equal `Location` operands
rose from 4,163 to 5,220 of 5,348). `build.sh` still offers both settings. `--remap-path-prefix` is not put into the build; it would tie
the build to one source directory.

## Rules added to the comparison (`rules.py`)

| Rule | Reason | Control |
| --- | --- | --- |
| Thread-local offsets are compared by object and position, with one #115 object for each of ours | the offset depends on the size of the whole thread-local block | a jemalloc field one byte off loses exactly its 229 dependants; one changed initial byte of std's destructor list loses exactly its users and their dependants (19,727) |
| A memory read compares the bytes it reads | the extent up to the next referenced address can include a neighbour | self-match |
| An object ends at its `.symtab` size | same | self-match |
| In C and C++ code a string ends at its NUL | strings are merged by the linker | self-match |
| A table of offsets to strings is compared by the strings | the offsets depend on the layout of `.rodata` | self-match |

Self-match only shows that a rule loses nothing. It does not show that the last four accept nothing wrong, so "direct" is an upper figure
for them. "Equal" for functions without thread-local operands does not depend on these rules.

## Reproduce

Where OpenSSL 3 is not in the default place, set `OPENSSL_LIB_DIR` and `OPENSSL_INCLUDE_DIR`. GCC 16 also needs `CXXFLAGS="-include cstdint"`.

```sh
P=research/work-items/RE-002-i3929-hl-node-build-settings
python3 $P/measure.py                                   # replay the recorded first-party bodies on #115, count the shim uses
bash $P/build.sh work/hl-node                           # CGU=16 or REMAP=FILE for the other settings
python3 $P/measure.py --run mine=work/hl-node           # rewrites records.json
python3 $P/measure.py --controls work/hl-node
python3 $P/remap.py > work/remap.flags                  # path flags from cargo metadata and the paths in #115
```

[records.json](records.json) has the SHA-256 of the two executables, all totals and each equal first-party function.
[offline.log](offline.log) has the output of the replay, the controls and the builds.

## Limits

- `.got` uses differ by 2 for `__rust_alloc` and 1 for `__rust_dealloc`: in #115 `0x5c4eae0` and `0x2a0d770` are among the users, and
  which functions of ours correspond to them was not examined.
- Private crates of #115 with other names than ours cannot be mapped by `remap.py`; it finds 49 of our 155 vendored directories in #115.
- The Docker builds were not repeated.
