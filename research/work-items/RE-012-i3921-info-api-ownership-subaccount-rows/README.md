# RE-012 / #3921: subAccounts request ownership and response rows

- Component: `info-api`; worker 41; new packet only, no gate request.
- Target: Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Initial reference commit: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
  Fetched main `8409173c6` had no changes in the inspected info-api paths.
  The shared remote HEAD subsequently advanced to `8c8afa0b93dc9747fbf5c51559119e6772b4530f`.
- Claim: static observations and explicitly labelled layout/name inferences.
  No implementation, emulation, target execution or compiled-byte identity claim.

## Question and prior-work check

The [query map](../RE-015-node115-info-api-query-map/README.md) identifies arm 18
`subAccounts` through `0x29800f0 -> 0x29786d0 -> 0x29c2890 -> 0x2a4b590 ->
0x297acc0`, but leaves the reader semantics unresolved. The mapped inventory
lists the reader as a 455-byte state reader. Existing response serializer work
and `src/info-api/src/response/extended.rs` describe the JSON fields and optional
list; they do not explain construction/ownership of each native row. Searches
of existing packet READMEs for `297acc0`, `234e4a0` and `2cfa630` found only the
query-map lead for the first address. The seed catalogue has no inferred seeds.
This packet resolves the reader, collector and row-constructor relationship.

## Evidence

All addresses are unrebased ELF VAs, not file offsets. `observations.json`
records original `.eh_frame` FDE/CIE/LSDA addresses, exact body digests, every
call in the four selected bodies and resolved GOT relocation entries. FDEs:

| Role | Start .. exclusive end | Bytes |
|---|---|---:|
| Request-consuming reader | `0x297acc0..0x297ae87` | 455 |
| Row collector | `0x234e4a0..0x234e5ed` | 333 |
| Single response-row constructor | `0x2cfa630..0x2cfa7f2` | 450 |
| Existing row serializer, layout cross-check | `0x2f135d0..0x2f13743` | 371 |

`raw.txt` contains the three complete small bodies and selected serializer
instructions; no broad dump. The caller at `0x2a4b744` directly calls the reader,
with RDX loaded from state wrapper +`0xb00` at `0x2a4b72a`. Request-name table
entry 18 is separately read from the authenticated ELF. The intermediate
future-chain association remains the prior query map's inference.

### Reader observations

The reader copies 48 request bytes from RSI. Its first three words are used
as capacity, pointer and length (String-layout inference). Length at +`0x10`
is compared **unsigned** with 100: 0..100 continues, 101..u64::MAX stores error
tag `0x158` and skips both lookups. The following 20 bytes at +`0x18` are the
account-key input to `0x4716880`.

At `0x297ad3a`, GOT slot `0x64e6a68` resolves through R_X86_64_RELATIVE to
`0x446af70`, called with state +`0x1330`, string pointer and length. Only tag
`0x1a2` continues; other tags and their payload are copied to the output.
The returned pointer is retained as context for row construction. The next
lookup uses state +`0x47c8` and the 20-byte key.

- Null lookup result stores `0x8000000000000000` in result +8 and success tag
  `0x1a2`. Other payload words on that path are not meaningful; **do not claim
  zero-initialization**. Optional-vector `None` is an inference consistent with
  the existing serializer, not a new JSON execution result.
- A present result supplies row pointer +8 and count +16. End is computed as
  pointer + count*64 and passed with the selected context and state to the collector.
- All eight normal CFG paths test the copied request's capacity before their
  common optional call through `0x64df4a0` (resolved target `0x635de30`, allocator
  deallocation helper). Capacity zero skips it; nonzero supplies the copied
  pointer, capacity, and flags 0. There is no normal-path transfer of this buffer
  into a returned response. A separate cleanup block at `0x297ae67` has the same
  conditional deallocation then `_Unwind_Resume`.

### Collector and response constructor observations

The collector computes count as `(end-start)>>6`, allocates count*`0x158`, calls
`0x2cfa630` once per input row, copies `0x158` bytes, and advances input by `0x40`
and output by `0x158`. Its zero-count path returns `(0,8,0)`, distinct from the
reader's missing-entry niche. The allocation size check has threshold
`0x17d05f417d05f400 == floor(isize::MAX/344)*64`; this is static arithmetic,
not a claim about invalid input handling. Cleanup calls `0x2313690` with the
initialized prefix count; that helper's body is not reconstructed here.

The row constructor reads the name pointer/length at input +8/+16. For nonempty
names it allocates exactly length bytes and calls the imported `memcpy`; empty
names use pointer 1. It writes `(length,new_pointer,length)` at response
+`0xa8`, +`0xb0`, +`0xb8`. This is a deep copy of the name, not retention of the
borrowed input pointer. It copies 20 bytes from input +`0x18` to output +`0x130`
and another 20 from input +`0x2c` to output +`0x144`.

The serializer's actual RIP-relative string references identify these offsets
as `name`, `subAccountUser`, and `master`. Two opaque helper outputs fill the
rest: `0x2b91f90` supplies 112 bytes at output +`0xc0` (serializer field
`clearinghouseState`), and `0x296a390` supplies 168 bytes at output +0 (passed to
serializer `0x2f16000`). The latter call receives ECX=1. Inner state semantics
and the flattened serializer remain unresolved here. These intervals cover
all 344 row bytes without overlap. Constructor cleanup conditionally releases
the newly copied name and has a call to `0x2e021a0` for the first helper output.
LSDA entries are recorded, but exception call-site-to-landing-pad assignment is
not decoded; cleanup-block observations do not prove complete unwind closure.

## Replay and verification

From `/home/user/jobs/7` on the authorized Boat Linux checkout:

```sh
python3 -B research/work-items/RE-012-i3921-info-api-ownership-subaccount-rows/replay.py
(cd research/work-items/RE-012-i3921-info-api-ownership-subaccount-rows && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, Capstone 5.0.7, pyelftools and repository `fde_extents` parser.
The checker authenticates the entire ELF, re-derives records, decodes every
instruction in each bounded FDE, checks instruction-aligned branch targets,
checks 59 semantic anchors and enumerates all eight normal reader CFG paths.
Calls are treated as returning for that CFG enumeration; there is no symbolic
or native execution. Nine in-memory semantic mutations are rejected *before*
body-hash comparison: length bound, unsigned branch, missing niche, input/output
strides, empty pointer, name pointer offset, empty-name pointer and serializer
offset. Predicate controls cover lengths 0,99,100,101,u64::MAX. `offline.log`
contains the exact result. `--record` regenerates the two raw observation files.

`make -j2 doctor verify` passed (`analysis_ready=true`, `exact_rebuild_ready=false`);
`make -j2 reproduce` passed. Verbose logs are in ignored `work/worker41/`.
The first pull failed with `fetch-pack: invalid index-pack output`; a subsequent
fetch succeeded. A later pull failed on an existing `.git/shallow.lock` while
another process advanced remote HEAD. No lock or unrelated changes were altered.
Full suite/catalogue are coordinator-owned and were not claimed here.

## Remaining gaps

No Rust implementation or two-build comparison; no normalization masks or byte
credit. Helper bodies, exact source types, selector error meaning, complete
exception metadata, full request/response conversion, locks, all-component
ownership and whole-ELF identity remain open. The reader itself writes its
output and releases its consumed string; this does not prove transitive
read-only behavior of every helper. Next bounded question: validate the two
state-producing helper bodies and the collector's partial-row destruction
against these now-established native layouts.
