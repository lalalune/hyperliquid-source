# RE-008 #3926 | Which requests appear in the two throttle reports?

A successful request reports the current store word, the selected hash
and **all reasons accumulated on that hash**. A sweep reports two counts
over the whole request book followed by a list restricted to the expired
requests that were still pending. A completed request can reduce the count
without contributing a list element.

The reference is Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `75e19b1b7dc6e6e8f6148423492fe3ec533e88e6`. Addresses are ELF VAs.
This extends the [expiry investigation](../RE-001-node115-rpc-throttle-expiry/)
and the [query writer](../RE-008-i3926-query-writers/). The two record
functions follow the existing foundation allocation for clocked lines.
This is partial consensus evidence. No component gate changes.

## Caller evidence

[range_paths.py](range_paths.py) decodes the complete 2,734-byte request
frame and the 30,816-byte state step. For each writer it checks one direct
path starting with UTC, including the record stores, rollover slot and
call with the tuple address in RDX. The [record file](records.json)
includes the per-path lengths and byte digests. These paths establish
the argument flow under the normal branch choices. They do not model
all locking, error or indirect branches.

| Producer | UTC | Label | Record at RSP | Call | Writer |
| --- | --- | --- | --- | --- | --- |
| 0x2e20050 | 0x2e206fa | Making request | +0x90 | 0x2e20880 | 0x25ebdb0 |
| 0x2e098e0 | 0x2e0fdb0 | Pruned rpc request throttle | +0x220 | 0x2e0ff5e | 0x25edbb0 |

Both rows start with a timestamp and a string at +16. The request
borrows a 40-byte range at +32 and the entry's reason collection at
+40. The range holds the hash from RCX followed by the word from store
+0x2c8. The call at 0x2e2042e yields the entry. Its +8 field supports
a byte-key tree lookup. Equality skips insertion. Otherwise 0x2e204ef
inserts the reason before both suppression tests. The accepted path
saves the word and marks the entry pending before the clock read.

The sweep captures the book count at state +0x2f8 on both sides of
removal. The report stores these at +32 and +40, followed by the list
address at +48. The list stride is 40. Both reports call 0x27860c0,
which writes `after_round` from +32 before `until_block_hash` from +0.

## Interpreting the reason tags

The [reconstruction](reports.rs) uses a borrowed ordered set of unit
variants. It recovers the names recorded in the earlier
[serializer work](../RE-008-i3926-consensus-serialize-relocations/).
The byte dispatch at 0x2e21d40 uses six signed offsets from 0x616148.
[verify_ranges.py](verify_ranges.py) checks the object table entries,
the linked targets and the literals including their lengths. Physical
block order differs from tag order.

| Byte | Destination | Text |
| ---: | --- | --- |
| 0 | 0x2e21d54 | CertifiedTwoChain |
| 1 | 0x2e21e11 | CommitTx |
| 2 | 0x2e21db4 | CommitBlock |
| 3 | 0x2e21de4 | VoteTx |
| 4 | 0x2e21d84 | VoteBlock |
| 5 | 0x2e21e3e | Propose |

These names describe serialized reasons. The Rust type names and exact
source organization remain inferred. The model assumes valid tags and
packed clocks. The empty reason set is a writer control only.

## Two independent checks of the record content

[observe.rs](observe.rs) exercises the public
[request book](../../../src/node115-consensus/src/voting/request.rs)
with synthetic inputs. It records an initial acceptance and a retry
for each nonempty subset of the six reasons, inserting the tags in
descending order while the request is pending. It tries again one
nanosecond before the retry boundary and at the boundary. For the
six-tag case, the first request advertises only Propose and round 63.
The retry contains the six ordered names and round 18446744073709551552.

For four distinct keys, each key can be absent, expired pending,
expired completed or still at the lifetime boundary. The 256 sweeps
are followed by one reverse-insertion case with 129 expired requests.
The two keys of every adjacent even/odd pair differ only in their
last byte. The words run in descending order in the final list.
[observe.py](observe.py) derives the intended rows directly from the
partitions and compares the entire [observation file](observed.tsv)
before forming an independent compact JSON expectation.

[check.rs](check.rs) serializes the 126 request and 257 sweep rows at
a fixed diagnostic time, independent of the state clock. The ordinary
tuples and typed writers emit the same 84,461 bytes. A further 75
boundary rows produce 186,593 bytes, including all 64 sets, empty
lists, 1,024 ranges and maximum words. The short sink exercises 1,219
compact output limits. Escaping and pretty output are checked against
standard tuples too.

## Compiled comparison and limits

[build.py](build.py) starts with a stock control. It then extends
disposable Serde copies with [the tuple methods](trait.rs) and
[formatter calls](tagged.rs), preserving the source lines checked
by panic metadata. The label and first query share a borrow until
the separator. The line wrapper uses an explicit success branch and
drops serialization errors. Two compiler remark passes select calls
for replay. The last pass keeps the map iterator out of line. The
builder reads no reference instructions when selecting these calls.

The test and retained programs agree on 22 function comparisons across
24 linked definitions. The [complete request body](bodies.bin) at
0x25ebdb0 has 1,564 bytes. Of those, 1,440 are fixed. The 31 four-byte
fields all reproduce the local and #115 placements. The nine exception
sites and the frame match. The default and high-threshold controls give
711 and 4,180 bytes. Only the request writer adds aligned coverage.

The [sweep body](pruned.bin) has 1,565 bytes against 1,558 at 0x25edbb0.
It carries the running length past both decimal writes and reloads the
capacity after each copy. The target reloads both lengths. The comparison
accounts for six source-only moves, two target-only moves, two capacity
comparisons, 53 register changes and a two-byte versus nine-byte loop
NOP. All 52 branches, 32 external references and 11 exception ranges
agree under the recorded instruction index mapping. The original
sections remain unequal. The registry records the complete mismatch
without alignment or partial credit.

The external callee sizes at 0x14c3950, 0x1533e80 and 0x238fe00 are
340/354, 328/346 and 438/470 bytes in this link. The last is the library
map iterator, called at three sites. No new comparison is claimed for
those bodies. The exact sweep code generation, production clock source,
complete state machine and whole-node correspondence remain open.

## Reproduce

Use Linux x86-64, Rust 1.95.0 with LLVM 22.1.2, the offline Cargo
cache, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. The image
is read statically. Only the local Rust programs run. Temporary files
and synthetic output stay under `work/`.

```sh
p=research/work-items/RE-008-i3926-request-range-reports
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true
sha256sum -c "$p/inputs.sha256"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -u "$p/build.py" --repeat --controls
python3 -B tools/run_tests.py tests --only test_request_range_reports_115.py
python3 -B tools/byte_window_overlaps.py
make catalogue-check
```

[offline.log](offline.log) records the compiler, controls, links, lengths
and digests. Add `--write` only to regenerate the recorded body files
and comparison. The [tests](../../../tests/test_request_range_reports_115.py)
also perturb the tag order, counts, length, each matched object byte,
all relocation fields and the sweep difference map. The build emits
existing configuration warnings in the vendored chrono and secp256k1
crates.
