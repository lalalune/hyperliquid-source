# RE-002 · Channel and vector cleanups from JSON probes

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [Wave 2](../RE-002-node115-thinlto-wave2-census/) and
[Wave 3](../RE-002-node115-thinlto-wave3-census/) probes supply 34
rust-core drop_in_place sections. The [windows](windows.json)
identify the compiler symbols, sections, incoming callers and measured
FDEs. Receiver and sender probes use Box<RawValue>. Vector probes use
Value or String/Value buckets. Actual payload types remain unknown.
Within the four compiler units, 19 receiver shapes have four candidates
each and eight vector shapes have two. The remaining seven sections
have one candidate apiece in that set.

## Selection by whole-body comparison

The [earlier caller analysis](../RE-002-node115-json-vector-receiver-drop-link/)
left 19 receivers and 12 vectors without a second cleanup in their
immediate caller. This packet retains their negative result. It adds
three senders and checks 28 separate caller FDEs for direct references
to the 34 measured starts. These references establish incoming edges.
They do not identify the drop or close target.

Search other FDEs for pairs of direct cleanup calls and subsequent
RIP-relative slots. Exclude every measured interval from that search.
The table counts all FDEs in each selected set of lengths. The
[script](rebuild.py) defines each set and instruction pattern.

| Probe | FDEs searched | Matching sites | Distinct helper and slot pairs |
| --- | ---: | ---: | ---: |
| Receiver | 356 | 48 | 23 |
| Vector | 1,362 | 473 | 123 |
| Sender | 668 | 5 | 1 |

* Receiver sites have a move, locked decrement, conditional branch
  and move. The next indirect transfer supplies the slow-path slot.
* Vector sites test an allocation size before a move or multiplication
  and release via the [allocator slot](../RE-002-node115-thinlto-external-slots-link/).
* Sender sites have a move, nop, move, OR and locked compare-exchange
  after the close call. All five sites yield the same pair.

For each probe, link every candidate for every measured start before
reading the measured code. Require one full-body survivor per start.
The receiver and vector matches use whole-body selection. The sender
pattern gives a single prediction within the specified search. The
[comparison](linked-comparison.json) retains all candidate sites and
the full mismatch vectors. The 1,882 losing candidates produce 7,672
byte differences. Other callers and layouts remain possible.

## Results and controls

Raw compiler bytes agree on 2,501 bytes. Resolving 68 PLT32 and 90
GOTPCREL fields yields **3,095 of 3,095** with no masks. All CIE and
FDE checks pass along with 772 exception-table bytes. No witness or
helper body receives new credit. Shifting each binding by eight gives
161 differences in 158 trials. All 3,186 individual alternate bindings
fail with 9,289 differences. Every shifted start and single-byte compiler
corruption fails comparison or invalidates a relocation.

## Offline replay

Use Python 3.14, Capstone 5.0.7, Rust 1.95.0 and cached inputs for
the three locked projects.

```sh
set -e
p=research/work-items/RE-002-node115-json-channel-cleanups-link
d=$(mktemp -d)
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --build-dir "$d"
objects="$d/x86_64-unknown-linux-gnu/release/deps"
python3 -B "$p/rebuild.py" --objects "$objects"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records two retained compiler object
roots. Neither node nor harness ran. Helper bodies, data placement,
calling-code ownership and whole-ELF equivalence remain open.
