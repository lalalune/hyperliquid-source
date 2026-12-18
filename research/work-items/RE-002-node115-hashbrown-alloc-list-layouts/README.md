# RE-002. List, Arc, vector clone and deque layouts

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [new compiler outputs](bodies.bin) improve six existing rust-alloc
candidates and one rust-core candidate from 1,084 to 1,110 direct
bytes out of 1,230. The 120 differing bytes are exactly the original
30 relocation fields. No new literal matches are claimed.

| Native start | Compiler function | Layout observation |
| --- | --- | --- |
| `0x16bc1a0` | Arc::drop_slow | 224-byte allocation, payload starts at +16 |
| `0x2322930` | Vec::clone | 32 bytes per copy, alignment 8 |
| `0x2323340` | Vec::clone | 4 bytes per copy, alignment 1 |
| `0x24f9930` | VecDeque::drop | 96-byte element, drop at +40 |
| `0x28286e0` | drop_in_place of Map over IntoIter | 96-byte element, drop at +40 |
| `0x2e22350` | LinkedList::push_back | 40-byte list node, 20-byte inner elements |
| `0x2e4bb60` | LinkedList::drop | 40-byte list node, nested 48- and 16-byte elements |

## Native and compiler scope

[The probe](probe.rs) uses ordinary collection methods and retains
destructor pointers. The same method can represent several input
types. At `0x2e22350` the prior probe was a push_back_mut symbol.
Here the compiled public push_back body agrees outside its original
fields. Method identity at that address remains inferred. The probe
also instantiates unrelated sorts and reserve paths as controls.
Only the named families enter the [comparison matrix](trials.tsv).

The [report](records.json) retains prior failures, selected compiler
symbols and field-level evidence. Allocation, panic and deallocation
slots are checked against relative relocations. The verifier reads
the dynamic memcpy symbol and the unwind PLT import. At `0x24f9930`
the call to `0x24b0e90` agrees with the [previously registered
guard](../RE-002-node115-collection-drop-layouts/) in all 100 of 100
positions outside its four fields. The 116-byte guard has the same
compiler hash, `dee12ab225f6cf6435386094b77b3a4c6ff2ca3a1fd3530d54c7b533f848eb53`.
No additional guard window is registered.

The deque, its guard and the Map drop call the same 730-byte native
payload destructor at `0x24716c0`. The Arc payload is 201 bytes at
`0x16bab30`. Both differ in extent from the selected 243-byte
stand-in. Those two callee identities remain unresolved. No new
source-level element types, allocator version, linked equivalence or
completion gate follows. The replay keeps native displacements out
of the generated bodies, mutates all 1,230 source bytes independently
and checks a redirection for each original relocation.

## Offline replay

Run on Linux x86-64 with Rust 1.95.0 and pyelftools 0.33. Use a fresh
build directory for each repeat. The [offline log](offline.log) records
the two compiler roots. The captured node and the probes stay unexecuted.

```sh
set -eu
p=research/work-items/RE-002-node115-hashbrown-alloc-list-layouts
(cd "$p" && sha256sum -c MANIFEST.sha256)
h=research/work-items/RE-001-node115-wave20-unattributed-a-census/harness
mkdir -p work
build=$(mktemp -d "$PWD/work/alloc-list-layouts.XXXXXXXX")
CARGO_TARGET_DIR="$build" RUSTFLAGS="-C save-temps" cargo +1.95.0 build \
    --manifest-path "$h/thinlto_sv1/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu
python3 -B "$p/rebuild.py" "$build"
```
