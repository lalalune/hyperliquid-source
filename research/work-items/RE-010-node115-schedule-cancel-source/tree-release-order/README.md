# RE-010 #3924 scheduled cancellation release order across separators

Base 0249001f397f87376c6bd11a9ea2aa42dd1f1133.
Action-dispatch, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Independent MIT research, Rust sysroot MIT OR Apache-2.0. Static target
inspection only. Repository root, rustc 1.95.0 (59807616e), Capstone
5.0.7, pyelftools 0.33 and Python 3.12.3 with assertions. The sibling
deque-drop build retains the live src/action-dispatch/src/accounts/cancellation_inputs.rs
probe using checked overflow, four codegen units and ThinLTO.

## Reproduce

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-release-order
mkdir -p work
for x in a b; do
    rustc --edition=2024 -O -A dead_code "$d/observe.rs" -o work/mdorder-$x
    work/mdorder-$x | sed 's/ *$//' | diff -u "$d/observed.txt" -
done
q=$d/../deque-drop
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

Previously tree-terminal compared suffix sizes after the final payload.
This checks which node is released at each separator. replay.py reproduces
four sibling traces, including the full FDE [0x244b6e0,0x244ba8a) from
tree-navigation via the successor and terminal checks. trace.txt retains
the relevant raw ELF instructions. Both 388-byte cleanup FDEs at
0x242dfc0 and 0x242e150 consume values at node +96 +216*index. For
these fixtures each item releases one eight-byte words buffer. The
blocks option is absent. At 0x244b8e0 ascent captures parent and edge
and releases the exhausted child before comparing the parent count at
0x244b90e. An available separator is returned with continuation in
its right subtree. The final endpoint walks up through the releases
at 0x244b7d0 and 0x244b7f2. Thus a subtree releases its node after
its last child and before the next separator. Sizes are 2480 at
height zero and 2576 above. Allocator slot identity remains conditional.

## Implementation and comparison

Only reconstructed Rust runs. Single-threaded System recorder with
alternating shifted and inline payloads, ascending or descending inserts.
Each first line in observed.txt contains count, descending flag and
node.slot per sorted key. Node ID is its first resident key. The second
line records actual deallocation IDs (k for words and n for node) and
byte sizes. No addresses retained. Key offset +8 with stride 8 is a
probe layout hypothesis checked against public references and actual
allocation bases. Value minus key equals 88 +208*slot. No private
pointers dereferenced.

For these fixtures only, the largest gap between consecutive keys
resident in one node proposes each internal root. Require a unique
winner, complete unsplit groups, sequential slots, nonroot occupancy
5 through 11 and equal child heights recursively. The projection uses
only the first line and checked target traversal. It assumes the
inferred balanced partition and valid map. No target insertion claim.

## Results and limitations

Both builds agree. All 5048 events including 716 nodes matched for
14 maps of heights zero through three. All 5034 adjacent swaps and
716 node size substitutions failed comparison. All ten split cases
reject duplicate slots and deferring every node free to the end.
Seven focused tests passed. No masks, production edits, new body
identity, registration or gate request. Baseline catalogue-check
reported stale research/catalogue/components.json. Unwind, allocator
internals and full ELF remain open. Next check the second endpoint
on exceptional cleanup against the caller's actual unwind metadata.
