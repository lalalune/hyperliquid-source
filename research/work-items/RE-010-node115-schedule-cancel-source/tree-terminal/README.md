# RE-010 #3924 scheduled cancellation terminal tree releases

Action-dispatch. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 486457f35c5cadf6235ffca44563eb5a4e61aba4. Independent MIT probe,
MIT OR Apache-2.0 Rust sysroot. Only reconstructed Rust executed.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), Python 3.12.3 with assertions,
Capstone 5.0.7 and pyelftools 0.33. Use deque-drop/build.sh unchanged
for the checked-overflow four-unit ThinLTO pair. The single-threaded
System recorder separately imports the same live cancellation_inputs.rs.

~~~bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source/tree-terminal
q=$d/../deque-drop
mkdir -p work
for x in a b; do
    rustc --edition=2024 -O -A dead_code "$d/observe.rs" -o work/md-term-$x
    work/md-term-$x | diff -u "$d/observed.txt" -
done
python3 "$d/replay.py" "$(bash "$q/build.sh")" "$(bash "$q/build.sh")" | diff -u "$d/trace.txt" -
sha256sum -c "$d/MANIFEST.sha256"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test cancellation_inputs --test market_removal
~~~

## Evidence

tree-cursor stopped at the call boundary. Follow the four edges in
tree-navigation to ELF FDE [0x244b6e0,0x244ba8a). trace.txt retains raw,
function-placed and target bodies in that order. At zero remaining length
(cursor +64) both load the first endpoint and clear its tag. Tag unequal
to one goes straight to writing zero to output word zero, without
dereferencing inactive fields. Present but unstarted at height zero
selects the root and initializes R15 to zero. Started cursors instead
load the node at +8 and height at +16. These names are inferred.

Each parent link at node +0 is read before releasing that node. TEST
sets flags on the old height. LEA increments it without changing flags.
CMOVE selects 2480 at zero and 2576 otherwise. The final node uses
the same size rule. Both calls clear EDX and use slot 0x64df4a0,
conditionally identified as sdallocx by tree-navigation. Both paths
write a null output pointer, leaving other output words unspecified.

## Implementation and comparison

Prior whole-function placement matched 155/938. Four selected spans
(entry before JE, parent loop, final release through null store, return)
match 102/106 raw bytes, 104/106 at whole-function placement and
106/106 at individual block placements. Exact locations in trace.txt.
Only the final call uses a relocation within these spans. Resolve its
GOTPCREL field at 0x244b7f2 + 24 as slot minus four minus field VA.
No masks. The neighboring slot fails. All 64 object and 61 target
instruction mutations were rejected (one low bit in each last byte).

Two recorder builds agree for 28 trees. Zero false is fresh, zero true
is emptied by removal. The latter retains a leaf. For positive counts
false and true mean ascending and descending insertion. The maximum
key owns the only vector allocation. Its release resets the recorded
suffix. All suffixes start with 2480 followed by zero to three 2576
releases. The comparison checks size and order given the observed path
length. It does not predict tree height from insertion count.

## Results and limitations

Seven focused tests passed. The combined checkout catalogue-check
reported stale research/catalogue/byte-coverage.json before staging.
No shared edits. No registry or gate request. Block correspondence
does not close the full function, allocator, unwind or type identity.
Excludes unstarted positive-height descent and nonempty iteration.
Next compare first-item descent and the index store at output +16.
