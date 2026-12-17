# RE-001 #3929 · Odd-index module replay

Can the selected standalone libraries and build adapters exercise their existing
#115 contracts under locked, offline Cargo tests? The target is Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `601ba7366f6849dd7d4e3bdb7ae7bdd794da6434`.
The [December review](../RE-001-node115-progress-review-2026-12-13/modules.tsv)
supplies component IDs and the baseline. Sort all 345 paths lexically, index
from zero and take odd entries with zero passes or mode `rustc` or `unlocked`.

## Evidence

[Replay rows](replay.tsv) identify the 39 packages, observed test counts and
one original ELF context per path. Each packet name refers to the sibling
directory with the native observations, calls and scope for that projection.
The half-open virtual addresses delimit actual unwind records. SHA-256 covers
the complete unmasked range in the file-backed .text section. There are 32
distinct ranges. Adapters share contexts and some helpers are inlined.
These hashes identify the evidence contexts, without assigning ownership or
asserting compiler output equality.

The audit reported 22 passes, including 28 paths with zero passes. The locked
run now reports 56 passes including repeated adapter fixtures. The 12 standalone
libraries compiled directly with rustc without third-party dependencies before
adding private Cargo packages pointing at their existing lib.rs. These manifests
describe local test builds only. Cargo generated 20 locks offline. Two more
adapters (91 and 313) already use their parent workspace locks. The source of
each projection and imported dependency remains unchanged.

The runtime wire adapter now runs the established RE-017 writer tests against
the runtime client types. Five permutation adapters and the standalone library
each check all 25 lanes across the 262 frozen RE-009 inputs. The reader cases
separate invalid-marker consumption on short and long inputs and distinguish
charge overflow from a stored charge exceeding its limit. The LZ4 cases shorten
the sink at individual write boundaries and check the exact retained prefix
and untouched tail. Other counterexamples include malformed note extents,
noncanonical decimals, invalid flags and an out-of-order ring. The ring refusal
is an adapter domain check. [Offline log](offline.log) retains the test names
and outcomes with build chatter and local paths omitted.

## Replay

From the repository root on Linux x86-64 with Python 3.12.3 and rustc/cargo
1.95.0, use the test profile and the existing lockfiles. Replay the 28 added
integration targets and the 11 pre-existing library test suites. A full
package run after rebasing also passed two separate TCP reporting tests
in tests/report.rs. Those tests are outside the 56 recorded here.

```bash
set -eo pipefail
p=research/work-items/RE-001-node115-odd-module-replay
mkdir -p work
export CARGO_TARGET_DIR="$PWD/work/target-pr-triage-a"
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -p test_node115_odd_module_replay.py -v
while read -r i path passed rest; do
    echo "## $i $path"
    target=(--lib)
    if [[ -f "$path/tests/node115.rs" ]]; then target=(--test node115); fi
    cargo +1.95.0 test --offline --locked --manifest-path "$path/Cargo.toml" "${target[@]}" -- --test-threads=1
done < <(tail -n +2 "$p/replay.tsv") | grep -E '^## |^test .*\.\.\. ok$' >work/odd-replay.log
diff -u "$p/offline.log" work/odd-replay.log
```

Only independently compiled tests run. No target execution, byte comparison,
new acceptance gate, native ABI, helper closure or integrated node claim.
A next question is whether the prepared-write resumption path composes with the
sender's selected frame through the opaque scheduling helper.
