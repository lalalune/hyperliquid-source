# RE-012 #3927 | Runtime scanner handoff between chain and key

Component node-runtime, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3d40bd6f303e090cb514818a1992bce53c0ce335.
Independent MIT Rust in src/node-runtime/src/cli.rs and tests/cross_options.rs.

## Evidence

Change types: non-ui

Runtime logs: static.log binds both replayed traces. See the linked VA
slices and FDEs in ../frontend-cross-options/target.log and the scanner
and lookup records pinned by ../runtime-root-occurrences/static.log.
A separate long name bypasses consumption at 0x1631290. With no suffix
0x163a116 skips value storage, yet the occurrence call at 0x163a239
uses the current option. Hence the interrupted name must be retained
independently of the next lookup. Attached values stay with their owner.
The name count at bucket end minus eight and length at minus sixteen
can differ. Child failure at 0x1633e6d bypasses the parent's 0x16343d1.
After child success, both records have unset count constraints, leading
to the zero-length branch at 0x1650c72 and error literal at 0x43cc1b.
The replay includes the inverted branch control. A later supplied value
passes this test and reaches its callback before the occurrence limit.
With no child after a supplied peer, retain the missing command category
(0x1632f8d, see RE-012-node115-cli-empty-help). The API omits help text.

## Reproduce

Repository root, Python 3.12.3 and rustc/Cargo 1.95.0 debug. Add the
test and packet to base before applying the source edit, then repeat.

    q=research/work-items/RE-012-node115-cli-command-factory/runtime-cross-options
    bash "$q/replay.sh" | diff - "$q/static.log"
    bash "$q/test.sh"
    bash "$q/../frontend-cross-options/test.sh"

Proof of change: before.log shows 20/30 mismatches for five prefix forms
and six tails. The callback control received --key=label as the invalid
chain instead of the later attached --key. Synthetic labels only.
An initial replay printed different relative paths for identical hashes.
The script now invokes the prior replay from its documented path.

Test results: after.log shows 11 passing runtime tests, including zero
matrix mismatches and both callback controls. frontend.log shows 21 passing
tests. Logs retain source and lock hashes. No captured code execution,
command dispatch, byte comparisons, masks, registration or gate requested.
Ties between invalid parent options remain open. Next trace terminal
bare --key versus the root missing-command setting.
