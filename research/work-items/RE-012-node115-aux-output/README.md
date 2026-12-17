# RE-012 — Which streams does the auxiliary setter open?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Input `artifacts/node/115/hl-node`, 105,896,032 bytes. Working tree based
on `043140db1f03cf49f10d462436a5f385ad28abb3`. Virtual addresses use
exclusive ends and hexadecimal offsets.

## Evidence

Change types: non-ui

Proof of change: [aux/output.rs](../../../src/node-runtime/src/aux/output.rs)
and [aux.rs](../../../src/node-runtime/src/aux.rs) connect the run settings
to the registered hourly writers and [step samplers](../RE-012-node115-step-samplers/).
The [application parser](../../../src/hl-node/src/cli.rs) now derives its
list of base names from that same construction order. The earlier list
omitted TWAP and EVM files. [Application tests](../../../src/hl-node/tests/cli_and_workspace.rs)
check a run command and [runtime tests](../../../src/node-runtime/tests/aux_output.rs)
check all 128 event masks in four flag modes and real offline file effects.

Test results and runtime logs: [validation.txt](validation.txt) records
the pinned inputs, static replay, locked builds, matching release test
binaries and test outcomes, including repository failures. No captured
program, external database, chain, keys or public network were used.

## Native control flow

The [poller path](../RE-008-output-flags-path-115/) shifts the reader's
flags by a byte. Two calls through slot `0x64e7428` reach the setter
`0x51cf360..0x51d0f70`. At `0x51cf3e7`, a nonzero input +20 stores 1
through `0x64e0f88` into the global flush byte at `0x64ffe50`. A zero
leaves it alone. This precedes the conflict branch for +21 and +22.
The panic argument at `0x51d0ad2` is a 57-byte literal (tagged length
115) and `node/src/aux.rs:262:13`. The CLI preflights this conflict
without opening files. The lower level setter preserves the ordering
and panic boundary.

| Input | Constructed base name | Offset in result |
| --- | --- | --- |
| +19 | node_trades | +3b0 |
| +1a | node_fills | +478 |
| +1a | node_twap_statuses | +608 |
| +1b | node_raw_book_diffs | +540 |
| +1c | node_order_statuses | +6d0 |
| +1d | misc_events | +798 |
| +1e | hip3_oracle_updates | +860 |
| +1f | system_and_core_writer_actions | +928 |
| either value of +23 | evm_block_and_receipts | +8 or +2e8 |
| present leading String | dex_user_clearinghouse_states | +a08 |

The fills branch constructs TWAP immediately afterward at `0x51cf960`.
The final copy places raw book diffs before TWAP. Each of the eight
0xc8-byte event slots holds a 0xb0-byte writer and a mode word at +b0.
The plain case uses the base name and the high-bit sentinel. With +21
the suffix is `_by_block` (template `0x44aec9`) and the trailing triple
is (0,8,0). With +22 the suffix is `_streaming` (template `0x4415a7`)
and the word is the high bit plus two. A disabled slot has the sentinel
in its **first** word. The Rust list retains the construction order and
each enabled mode. The comparison stops before any event payload is
batched or framed.

The daily and hourly slots bind `0x1546700` and `0x1546000`. The event
writers set +aa after conversion. With +23 clear the EVM arm uses result
tag 2 and the same flag, storing its writer at +8. With +23 set the
[DB path](../RE-015-db-root-open-115/) leads to column argument 23,
then `0x5b57a00` requests 21 and 22 and opens the same unsuffixed writer.
Three 0xf8-byte values reach the result in order 21,22,23, with the
writer at +2e8. The Rust callback receives the three requests in open
order and supplies opaque store state. No RocksDB initialization,
schema, error recovery or service start is inferred.

The two sampler options at +ae0 and +b18 share the input byte +18.
Both inactive first words are 0x8000000000000001. Both active states
start with (0,8,0,0), 15.0 and a zero date. The input byte is a separate
argument, clear on the mapped run path. Present clearinghouse input,
including an empty string, moves to +9f0. Its unsuffixed writer retains
the default +aa from the hourly helper. The last
[replica-bucket check](../RE-015-replica-bucket-presence-115/) at
`0x51d0992` reads the ready configuration, selecting Testnet for
NodeTestnet and Mainnet for Ee. Even an empty value sets result +b68.
The Rust callback tests for key presence without cloning the native
throwaway string.

## Static replay and controls

[setter.py](setter.py) evaluates the original setter, RPC composite
constructor and ready `0x154aa00` lookup on synthetic memory. It treats
the 13-byte padding NOP as a single instruction and the locked decrement
as a decrement in a single-threaded fixture. It supplies allocator,
copy, one-string formatting, daily and hourly markers, database and
panic contracts. It verifies marker preservation, including the complete
176-byte writer around +aa, and tracks allocations. All three RPC
columns have distinct marker bytes. The synthetic root has one reference.
The calendar, daily open and actual writes are exercised separately by
the linked Rust tests in temporary homes.

[verify.py](verify.py) checks all 8,192 boolean combinations of input
+18 through +24, varying optional selectors and ready configuration.
6,144 return normally and 2,048 reach the conflict. There are another
553 configuration cases (79 names across seven maps). Including those
cases the evaluator visits 1,065 distinct addresses in 3,314,355 steps.
[records.json](records.json) gives FDE hashes, counts, example outputs,
the aggregate digest in bit-mask order and 22 instruction mutations
with changed results. [writers.tsv](writers.tsv) retains 512 cases
spanning the complete seven-switch and two-mode-bit product. The bit
index is the input offset minus 0x18. User values use hex, with a dash
for absent and an empty cell for present empty.

The tests observe the first flush, the second write at the same instant,
the midnight rotation and the effect of a rejected setter's earlier global
write. Their expected paths use leap day and hour 0. They separately
check RPC call order, selected chain, disabled clocks and active samplers.
Unwind cleanup, races, malformed private structures and helper ABI
identity remain outside the replay.

## Restoring the #115 caller paths

During verification a concurrent integration added tests and files for
the same node target while the runtime parser still lacked RunValidator.
The first compile error is in the log. The MIT project revision
`72b8ebb0231c334216a66c3978d81b0af03d2643` provided the compatible
[CLI](../../../src/node-runtime/src/cli.rs) changes. The parser now
retains the run mode, requires both export paths, handles missing run
values and root chain scope, and treats `--serve-eth-rpc` as a run flag
alias. The old standalone ServeEthRpc variant was removed. The unrelated
command control in [cli_results.rs](../../../src/node-runtime/tests/cli_results.rs)
uses a registered command. [lib.rs](../../../src/node-runtime/src/lib.rs)
and [artifact.rs](../../../src/node-runtime/src/artifact.rs) also expose
the already supplied child report and indexed metadata modules.
These source files and tests were checked against that revision and the
#115 [command factory](../RE-012-node115-cli-command-factory/),
[common options](../RE-012-node115-cli-common-settings/),
[export inputs](../RE-012-runtime-state-export-inputs-115/),
[report encoder](../RE-001-child-peers-status-line-115/) and
[metadata reader](../RE-009-indexed-node-metadata-reader-115/).
These existing pieces receive no new function credit. No broad merge
or dependency update was performed here.

## Reproduction

From the repository root with pinned files and dependencies available:

```sh
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-aux-output
python3 -B "$p/verify.py"
for n in 110 111; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    CARGO_PROFILE_RELEASE_LTO=thin cargo +1.95.0 build --locked --offline \
    --manifest-path src/node-runtime/Cargo.toml --lib --release
done
bash "$p/link.sh" "$d"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

This is behavioral evidence. There is no matching FDE claim, no
normalization, and no module identity or other gate change.


Two executable integration checks also exposed missing #115 behavior
after the concurrent update. The [entry point](../../../src/hl-node/src/main.rs)
now reports root help on stderr for a missing command, following the
[no-selection path](../RE-012-node115-cli-empty-help/) and retaining
the reconstructed diagnostic exit code. The [restart test](../../../src/hl-node/tests/e2e_node_runtime.rs)
now checks the entire empty spot metadata object after a restart.
[The verified handler](../RE-015-node115-spot-meta-response/) emits
universe then tokens. The former test required a request tag inside
that response. No change to that handler was needed.

For a closed-inventory replay of the prior CLI packets, copy just the
files named in each MANIFEST.sha256 plus that manifest under their
original relative paths in a scratch root. Use regular files and put
the pinned ELF at artifacts/node/115/hl-node in that root. Run the
unchanged verify.py with python3 -B and the repository tools directory
on PYTHONPATH. This excludes an ignored local Python cache.
