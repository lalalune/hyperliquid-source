# RE-012 — What does each listener send after admission?

Component `node-runtime`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
105,896,032 bytes. Source tree based on
`043140db1f03cf49f10d462436a5f385ad28abb3`. Addresses are hexadecimal
linked virtual addresses. The component allocation follows the registered
node listener's use of this helper. Its original crate is unresolved.

## Evidence

Change types: non-ui

Proof of change: [records.json](records.json) contains FDE ends, offsets,
hashes, selected instruction bytes, references, timer copies, writer order,
full raw native and source comparisons and controls. The
[listener](../../../src/node-runtime/src/connections.rs) and
[snapshot](../../../src/node-runtime/src/connections/snapshot.rs) implement
the successful handoff and role-specific timers. The standalone
[layout experiment](state.rs) compares the cache read with both native
call sites. The [prior listener reply trace](../RE-012-node115-gossip-listener-replies/)
covered the registered path. Its live unit does not generalize to the
replica listener.

Test results and runtime logs: [validation.txt](validation.txt) contains
offline output from static analysis, two builds and local tests. The
[listener tests](../../../src/node-runtime/tests/gossip_listener_replies.rs)
check literal replies, one-nanosecond expiry, retained quota after a late
cache miss, shared ownership, empty and nonempty paths, and both values of
the independent broadcast group. [Typed probe tests](cache_tests.rs) check
allocation, sharing, replacement and lifetime. Only rebuilt code ran.
No captured program, chain, real peer, key, hosted CI or container ran.

## Registered state path

At 2ad299e a state request calls through 64e7350 to 4fba2f0. The
919b6c label identifies ClientBlock::compute_abci_greeting. Both the
direct and instrumented call sites at 4fba3ad and 4fbab2b reach 4fc7f80.
The read-lock word at +6a8 precedes the cache at +6b0. 4fc8082 and
4fc81aa use the same cache helper 4fbac40. The first five words survive
the timing and lock release code and return via 4fc84cf..4fc8502.

* At 4fbac56, zero minus the first word overflows exactly for 2^63. In
  this absent case a new b0-byte allocation gets counts 1,1 and payload
  first word 2^63+1. The companion starts with 2^63. The writer table
  60be64 selects 2cd6f6d and emits tag 2. This occurs after admission.
  The earlier rejection for missing quorum uses a separate task and
  returns before the quota check.
* The populated branch at 4fbacb3 retains the Arc from +20 using a locked
  increment. It allocates exactly the length at +10, copies from the
  pointer at +8 and carries +18 unchanged. Zero length uses pointer 1.
  The result is the retained Arc followed by a present four-word record,
  even at zero length. No assertion about the meaning of the last word
  is needed for this transfer.
* The registered live path at 2ad2ba8 still constructs the unit encoded
  as tag 3. The state supplier is skipped.

## Replica path

The [earlier handoff](../RE-017-abci-greeting-115/) locates the state
producer at 5648a30 and the live producer at 5649060. The latter uses
the label ReplicaCmd::compute_no_abci_greeting. On the path where
5aa6360 returns zero and the first output flag is zero, 4e44fd0 passes
the pair of owner pointers and a label record to 4f24a80. For zero at
the adjusted pointer +20 it calls 4fc0160 directly. With matching TLS
owner, both 4fc02b3 and 4fc0431 load the pointer at +b00. Words at
+10,+18,+20 land at payload +18,+8,+10 with first word 2^63. The
payload goes back through the a0-byte copies and the Arc allocation at
2acebfc. 2acecde uses the same normal writer as the registered handler.
60be64 entry 1 selects 2cd6fa3. Its three calls to 2935e30 read the
three input words in original order. The Rust callback supplies these
words. The TLS miss and other-worker paths at 4f09cd0 and 59e8790,
instrumentation and the original field names are outside this result.

## After a successful greeting

The first and second listener polls store words 0 and 1 at stack+34ec,
offset +15c of the object copied from +3390. The
[task transfer](../RE-012-node115-gossip-listener-policy/) preserves
that offset. Both handlers save it in a stack byte, write +2f1 and
perform seven bounded copies. This puts the listener flag at +1279,
next to send_abci at +1278. The same constructors load distinct f64
durations for handle_node_connection (6056c8). The replica uses 1e10
seconds at 4594a0. The registered listener uses 86,400 at 459ac0.
Both values agree with the immediate at +10a0, reach the duration
conversion through 64e0f70, and feed the checked addition to the
second clock reading. The offline registry exposes the one-day
default. Explicit eviction ages remain available to test callers.

2ad301d and 2acf04a skip the follow-up for live connections. For state
requests, NEG and JO on the companion at +1218 detect the absent sentinel
and enter cleanup. Otherwise all four words go to +1290 with the same
stream pointer at +12b0. Both handlers call 2ae27c0. Its initial state
uses the string slice at +38 and index 2 with template c0 01 2f c0 00.
1699c10 forwards a string slice. 1696db0 selects EvmState at 459a58.
The path therefore retains a literal slash even for a trailing separator.
The pending and successful result tags are 45 and 44 hex. After success,
2ad2ad4 takes the registered nonzero flag to the drop message at 605781
and release via 64e7290. The replica zero flag at 2aceace branches to
2acf357 and continues to stream processing.

## Comparison

[comparison.py](comparison.py) compares the entire native
4fbac40..4fbad85 FDE with the internal Rust FUNC. Two independently
built objects give identical source bytes and relocation records.
[rebuilt.hex](rebuilt.hex) holds the source bytes. Of 325 bytes, 281
match raw. The remaining 44 are exactly nine GOTPCREL and two PLT32
four-byte operands with addend -4. Every native displacement, indirect
slot, memcpy import and unwind PLT binding is checked. Each single-byte
mutation outside the fields breaks the match. Each changed operand byte
breaks the destination check. Six signed jumps give 24 additional controls.
Helper bodies, the allocator, cleanup order beyond the caller and
whole-ELF relocation equivalence remain open.

[trials.json](trials.json) preserves earlier layout outcomes. A queue-only
representation changed cleanup and a Vec directory changed store order.
The final experiment models a String, tree or queue signature collections
and inline greeting detail. The match constrains code generation for
this helper. It cannot uniquely establish all types or unused payloads.
The integrated wire model boxes the detail, uses an optional reference
and has a 267-byte constructor in both unwind builds. That comparison
is negative. Only the 325-byte standalone extent is registered.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.14.10,
Capstone 5.0.7 and rustc 1.95.0. The probe uses the existing locked
allocator dependencies. The full command builds these offline.

```sh
d=work/runtime-gossip-115
p=research/work-items/RE-012-node115-gossip-snapshot
export TMPDIR=/dev/shm CARGO_BUILD_JOBS=2
bash "$p/build.sh" "$d/snapshot-fresh"
for n in 5 6; do
  CARGO_TARGET_DIR="$PWD/$d/build$n" CARGO_PROFILE_RELEASE_PANIC=unwind \
    cargo +1.95.0 rustc --offline --locked --manifest-path src/node-runtime/Cargo.toml \
      --lib --release -- --emit=obj
done
python3 -B "$p/verify.py" "$d"/snapshot-fresh/{first,second}/link.state.state.*o \
  "$d"/build{5,6}/release/deps/node_runtime-324c*.o
export CARGO_TARGET_DIR="$PWD/$d/target"
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml \
  --lib --test cli_and_workspace --test gossip_override --test e2e_node_runtime
```

Select the newly emitted unwind objects if Cargo's disambiguator changes.
The static check retains 1,130 instructions from 29 decoded FDEs, 80
references, seven slots and six signed entries, plus the separately
verified compiler operands. No gate change is requested. The adapter
exposes the next action to the caller. Database iteration, asynchronous
execution, cancellation and actual peer interoperability remain open.
How does 2ae27c0 batch the EVM rows before sending them on the stream?
