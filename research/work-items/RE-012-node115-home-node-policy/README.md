# RE-012 — When does startup schedule the home node check?

Component `node-runtime`. Sole target Linux x86-64 node #115
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base commit `043140db1f03cf49f10d462436a5f385ad28abb3`. Addresses
are hexadecimal ELF virtual addresses with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [the implementation](../../../src/node-runtime/src/home_node.rs)
and its [module declaration](../../../src/node-runtime/src/lib.rs)
add the signer lookup and the periodic worker. [The tests](../../../src/node-runtime/tests/home_node.rs)
exercise precedence, the read count while sleeping and a changed signer in a large map.
[The earlier launcher](../RE-001-node115-disable-worker-launch-admission/)
and [gate analysis](../RE-001-node115-home-node-disable-gates/) stop
at the main signer and resolver boundaries. This work follows both into
state and checks the formatting of both failure paths.

Test results and runtime logs: [validation.txt](validation.txt) records
the builds, checks and outstanding suite failures. The comparisons use
offline synthetic inputs. No captured execution, private keys, external
networking, chain actions or hosted CI.

## Observations

* Both 2aecd56 and 2cb8376 call through 64e7448 to 5a6cfb0. At
  2aecc14 and 2cb8234 a nonzero byte at +9d0 produces request tag 1.
  Zero produces tag 0 with twenty bytes from +9d1 and retained
  handles. The launch body skips the signer check only for exactly 1.
  Other tags in this packet test the branch independently of the callers.
  The two timing closures pass the owner at +10. Both ultimately load
  the state pointer at +b00 relative to that address.
* 4f16fb0 takes the untraced path to 4fc3dc0 at 4f17039. The timing
  branches at 4fc3ed8 and 4fc3fd9 read the state byte at +170a.
  46f3fc0 dispatches through 7d92d4. The zero case uses the odd
  immediate 27 for the 13-byte text at 7de6a6 and a Location at
  l1/src/chain_ext.rs line 109. The other cases load lazy sets.
  46e7e30 calls through the first word and replaces the initializer
  with a 24-byte set. Each initializer inserts four twenty-byte keys
  through 37090e0. [Records](records.json) retain the ordered results.

| Chain tag | Ready set | Initializer |
| --- | --- | --- |
| 1 Sandbox | 64fdb50 | 46e7ff0 |
| 2 Testnet | 64fdb70 | 46e87c0 |
| 3 Mainnet | 64fdb30 | 46e83c0 |

* 451d7f0 builds the temporary signer set. 3dbb170 iterates keys
  through 37c5980 and retains only the results where 3ced0f0 set the
  leading byte. The value at +1 is twenty bytes. 4fc40d1 compares the
  captured identity to the resulting keys. Even with a missing home IP
  a match returns without a worker. Otherwise bit zero of RDX decides
  whether to diagnose the missing IP. A shift right by eight and a
  32-bit store supply the future's four address bytes.
* The descriptor's slot 64b8ae0 resolves to 5a6d200. Initial poll
  enters 5a6d2a8 immediately. 4f28340 routes to 4fc8640, which calls
  4faca70 at 4fc8758 or 4fc88bd. The four-byte tree at state+1c20
  takes precedence. Its comparisons swap both operands into octet
  order. On an IP miss, only the present identity walks state+1c08.
  5138730 descends to the first leaf and advances in order, including
  keys of internal nodes. Each key is looked up through slot 64e4f48.
* Both 3ced0f0 and 3c3f5a0 read the map at state+18f8+d0. In the
  compact representation 4554cb0 searches sorted ring slices. A row
  spans 70 hex bytes with key at zero and value at +18. Capacity
  8000000000000000 selects a tree with root at header+8. Each node
  has values at +8 with stride 58, keys at +3d0, count at +4ae and
  child pointers at +4b0. In both layouts the exact twenty bytes at
  value+3c decide the match. 3c3f5a0 returns word 95 on miss or 1a2
  with the bytes at +2. 4facc3a through 4facc50 compare all twenty.
* The two diagnostic sites use label 649f968 and template 432e72.
  The IP argument reaches 16885f0 and decimal octets via 1686ad0.
  The signer argument passes through 4301af0, 150d0c0 and 5bb78a0.
  5bb7fe0 emits the prefix and dispatches each byte to 5bb92e0
  using the lowercase table at 455d40. The diagnostic arguments
  are rendered through 1680500 in the static comparison.
* On a successful check the immediate 4024000000000000 at 5a6d308
  reaches 5a2f550 and 5a2f760. The call through 64e13a0 receives
  ten seconds and zero nanoseconds. A pending wait stores outer state
  3. On readiness the worker releases the timer and rechecks.

## Reproduction

From the repository root, use two fresh build directories under
`work/runtime-gossip-115`. The comparison reuses the locked dependencies
from [the peer verifier](../RE-012-node115-gossip-verify-peer/).

```sh
p=research/work-items/RE-012-node115-home-node-policy
bash "$p/build.sh" build74
bash "$p/build.sh" build75
python3 -B "$p/verify.py" work/runtime-gossip-115/build{74,75}
```

[Cases](cases.tsv) have tab-separated chain, request tag, identity,
packed home word, ring head or T for tree, key-value rows, disabled keys,
disabled IPs and timer script. p is pending, r is ready and u installs
the IP before readiness. The [Rust driver](driver.rs) converts active
fields to typed values. Its map takes the natural representation by
length. [Static evaluation](replay.py) uses the requested native layout,
including wrapped rings and two-level trees. The [static output](target.tsv)
and [Rust output](rust.tsv) retain read counts, sleep construction (s),
timer events and terminal result. [Verification](verify.py) compares all
846 cases, including every input tag and packed low byte, single-byte
differences at each position, missing and duplicate signers, cross-chain
keys and repolling. The 27 recorded one-byte changes each alter an
observed outcome. Indices in the control records are zero-based.

## Inferences and remaining gaps

The names for state fields and Rust types are inferred. The reconstruction
retains the relevant map projection, uses the shared profiled read lock
and supplies a future for the caller to schedule. No production executor
or full state owner is wired here. The diagnostic boundary is represented
by a local panic. No process termination or recovery behavior is inferred.
The harness selects untraced, uncontended reads and already initialized
globals after evaluating the three initializer bodies separately. It
skips lock timing, metrics and temporary set destruction via the four
edges recorded in JSON. Allocation, copies, comparisons, final request
drop, launch, timer services and the infallible format sink are supplied
boundaries. The FDE hashes and visited instruction counts describe a
selected-path comparison. No binary identity, ABI, exhaustive path or
whole-component milestone is claimed.
