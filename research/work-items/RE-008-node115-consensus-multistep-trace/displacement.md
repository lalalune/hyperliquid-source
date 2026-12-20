# RE-008 #3926 | When does registration discard fallback batches?

**A displacement filters the second batch map after the replacement is
stored.** If the new block or any surviving block carries a key, that
fallback batch survives. An unrelated registration leaves the map alone.

Target Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `a340c7e1fb9cbdb52c2c65a2188536c8749113fd`. All addresses are ELF VAs, ends
exclusive. This is a consensus behavior fix. No byte credit or component
gate change is requested.

## Reproduction on the base

Run [register_batches.rs](../../../src/node115-consensus/tests/register_batches.rs)
against the base library. Register a block carrying a known fallback
batch, certify a replacement with no transactions and register it.
A child of the replacement references the old key. The base returns
an empty `unknown_tx_hashes`. The child now reports the key. The other
failing case used six fallback entries. The base kept all six, including
the batches carried only by the old block or by no block. Three remain
after the fix. [registration.log](registration.log) preserves the test results and
input digests.

## Why the filter belongs here

[check_displacement.py](check_displacement.py) checks the capture digest and reads four complete
unwind extents. [displacement.log](displacement.log) has their hashes and the selected
instruction bytes. The check follows direct branch edges in the registration
body, treats calls as returning and stops at successful result construction.
It tracks the saved scan result separately from the returned flag.

* The pending scan in 0x2e1da10..0x2e1f73c saves RCX at stack offset
  +0x58 for the ring and tree paths. A non-null key enters the round
  comparison. Exhaustion sets the result flag to zero at 0x2e1e11b.
  With a same-round match, the committed-round and certified-hash
  decisions precede displacement. The success path sets the flag to
  one at 0x2e1f47c.
* Both paths walk ancestors (0x2e1e156), collect missing keys
  (0x2e1e61a), send the block (0x2e1e913) and reach a storage path
  (copy at 0x2e1efcb or call at 0x2e1f0ab) before 0x2e1f0f0 tests
  the saved pointer. No later direct stack write overlaps that slot.
  Zero skips to 0x2e1f104. The nonzero path passes the original
  mempool pointer to 0x2e210f0 at 0x2e1f0ff. Every path reaching the
  result has zero such calls for ordinary insertion or one for displacement.
* The same callee is reached at 0x2e18ce0, 0x2e18e69 and 0x2e1fdca
  in the commit paths. With mempool base at state+0xb8, the empty
  check at +0x200 returns immediately for zero entries. The second
  map starts at +0x1e8 (state+0x2a0), pending blocks at +0x208
  (state+0x2c0). The pending-key collector is 0x22bc9a0. The
  ring filter call at 0x2e2129f targets 0x24c1880.

The [multistep evidence](README.md)
establishes the helper behavior in trace I, including a discarded
fallback batch in I28. Both displacements E12 and E18 have an empty
second map. The static call edge and shared callee support combining
these cases in the Rust regression. There is no new native trace for
a displacement with a populated fallback map.

## Implementation and controls

[register_block](../../../src/node115-consensus/src/voting/register.rs)
now invokes the existing [commit filter](../../../src/node115-consensus/src/voting/commit_step.rs)
only after insertion and only on displacement. The pending map then
includes the replacement and any surviving descendants. The filter
leaves primary values alone and removes metadata only after the last
batch copy goes away. The registration result type stays unchanged.

In disposable source copies, removing the call failed both regression
cases, moving it before insertion lost the new block's batch, and running
it on every insertion failed the ordinary-registration control. The
refusal cases cover a duplicate, stale round, missing certification and
the committed-round boundary. All 50 [trace controls](rust_controls.py)
still failed their intended assertions. R20 now identifies the insertion
statement independently of its following statement. The
[mempool report probe](../RE-008-i3926-mempool-event-reports/)
reproduced the same 60 observations, both compiler section files and
comparison JSON. Only its two changed voting inputs were repinned.

## Run from the repository root

Linux x86-64, Python 3.12.3, Capstone 5.0.7, locked offline Rust 1.95.0.
Use the repository's pinned LFS inputs. Only local reconstructions run.
The check reads the captured ELF as data.

```sh
p=research/work-items/RE-008-node115-consensus-multistep-trace
export CARGO_NET_OFFLINE=true GIT_CONFIG_GLOBAL=/dev/null
python3 -B "$p/check_displacement.py" | diff -u "$p/displacement.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B tools/run_tests.py tests --only test_block_displacement_115.py
for mode in "" "--release"; do
  cargo +1.95.0 test $mode --offline --locked --manifest-path src/node115-consensus/Cargo.toml \
    --test register_batches --test commit_batches --test vote_batches --test multistep_trace -- --test-threads=1
done
python3 -B -u research/work-items/RE-008-i3926-mempool-event-reports/build.py --repeat --controls
```

Both profiles pass 26 tests, including the original 321-step replay.
The model covers logical key retention. The control-flow check assumes
the established block layouts and ordinary call behavior. It does not
prove pointer aliasing, allocation, channel delivery or unwind behavior.
What representation change occurs when filtering takes the tree below
32 entries?
