# RE-011 #3918 stored identity before 0x0808 pricing

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 4a3fa181aec0b2a77627b83e84b5a99c0b05e883.

## Reproduce

From the packet commit at repository root with logged versions and offline
dependencies in src/evm/Cargo.lock, run

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-stored-identity
bash "$q/replay.sh" >work/identity.log && diff -u "$q/offline.log" work/identity.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log run bash "$q/check.sh" against the reference with the
packet copied into the same relative location. Debug fails first.
The panic process ID varies. All execution is offline Rust and static analysis.

## Evidence

Change types: non-ui
Test results: 34 tests each in debug and release, both prior snapshot and callback streams and 7068 new comparisons per build. Standalone fixtures warn about unused helpers.
Proof of change: src/evm/src/precompiles.rs shares spot_identity across decoded and snapshot calls. src/evm/tests/spot_dense.rs checks bounds, a truncated singleton reverse value and a successful exclusion with inaccessible sibling and book.
Runtime logs: before.log preserves 7068 mismatches. offline.log records zero, input and source hashes, tools, FDEs, relocations and focused VA bytes. Catalogue check returned 2 for shared README.md.

## Observed path and comparison

The singleton pointer and index loads at 0x46aa6f7..0x46aa6fe
feed R15 at 0x46aac3c. An unsigned failure at 0x46aac4f leads
to 0x46aae1e (unmodeled, adapter None). Otherwise the first qword
at stride 32 enters 0x3c087b0 through 0x64e5a60. The reverse
singleton key compare at 0x3c087df precedes the pair value load
at 0x3c0881c. A miss gives 2. Missing pair or neither member gives
3. First match gives 0 even for duplicate members, second gives 1.
The caller uses the raw index for codes >=2. Otherwise it saturates
pair times ten plus side plus 100000000. Inequality at 0x46aacc3
reaches tag 0x195. See ../spot-read-0808 for formatter resolution.

vectors.py decodes these branches and immediates for three pair keys,
both sides, swapped and duplicate members, stale reverse entries and
full-width stored tokens. Only unequal identities with spot zero are
retained. oracle.rs exercises both interfaces without token zero's
payload or books. Validation includes the predecessor replay chain.

## Limits

Logical dense maps assume valid native indices. Successful paired pricing
still projects unrelated rows. Native probing, bounds panics, allocation,
cleanup and compiled identity remain open. No masks, registration or gate.
Next restrict membership and spot loads to the pricing path.
