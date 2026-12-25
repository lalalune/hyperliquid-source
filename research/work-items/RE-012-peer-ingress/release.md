# RE-012-peer-ingress · Release metadata and checkpoint freshness

Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component hl-node. Base `a4eccae2659b97934d807572c021f355b643fef2`.

## Question

How can a read-only client of the #115 protocol check the fork of
the live network without trusting a peer's version? When must a
restored checkpoint consult the roots before starting a stream?

## Observations

[Raw excerpts](release-target.txt) include the original instructions,
FDE rows, relative relocations, relevant strings and the first signed
jump-table entries. GNU objdump 2.47.20260726 with `-d -Mintel` and
GNU readelf with `-Wr` and `--debug-dump=frames`. No masks or match claim.

* In [#115 release selection](../RE-012-i3912-release-records/README.md),
  kind 0 takes the branch at `0x15a20cd`. The label at `0x468a6a`
  comes through `0x63ffa68`. The path formatter at `0x440e47` joins
  directory, index and label with two slashes. The call at `0x15a2166`
  is the [signed indexed reader](../RE-012-i3912-signed-indexed-download/README.md).
  The active suffix at `0x433785` and chain base table at `0x63ff610`
  agree with the [signer policy download](startup.md).
* #115 takes the directory as an argument. For this missing input only,
  I traced the captured visor, SHA-256
  `89338207c793d80ac2fba75bb0d36c659e2cabc87a94e61a57ba532b8d212e31`.
  The active request at `0x5e5901` goes via `0x7e76d8` to `0x5b4c40`.
  The chain byte selects a pointer at `0x7d57f8` and length at `0x6eda0`.
  The formatted slice goes to `0x3c6a30` at `0x5b4cc7`. The metadata
  request uses another table with identical targets at `0x7d82d0`.
  Kind zero is written at `0x5e5b6d`. The pointer and length at stack
  +0xb8 and +0xc0 reach RCX and R8 before `0x5e5c49`. Slot `0x7e6560`
  selects `0x415620`, with kind zero reaching `0x41564d`. The three-part
  format and filename agree with #115. The two public directory names
  are `Testnet` and `Mainnet`. The Mainnet/115/node_metadata.json response
  equals the pinned document by SHA-256. No captured process ran.
* #115 [startup equality](../RE-012-i3927-hardfork-version-check/README.md)
  compares the version at `0x595b108`. A signed document's index is
  separate from its hardfork version. The production network can
  advance independently of the implementation target.
* The [local status round](../RE-012-node115-local-status-round/README.md)
  selects roots after 540 seconds for an unfrozen checkpoint. A single
  address allows one valid status. Otherwise two distinct successful
  addresses are required. The rejection at `0x2add488` includes a
  lag of exactly 20,000. The checks through `0x2add4ef` also compare
  remote fork height and the version and round pair. The comparison
  driver compiled at optimization levels 0 and 3 against the same
  application runtime archive agreed on all 1,466 projected outcomes.
  This covers the existing decision logic, excluding transport.

## Inferred wiring

The changed paths and modules are marked `INFERRED #115 RE-012-peer-ingress`.
The [operator commands](../../../src/hl-node/README.md) are explicit
extensions. No dependency, runtime reader, reconstructed engine, signing
algorithm, matched window or gate changed.

* For status, watch and startup, `--gossip-release active` uses fixed HTTPS
  servers, a 64-byte announcement limit and a 64 KiB metadata limit.
  Only an explicitly enabled public run downloads. The active index is a
  locator. Both signature lists, chain, content kind and index must pass.
  Neither the announcement nor a valid signature proves freshness.
  A numeric pin uses the local document. A watcher holds its selection
  until restart. A peer advertising another version does not supply a
  replacement. Status remains unverified.
* A pinned startup checks the version before EVM pages and saves the exact
  original signed document in the staged directory. Read-only batch
  verification always reauthenticates it, defaulting to index 115.
  A different explicit index requires a pinned paired root for a file,
  or the authenticated directory proof. A receipt cannot select an index.
  The executable cannot use the option with writable sync. In particular
  these checks do not authorize execution of another release.
* Signed engine startup checks the latest verified client time. If no
  client exists at the fork boundary, require the status round. Named
  verification uses the decoded Context time. Both use the existing
  calendar validator and local status plan. The unsigned loopback engine
  fixture path remains local. The adapters refuse checkpoints at or past
  a scheduled freeze. They cannot yet perform the native rollover here.
  The time and freeze rules apply even in a dry run, which makes no RPC.
* The first read-only engine inspection precedes status, writer lock and
  reinspection. An insufficient reply set gets one more round in bounded
  mode and native retries in follow mode. Neither path uses peer status
  to update local state. A fresh status permits only the next check.

## Reproduction and limits

Use the isolated Cargo and Linux environment from [integrated.md](integrated.md).
Use the same application and Python commands listed there. Add
`--test local_status_round --test connections_and_local_state` to the
runtime invocation. Run the Linux tests in the guest, first with user-mode
networking for public status, then without a NIC for block tests.

```sh
p=research/work-items/RE-012-node115-local-status-round
dep="$CARGO_TARGET_DIR/debug/deps"
for n in 0 3; do
  rustc +1.95.0 --edition 2024 -C opt-level=$n "$p/compare.rs" \
    --extern node_runtime="$(echo "$dep"/libnode_runtime-a6e*.rlib)" \
    -L dependency="$dep" -o "$TMPDIR/compare$n"
done
python3 -B "$p/verify.py" "$TMPDIR/compare0" "$TMPDIR/compare3"
```

Select the application archive if its disambiguator changes. The
[checks](release-checks.log) include 179 application, 37 runtime and
16 Python tests. [Linux](release-linux.log) includes all 31 checks.
Logs remove compilation prefixes, substitute paths and root addresses,
normalize terminal returns and ephemeral ports and elide repeated
synthetic freeze warnings. No full repository pass is claimed.

[Live observations](release-live.log) on Testnet used public metadata
only. Index 115 returned 403. Active index 1340 verified for hardfork
1634. The policy independently verified index 16 with 92 signers.
For the stale negative control, a temporary driver used the named
fixture setup in tests/verify_gossip.rs with Testnet owner selection,
chain Testnet, version 1634, synthetic height 11 and round 50. It wrote
the ordinary synthetic sidecar and used the locally reconstructed root
as the comparison input. The source-built verifier admitted those files
offline and rejected them as too old after the public status round on
both platforms. Public traffic for this control was limited to request
tag 2. Neither the test state nor its root has network provenance.

On a separate live bootstrap with both callback listeners and both
signed documents, the two outbound TCP connections succeeded. Both
state greetings ended early. No return check or snapshot arrived.
There is no public block delivery, network-root agreement, current
fork execution, full node equivalence or binary identity claim.
