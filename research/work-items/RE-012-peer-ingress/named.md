# RE-012-peer-ingress · Native checkpoint verification and the NV peer search

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Question for node-runtime, transport, ABCI and hl-node — can a non-validator
use a named checkpoint for the first proof-terminated batch, and what
happens when the initial root does not accept the live greeting?

## Inputs and source

The [earlier observer](README.md) had no trusted state. The [writer](sync.md)
can advance a trusted local engine copy but cannot restore a native Exchange.
This work keeps the writer separate. The new integration is marked
`INFERRED #115 RE-012-peer-ingress` by module or at the changed paths.
The [operator commands](../../../src/hl-node/README.md) require no keys.

* Integrated the named reader from `af19c04e71b17c127221ebd05f58c00ccb290941`.
  The old catalogue was stale and two inherited live checks failed.
  Used the generated catalogue and the direct upstream corrections
  `0091cc5019` and `d1d6af7308` after checking the referenced bytes.
* `6ae2551ea8b2b45f2f3d18705d2dad9cd07f36fd` adds the native reader and
  `52b010e238965b421e0a6bdd0670e820b240d7d3` restores the runtime lock.
  The locked Linux builds failed because the disabled-state codec already
  depended on zmij. Cargo metadata with offline resolution added that
  edge to the two locks. No package version changed. Five i3929 manifests
  track the current main.rs and one tracks the executable lockfile.
* `a878a6883c8aa42c3b232544bdf356800c15405f` connects peer discovery.
* Imported twelve #11359 projection and RocksDB commits onto this branch,
  ending at `fc3b52d53d97c72399cc2e8f59a8e67d9426eb41`. All imported
  paths were compared to upstream `3e6d83b58e` with an empty diff.
  The imported RocksDB accessors changed the live owned.rs digest in
  the core hub packet. Final verification caught that mismatch. Took
  only the corresponding row from `d563d35c27` after checking the old
  and new sources. No fresh core hub object comparison is claimed.
  `f4a1488424c3dc4238a9b8380024f098b8cc20ff` connects root inspection
  and optional comparison to the CLI. No compact or named codec was
  changed to accommodate our fixtures.

## Binary observations

[Selected instructions](named-target.txt) are from linked virtual addresses
in the pinned ELF, with GNU objdump and FDE bounds. No bytes were normalized.
The selection covers these calls and loads only. Referenced packets retain
their own interpreter, provider, unsupported layout and comparison limits.

* [NV initialization](../RE-012-node115-gossip-execution-startup/) reads
  the fork words at 0x2cbfd2a and 0x2cbfd2e. 0x2cbff63 walks the two
  histories. 0x2cbff8b and 0x2cbffa5 merge them separately. The
  [stake projector](../RE-012-node115-gossip-stake-projection/) reads
  the first word of each weight and the separate member set. It resolves
  raw keys after selection, including signer remapping at 0x42254aa.
  The [c_staking writer](../RE-009-node115-abci-stake-checkpoint/)
  takes the profile map from +0xd0 at 0x56753ce. The threshold check uses
  the nested lookup indexed twice by the raw key.
* [Named frames](../RE-009-node115-abci-named-checkpoint/) cover both
  36,144 and 15,570 byte samples. Their successful read and write
  do not include the three 2,064-byte EVM records needed at restore.
  The [cache](../RE-009-node115-checkpoint-hash-cache/) calls the
  JSON parser at 0x422e97a. A well-formed but stale triple can be used.
  The [slot join](../RE-009-node115-checkpoint-to-root-slots/) identifies
  59 top-level inputs, including the 16 Locus inputs grouped at slot 0.
  No implicit empty EVM input is supplied.
* [NV candidate selection](../RE-012-node115-gossip-outbound-candidates/)
  calls the live connector at 0x5a856d1. 0x5a859be gates the Peers
  request at 0x5a85a2c. 0x5a866e9 selects entries with the flag set and
  0x5a8671f appends them to the remaining queue. Failed attempts wait
  five seconds. The flag establishes no identity.

## Integration decisions and checks

* `loopback_sync/ingress/named.rs` uses the strict, fully consumed named
  decoder and the signed metadata path shared with checkpoint sync.
  It projects each retained row with the profile signers, diagonal
  delegation amount, self-delegation requirement, per-row maximum,
  effective weight (interpreted as `e`) and `hv` set. It never substitutes
  current for historical stake or jail rows. Future history, a missing
  eligible signer profile and an unavailable proposer schedule stop
  local admission. An explicit trusted tip digest is required beyond
  the initial fork boundary. Fork selection never comes from a status.
* `abci_state_file.rs` inspects the position and, when paired with
  `lt_hashes.json`, can compute the pre-execution root. The CLI still
  refuses to infer reachability. An optional `--checkpoint-root` checks
  the same file bytes as the verifier and requires a complete projection
  and a matching independent local pin before dialing. This is a
  read-only policy. The native cache refresh and database rebuild do
  not run in this path. Without a pin the operator must trust the
  checkpoint directly. A matching input root cannot attest to the
  result of applying the next block.
* `observe/sync.rs` uses the existing NV verifier and same-peer gap
  recovery. The native path ends after one complete batch because the
  next batch can depend on unmodeled execution updates. It never writes
  the checkpoint, advances an engine, or changes quorum. The local
  engine follower retains its existing persistence checks.
* `observe/discovery.rs` enables the candidate search only for an explicit
  stream opt-in and a permitting config. The additional one-hop limit,
  four distinct candidates per process, destination filter and refusal to
  query a rate-limited peer are local constraints. A referred public
  address cannot point to a private or special-use range. Local fixtures
  stay on loopback. Neither status polling nor dry runs follow referrals.

## Evidence and limits

[Offline logs](named-checks.log) include exact commands, selected outputs,
input hashes and negative results. [Network logs](named-live.log) include
the source-built ELF hashes, UTC timestamps and peer aliases. Docker
used the pinned Rust image on linux/amd64 under emulation, read-only
source mounts and disabled networking for builds and tests. The online
observer used UID 10000, a read-only filesystem, no capabilities, no
published ports and no credentials. No captured binary executed.

* Both canonical files round-tripped. The alternate sample preserves
  0x7ff0000000000001 for max_order_distance_from_anchor. The existing
  finite-scalar root projector rejects that input. The test preserves
  this distinction. The populated sample with the synthetic external
  records from the named reader harness reduced all 59 and 16 inputs.
  The resulting digest is a reconstruction output, without a separate
  network root oracle.
* With synthetic Mainnet signer profiles and fork 109, a local peer sent
  round 52 first. The client recovered round 51 through the 4002 request,
  checked the proof and returned a verified batch. Round 53 required
  the correct predecessor. A modified signature, signer table, pinned
  digest, each of the three EVM hashes and a staking field were rejected.
  The mismatched-root launch left the local listener without a connection.
  The restored signer fixture is synthetic. Only release metadata is
  authentic. The test pins a locally computed root as a consistency control.
* A Local root refused admission and returned a mixed Peers list.
  After duplicate handling and filtering, only one eligible new address
  remained. The second connection delivered a decoded split transaction.
  A rate-limit reply made no Peers request. On public Testnet one root
  returned seven records and four referrals entered the queue. All six
  outbound TCP connections succeeded but no live greeting completed.
  Increasing status reports are observations only. The earlier peer-only
  ClientBlocks refusal remains in [the first run](live.log).
* The initial full repository test run stopped with unrelated ABCI
  failures. On the integrated tree the seven targeted controls retained
  two failures, the EVM writer registration harness rejecting nested
  shards and 1,014,936 versus 1,014,930 ABCI non-relocation bytes.
  No unrelated evidence or assertions were changed to hide these results.

Public block delivery, trusted current Testnet metadata and checkpoint,
native execution and post-block root agreement remain open. The signed
#115 document authenticates Mainnet fork 109 and does not authenticate
the Testnet fork reported by the peers. The work confers no byte-window,
helper, relocation, vtable, component, or whole-binary acceptance credit.
