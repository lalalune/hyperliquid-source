# RE-001 #3929 · Staking JSON validator sets

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF virtual addresses, exclusive ends. Base ac8cc8bcb8 plus the
[seven-component inventory](../RE-001-node115-seven-component-closure/README.md).
Which open functions read the allowed validator set from Staking?

## Evidence

| Staking caller | Call PCs | Set FDE | Raw | Equal outside fields |
|---|---|---|---:|---:|
| 0x1ea22a0 | 0x1ea278a, 0x1ea3c2a | 0x1e28ea0..0x1e2935c | 1110/1212 | 1104/1104 |
| 0x408c260 | 0x408c7ba, 0x408dc63 | 0x3fca6f0..0x3fcabdc | 1151/1260 | 1148/1148 |

The inventory finds one referrer per set function. Each parent also
calls its EpochState reader twice, in between these two calls in address
order. Both compiled parents have the same four symbol edges in this
order. Neither parent matches as a whole. The two parent bodies contain
3153600000 twice each and both EpochState readers contain 0xf6401a twice,
consistent with the [MessagePack defaults](../RE-001-node115-epoch-state-time/README.md).
See [census.json](census.json) for E8 bytes, offsets, comparison results,
field destinations, hashes, relative unwind PCs and both sets of misses.

Each set reader passes 32 to memcmp through GOT slot 0x64dfb50.
The Expected tables at 0x6422b80 and 0x647e838 have null drop, zero
size and alignment one. Their first methods at 0x26a13f0 and 0x38db620
load the ten bytes “a sequence” at 0x5f3f65 and 0x7a03c9. Panic Locations
name serde_json/src/read.rs line 570 column 9 and de.rs line 1750
column 17. The two distinct lengths correspond to different error drops.
The short build calls ErrorCode drop and the long one calls the inner
std::io::Error representation drop. The Rust type names are inferred.

## Implementation and comparison

The [locked state probe](../RE-008-alt-state-type-decoders/harness/state)
already models Validator as Hash32 and uses a hundred-year default. Add
the Unix epoch fallback to EpochState.start_time in the temporary copy.
These are two different serde_json StrRead deserialize_seq specializations
of the BTreeSet visitor in the two builds, both using Validator. The
io-drop-value feature adds error users to probe inlining. ThinLTO import
limit 70 is an experimental setting. No production build graph is claimed.

Each of the two post-ThinLTO STT_FUNC bodies reproduces in a second
build. Only object PC32, PLT32 and GOTPCREL fields of four bytes are
masked, 27 and 28 respectively. The [pool](bodies.bin) contains both
unlinked bodies. GNU readelf interpreted CIE and CFA programs agree with
the captured FDEs. The replay checks relocated data, target classes,
Location coordinates, method and string, shifted calls, interior
addresses and one bit flip in each of the 2252 unmasked bytes. The CValidator controls are only
1188 and 1229 bytes. Complete Staking lengths are 8411 versus 8548
and 8691 versus 8764. EpochState at 0x1f31850 and 0x40daed0 rebuilds
at 3495 versus 3820 and 3366 versus 3919. No alignment credit for
these four mismatches.

## Direct callees

[helpers.json](helpers.json) resolves compiler section and symbol
references in all post-ThinLTO objects for each build. There are 20
internal function references in the low reader and 21 in the high
reader. Each has 14 distinct FDE destinations. The two lists share
0x1680cab, 0x1681da0, 0x1681e40 and 0x635de30. This gives 24 internal
destinations overall, of which 19 match outside the recorded fields.
This is a one-hop comparison. No additional registrations follow from it.

* Both 849-byte BTreeMap drops (0x246fa80 and 0x392ffe0) differ at 14
  unmasked bytes. At +0x43 and +0x1f4 the node has 48 89 df b8 00 00 00 00,
  moving rbx to rdi before clearing eax with mov. The compiler emits
  the same two instructions in reverse order. These are mismatches.
* The StrRead peek_error functions at 0x1d75420 and 0x3ef1a90 have 102
  bytes against 207 in the probes. The allocator at 0x635de30 is outside
  the scanned objects.
* readelf identifies the memcmp GLOB_DAT slot and the _Unwind_Resume
  JUMP_SLOT at 0x64ee178. The latter is reached by ff 25 at 0x63f0a50.
  Neither external destination adds a node FDE.

## Seven component inventory

[Inventory](inventory.tsv) and [counts](frontier.json) use the generated
catalogue at bdff2bb1966fdfc520f3a32ed22fa8d27dd4b1ef plus the six
deployer, AgentTracker and Staking registrations from this lane and the
two dependencies here. The [previous proposals](../RE-001-node115-staking-epoch-default/inventory.tsv)
supply the initial owners. Every added first-party member requires a
complete FDE in the catalogue. Two EVM candidates at 0x268d460 and
0x38a1870 now have vendored-crates registrations and leave the set.
Unwind extents, raw-copy groups, referrers and reachability are recomputed
against this ELF. Earlier caller, string, Location and vtable evidence
joins by start VA in [members](../RE-001-node115-seven-component-closure/members.tsv)
and [operands](../RE-001-node115-seven-component-closure/xrefs.tsv).

| Component | Proposed | Raw | Relocation only | Unregistered | Other open reachable |
| --- | ---: | ---: | ---: | ---: | ---: |
| bridge | 348 | 144 | 191 | 13 | 62 |
| evm | 579 | 168 | 333 | 78 | 526 |
| staking | 756 | 345 | 382 | 29 | 85 |
| dex-registry | 616 | 180 | 426 | 10 | 339 |
| l1-shared | 607 | 49 | 509 | 49 | 954 |
| info-api | 530 | 99 | 421 | 10 | 131 |
| evm-rpc | 164 | 10 | 135 | 19 | 303 |
| Distinct union | 3600 | 995 | 2397 | 208 | 2164 |

These are provisional counts. Each address appears once. raw_group gives
the lowest VA with identical bytes when a peer exists. A second physical
instance remains a separate obligation even when the same source explains
both. The status column counts registrations. The probe column separately
records the two DEX forwarding siblings and other deployer readers, the
AgentTracker and EpochState chain probes and the four JSON extent misses.
Among 208 unregistered members, five have qualified alternate
comparisons (0x31cf310, 0x4963c70, 0x449fd20, 0x549e040 and 0x4a92560),
four have length misses and 199 have no result in this probe selection.
A dash means outside this probe selection. Shared-source and placement
limitations of existing registrations carry through.

The last column starts from the proposed members of that component,
follows the original graph through unregistered functions and relocated
data and stops at registered functions outside the seed set. This differs
from the original walk starting at all suggestive anchors. The column
excludes every proposal, including those of other components. There are
221 open destinations shared by multiple walks. The paths column records
a shortest path up to the predecessor for each walk, with f for function
and d for data object followed by a hex VA. The sample column gives up
to three referrers. Only staking loses reachable open functions when
the two new dependencies are registered, going from 87 to 85. A path
supports investigation but cannot settle ownership by itself.

## Reproduce

From repository root, Linux x86-64, rustc 1.95.0, Python 3.12,
pyelftools 0.33, Capstone 5.0.7 and GNU binutils 2.42 with Git history. Use fresh output directories.
No linking or captured execution. The build runs offline.

~~~sh
p=research/work-items/RE-001-node115-staking-validator-set-json
for suffix in '' b; do
    bash "$p/build.sh" "low70$suffix" json
    bash "$p/build.sh" "high70$suffix" json,io-drop-value
done
python3 -B "$p/replay.py"
python3 -B "$p/helpers.py"
python3 -B "$p/frontier.py"
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
readelf -Wr artifacts/node/115/hl-node | grep 64dfb50
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

Each script regenerates its records with --write. frontier.py can reuse the local seven/scan.jsonl with --cache after a fresh scan. Registration uses the same
census.py command with --register followed by make catalogue.

## Results and limitations

Both are vendored-crates dependency functions allocated to staking.
The original broad seed walk also reached the low reader from info-api. Their two distinct FDEs
resolve two previously unregistered callees outside the first-party
proposal and add zero to the staking denominator. No gate request.
Function-start checks and symbol edges do not establish recursive
helper identity, complete data placement, raw exception tables,
unresolved indirect calls or runtime behavior. Next isolate the import decisions behind the two peek_error length gaps and test their effect on the four unmatched JSON parents.
