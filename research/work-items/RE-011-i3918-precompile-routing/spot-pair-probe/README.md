# RE-011 #3918 indexed pair resolution through 0x0808

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference c315f41a413a05380c2fb11a90811b777a07636e.
Independent implementation in src/evm/src/precompiles.rs and a second
identity lookup control in src/evm/tests/spot_dense.rs.

## Reproduce

From the repository root at this packet commit with the logged versions
and the locked offline EVM dependencies

```sh
q=research/work-items/RE-011-i3918-precompile-routing/spot-pair-probe
bash "$q/replay.sh" >work/pair.log && diff -u "$q/offline.log" work/pair.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

Copy the packet into the same directory at the reference and redirect
stdout of bash "$q/check.sh" to reproduce before.log. The first build
fails the comparison assertion. No node or visor execution.

## Evidence

Change types: non-ui
Test results: 38 EVM tests per debug and release build. Each also passed 8192 joint index comparisons and the 7168 reverse controls.
Proof of change: 5120 joint mismatches on the reference and zero after replacing the eager pair map with selected lookups. See before.log and offline.log.
Runtime logs: offline.log records target digest, source hashes, raw VA bytes, FDE ranges, versions, synthetic stream digest and per-case mismatch counts.

## Observations

At 0x3c116c9 the pair map starts at state+0xe8, 0x90 past the
reverse map. The caller supplies the qwords at +0x120 and +0x128
and the reverse value to 0x47172c0. Its result reaches 0x3ed2280.
The full probe [0x3ed2280,0x3ed2374) uses the same 16-lane tag,
empty test, descending index storage and triangular steps as the
reverse probe. At 0x3ed22f9 the selected index times five shifted
by five gives stride 160. The compared key is at row+0x98.

The advanced state in 0x46aa570 places the same map at +0xd8.
0x46aa672 gates admission and 0x46aa6a7 repeats the lookup before
selecting +0x18 or +0x38. The adapter coalesces these two reads of an
immutable image. It independently queries the stored identity pair
(0x3c0887f), pricing pair (0x3c4aad5) and conversion pair (0x3c06a6d).
A missing conversion pair reaches 0x3c06ad4 and allows local pricing.
An out-of-range candidate branches to 0x3ed2354 instead.

## Interpretation and limits

The oracle installs both indices for 256 seed pairs derived by the
sibling reverse packet. Cases in order are hit, changed tag, collision
then wrapped hit, bad index before hit, overstated count, two groups
of deleted lanes, peer pair miss and corrupt peer pair candidate.
Each runs direct and encoded requests against decoded and context books.
Cases six and seven change token two's reverse value to nine while
keeping a usable dense pair nine. Local 50 versus paired 27 follows
the established ../spot-paired-price arithmetic. Corruption controls
are synthetic. They test which bytes matter, not native table creation.

Missing bytes or a bounds trap project to None. An absent index with
both control pointer and mask zero retains dense fixture semantics.
Full panic behavior, native allocation, mutation and compiled identity
remain open. No masks, new registrations or acceptance gate requested.
The existing dependency probe window does not establish caller identity.
Next trace failure precedence in the two calls from 0x3c4ab2c and
0x3c4ab46 through the first conversion failure.
