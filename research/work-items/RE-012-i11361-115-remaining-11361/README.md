# RE-012 #11361 · Spot balance total at the first divergent token precision

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `3a2ab957b183a2955a8848616ff36a956d078d9c`. MIT. Static evidence
and a proposed one-line change to `src/hl-node/src/spot_state.rs` in
`spot.patch`. The replay checks the diff against the original file in memory.

## Observation

The [earlier spot check](../RE-012-i3929-spot-state-reply/check.py)
tests indices 0 through 24. [Staking](../RE-012-i11361-delegations/)
already established repeated multiplication for its own reader. The separate
spot response still parses a decimal string. For an ordinary materialized token
with weiDecimals 25 and total 500000000000000, that produces divisor bits
`45208b2a2c280291`. The referenced table word at VA 0x7cac30 ends in
`290`. The respective binary64 quotients end in `bdba` and `bdbc`,
on opposite sides of the ten-place rounding boundary.

[offline.log](offline.log) records linked ELF VAs, complete FDE body hashes,
selected instructions and original versus corrected results. No masks.
The text offset is VA minus 0x1000. The table and key offsets equal their VAs.
Both calls from request reader 0x2a3af70 reach 0x296a390. Through 0x2cfb930
they reach collector 0x2384360. Its first and subsequent row calls both read
slot 0x64e50a0, whose R_X86_64_RELATIVE record names 0x2f0e5a0
(catalogue `node115-fp-i3908-b17-assets-2f0e5a0`, already compared).
On the in-bounds path, the zero-extended byte at token stride 0x158
offset 0x49 indexes 0x7cab68 directly. The scalar load is broadcast for
DIVPD. The pair lands at +0x68 and +0x70. Writer 0x2f0e8c0 pairs those
offsets with literal total and hold respectively. Entry notional uses
a separate DIVSD and stays unchanged.

## Inference and test

The low lane represents total. The patch rounds once per multiplication
and preserves the shared divisor for hold. The Rust probe compares the
two expressions on eight unsigned inputs per precision against Python
binary64 division by the actual ELF words. The formatted comparison uses
the existing ten-place trimming rule for nonnegative values. Zero tests
the scalar conversion only. A row with both quantities zero can be omitted.
The log retains every formatted discrepancy and the bracketing cases at
25. A one-bit change and an adjacent table index must each change the
formatted witness. The raw probe stream is reproducible from spot.rs.

## Reproduce

From the unchanged base with this directory added, Python 3.12.14,
Capstone 5.0.7 and rustc 1.95.0 (59807616e), on Darwin arm64 here.

```sh
p=research/work-items/RE-012-i11361-115-remaining-11361
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$p/replay.py" | diff -u "$p/offline.log" -
```

Replay compiles only the standalone probe with `rustc +1.95.0 -O`
in temporary storage. The normal host linker succeeded with SDK discovery
warnings. An exploratory explicit Command Line Tools clang link failed
on the SDK's arm64e.x1 architecture. Linux x86-64 object emission also
succeeded with `rustc +1.95.0 -O --target x86_64-unknown-linux-gnu --emit=obj "$p/spot.rs" -o "$TMPDIR/spot-linux.o"`.

## Limits

The field values are inferred from static conversion and the existing decimal
writer model. No target execution, server build, runtime capture, complete
helper or relocation closure, compiled body comparison or gate claim.
Whether a synchronized token can have this precision remains open.
Next check the precision bounds of the materialized token loader.

At this baseline the deployment check in
`src/hl-node/src/spot_token_deployment.rs` rejects wei precision above 10.
The first precision witness here is 25, beyond that creation path.
The probe exercises a synthetic range. No checkpoint or imported state is
shown to reach it. The accompanying patch is a comparison input only.
