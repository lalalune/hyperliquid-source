# RE-001 #3906 · Which L1Map visitor consumes StakingLink?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis at 98d620e7ae plus [map-json](../RE-001-foundation-map-json/).
The foundation [owner evidence](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identifies both visitors by "duplicate key". The question is which values
they consume and how far the compiled source fits each path.

## Observations

ELF VAs, exclusive ends. The E8 at 0x2d5ba79 in 0x2d5b830 reaches
0x278b6a0..0x278b9c5. Its loop scales the index by 41 at 0x278b6f5
and 0x278b6f9, calls 0x1db9350, reads a key via 0x285f6c0 and calls
0x25d9d70 at 0x278b82f. The last function selects between a string
and an object. Its two name readers at 0x1e224b0 and 0x1df0040
use the three strings at 0x6432bd8. The signed offsets at 0x5f0014
resolve to four destinations. The fourth, 0x25d9ed3, propagates an error.

| Name | Arm | Field | Reader |
|---|---|---|---|
| Requested | 0x25d9e79 | staking_user | 0x1e00510 |
| TradingUser | 0x25d9f8a | staking_user | 0x1e04fa0 |
| StakingUser | 0x25d9e9b | trading_user | 0x1e08f90 |

The 693-byte enum reader and its five readers (377, 530 and three
times 1,826 bytes) match outside their object relocations, selected by
following the compiled symbols. This also checks the names against the
[MessagePack evidence](../RE-001-node115-foundation-rmp-hint-staking/).
No helper or repeated arm is counted here.

## Delayed-action control

The E8 at 0x2d89975 in 0x2d89740 reaches 0x2789770..0x2789b0b.
The sequence path 0x27898ec → 0x1e3d700, 0x1e3d7c2 → 0x2675fd0,
0x2676091 → 0x1f5ab90 establishes the value from the DelayedAction
name, six slots at 0x643b200 and stride 328. See the independent
[envelope layout](../RE-005-i3912-action-wire-ownership-delayed-envelope/).
The 195-byte tuple drops called at 0x27899fd and 0x2789a8e match
0x22f9b80 and 0x2774f80 respectively outside their fields. Both pass
the member at +16 to 0x2309b80. They remain controls.

The flat [RE-005 model](../RE-005-i3912-l1map-rmp-visitors-2/) produces
974 bytes. Giving selected enum payloads ownership of containers and
instantiating separate Action readers yields 850 bytes, versus 923 on
#115. The compiled visitor calls Vec::drop where #115 walks the rows
with stride 40 and calls the tuple destructor. Neither specialization
earns credit. Time, the action variants and the broadcaster are layout
models. The 226 tags, payload choices and parser do not establish wire
semantics or the action destructor body.

## Reproduce

Run from the repository root with cached dependencies, Python 3.12.3,
pyelftools 0.33, GNU binutils and rustc 1.95.0 on Linux x86-64. No
captured or compiled binary is run. The second compilation used a fresh
staged workspace and rebuilt both alt_state_decode packages with cached
dependencies. The commands below allow separate output roots.

```sh
d=research/work-items/RE-001-foundation-link-json
python3 -B "$d/stage.py" work/link16f
python3 -B "$d/stage.py" work/rebuild16src
python3 -B "$d/stage.py" work/link16d --flat
for pair in link16f:default16f rebuild16src:rebuild16out link16d:flat16; do
  CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "work/${pair%:*}/Cargo.toml" --target-dir "work/${pair#*:}"
done
python3 -B "$d/census.py" work/default16f work/rebuild16out work/flat16 >work/link16replay.log
cmp "$d/offline.log" work/link16replay.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x278b6a0 --stop-address=0x278b9c5 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x25d9d70 --stop-address=0x25da025 artifacts/node/115/hl-node
```

Append --write to census.py to regenerate census.json and bodies.bin.
Register with `python3 -B "$d/register.py"` and `make catalogue`.

## Comparison and limitations

One complete visitor, 752/805 bytes raw equal, 749/749 equal outside
14 four-byte PC32, PLT32 and GOTPCREL fields with addend -4. The
[log](offline.log) retains the offsets, object hashes, CFI, LSDA,
symbol names, resolved destinations, helper comparisons and negative
results. All 6,440 one-bit changes, a displaced call, a shifted start
and one-byte length changes fail the combined checks.

The User and StakingLink interpretation fits the observed key and value
readers. Link placement is unknown. The 456-byte constructor misses
0x2da34b0 by three bytes. The error helper at 0x1d75420 and the read.rs
location (597 vs 570) differ. CIE/personality, deeper helper unwinding,
vtable and whole-ELF identity remain open. No gate change.
Next isolate the Vec::drop import in 0x2789770 while holding the
tuple destructor constant.
