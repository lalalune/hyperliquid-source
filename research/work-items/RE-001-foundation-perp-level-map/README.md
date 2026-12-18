# RE-001 #3906 · Perpetual book level maps

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 7cc35235ab. Can a JSON map with a signed level key be
distinguished from the spot map with the same instruction shape?
Static ELF VAs throughout. Ends are exclusive.

## Observations

| Input | Caller / call | FDE | Raw | Outside fields |
|---|---|---|---:|---:|
| JSON | 0x2d73e10 / 0x2d74045 | 0x27a9d00–0x27a9fc1 | 632/705 | 629/629 |
| MessagePack control | 0x1bd1310 / 0x1bd1445 | 0x279c010–0x279c539 | 1,242/1,321 | 1,241/1,241 |

The [checker](census.py) reuses the [level chain checks](../RE-001-node115-spot-levels-27ccc70/levels.py)
through PerpDex and the references to `levels` at 0x1e54284 and
0x19fa975. The JSON caller also dispatches to the array form at
0x27cf300. The map calls 0x1dbe400 at 0x27a9dae for the key and
0x1dbb2f0 at 0x27a9dcd for the value, then 0x2da8aa0 at
0x27a9ee4. The builder compares keys 136 bytes apart. The
MessagePack map uses the signed nonzero visitor through 0x64e2578
and calls the same builder at 0x279c385.

## Model and controls

Two clean builds of the existing [perpetual Rust probe](../RE-001-node115-perp-levels-27dd7b0/src/lib.rs)
instantiate SmallMap with NonZeroI64 and Level<PerpMarket>. The
model and the caller chains support this interpretation. The
original type names and full level representation remain inferred.

[Raw results](offline.log) include both callers, object hashes,
FDE instructions, LSDA bytes and each four-byte relocation field.
The JSON control at 0x27c29e0 (called at 0x2d6fab5) and the
MessagePack control at 0x27ccc70 (called at 0x1b5ca55) pass the same
masks. Each spot path changes the value reader, growth slot, builder
and vector drop. Both growth slots point to 0x43bcc20. The slot
alone cannot identify the market. The masked comparisons admit
individual redirected fields. The destination checks reject them,
both one-byte size changes, a one-byte shift and all 16,208 single-bit
flips across the two bodies.

The compiled MessagePack hash repeats the registered spot body at
0x27ccc70. Only 0x27a9d00 is registered here. No helper credit or
gate change.

## Helper boundaries

Both FDE instruction streams and both 68-byte LSDAs agree. The
183-byte JSON value reader, builder, growth helper, vector drop,
row drop at 0x2778250 and signed MessagePack key reader agree
outside fields. The JSON key reader is 175 compiled vs 184 target
bytes, and the MessagePack value reader is 9,302 vs 7,014. The
same row drop object used for 0x2778250 differs at 111 non-field
bytes from the loop cleanup at 0x22ffc20. These are open
differences. The signed JSON key is a model inference. No recursive
helper, allocator, personality, full vtable or final link closure.

## Reproduction

From the repository root on Linux x86-64 with the cached locked
dependencies, GNU binutils, Python 3.12 and pyelftools 0.33. Use fresh
build directories. Neither the captured node nor the probe is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-perp-level-map
p=research/work-items/RE-001-node115-perp-levels-27dd7b0
for out in work/levelperp27 work/levelperp27b; do
  RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_TARGET_DIR="$PWD/$out" \
    taskset -c 0-4 cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --release --locked --offline \
    --target x86_64-unknown-linux-gnu -j 5
done
python3 -B "$d/census.py" work/levelperp27 work/levelperp27b >work/level-replay27.log
cmp "$d/offline.log" work/level-replay27.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on census.py for census.json and bodies.bin. Register
with `python3 -B "$d/register.py"` and regenerate with `make catalogue`.
