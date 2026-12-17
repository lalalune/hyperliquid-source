# RE-012 | Which source gives the listener delay polls their landing pads?

Transport, Foundation and node runtime, [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906).
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are VAs in that ELF. No captured or rebuilt program was run.

## Result

The [listen-bind packet](../RE-012-node115-listen-bind/README.md) left three
delay polls as unequal extents. One source change closes all three. Every byte
now matches after placement, without a residual mask.

| Poll | Node bytes | Before | Now | Equal unlinked | Equal placed | Fields |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 0x2a90a50, inlined | 955 | 953 | 955 | 853 | 955 | 27/27 |
| 0x2c7f360, inlined | 955 | 953 | 955 | 853 | 955 | 27/27 |
| 0x5a2f760, separate | 784 | 772 | 784 | 719 | 784 | 21/21 |

## Observation

The former bodies agreed with the node up to the unwind tails. The LSDA call
sites explain the rest. At 0x5a2f760 the conversion panic (+0x2b1) enters the
landing pad at +0x2e4 and the Sleep constructor (+0x184) the one at +0x2e2.
The old source sent both to one pad at +0x2f5. The inlined copies show the same
split at +0x37e and +0x37c.

Source positions narrow the form. The call Location 0x64b81a8 is
`base/src/lu.rs` 75:5 and the body Location 0x64b81c0 is 74:57, so the Sleep
call is the first statement of the body. The [forms](variants/timer.rs) were
compiled together with the same profile:

| Inner body | Bytes |
| --- | ---: |
| `sleep(from_secs_f64(s))` with `s: f64` | 772 |
| Duration bound to a local first | 772 |
| Sleep bound to a local first | 711 |
| Generic argument converted by a separate function | 365 |
| **`sleep(from_secs_f64(s.into()))` with `s: impl Into<f64>`** | **784, equal outside fields** |

[listener.rs](../../../src/net-utils/src/tcp/listener.rs) now takes the generic
argument. Callers, behavior and the other matched bodies are unchanged. The
[earlier dependents](../RE-012-node115-listen-bind/dependents.py) still agree,
except for the accept poll at 0x2afae20 and 0x2cc02d0. It was and remains an
unequal extent.

## Placement

[placement.py](placement.py) predicts every field before it reads a measured
byte. The three measured windows are excluded from its inputs.

* Dispatch tables are located by the relative cells the object would produce
  at the function address. Each occurs once in .rodata.
* Calls through the GOT use the only .got slot of a registered raw-equal
  destination body. The two Arc releases also compare the rebuilt callee.
* Direct cleanup calls use the nearest registered timer, Sleep and delay drop.
* Ten copies of each `lu.rs` Location exist. The one selected lies among the
  .data.rel.ro function pointers whose median is closest to the caller. The
  library Location is the last copy before it, as in the object.
* The two-byte format literal is the only address which registered raw-equal
  callers of `panic_fmt` load with that content.

## Limits

The evidence fixes a conversion with its own unwind edge inside the body. It
does not name the original function, trait or type parameter. The rebuilt
Location records hold this repository's path and lines, not `base/src/lu.rs`.
Their contents are not credited here. The bind polls at 0x2a64130 and 0x2b905a0
are still unequal extents. No component gate changes.

## Offline reproduction

Uses the probes, lockfile and profile of the listen-bind packet with Rust 1.95.0.

```bash
set -eu
p=research/work-items/RE-012-node115-listen-bind
for dir in work/listen-a work/listen-b; do
  for bin in listen-bind timer; do
    CARGO_TARGET_DIR="$dir" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc --release \
      --locked --offline --manifest-path "$p/Cargo.toml" --bin "$bin" -- -Ccodegen-units=8
  done
  python3 -B "$p-delay/rebuild.py" "$dir"
done
python3 -B "$p-delay/placement.py"
python3 -B -m unittest discover -s tests -p test_node115_listen_bind_delay.py
(cd "$p-delay" && sha256sum -c MANIFEST.sha256)
```

The [tests](../../../tests/test_node115_listen_bind_delay.py) shift each of the
75 operands, flip a bit in each of the 2,394 other bytes and exchange the 24
unit-specific predictions between the two inlined copies. All are rejected.
