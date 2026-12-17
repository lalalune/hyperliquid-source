# RE-002 · Tokio runtime, notifications and I/O

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [verifier](rebuild.py) produces [6,659 raw matching bytes](linked-code.bin)
in 27 full FDEs. Twenty-one rows already had relocation-bearing sections
in the registry at #8266. Six are additions. The 130-byte generic drop at
0x5cfc750 was already exact and receives no new credit. Together with it
and 219 bytes of linker alignment, the [five separate runs](linked-text.bin)
cover 7,008 bytes. Each run is compared to its own interval without masks.

| First | Stop, exclusive | FDEs | Bytes | Padding |
| --- | --- | ---: | ---: | ---: |
| 0x5cfc2a0 | 0x5cfc310 | 1 | 112 | 15 |
| 0x5cfc6f0 | 0x5cfd6a0 | 16 | 4,016 | 119 |
| 0x5cfd8c0 | 0x5cfdd00 | 4 | 1,088 | 45 |
| 0x5cfe0f0 | 0x5cfe520 | 5 | 1,072 | 25 |
| 0x5cfe870 | 0x5cfeb40 | 2 | 720 | 15 |

## Source and independent placement

The [probe](probe/src/main.rs) retains the scheduler, signal, readiness and
task entry points of [MIT-licensed Tokio](TOKIO-LICENSE) 1.53.1. The
1.53.1 archive SHA-256 is
`202caea871b69668250d242070849eb495be178ed697a3e98aebce5bc81a0bed`.
The source and RELATIVE records agree on worker.rs 557:25 and 1356:49,
current_thread/mod.rs 916:36 and scheduled_io.rs 524:42. These positions
distinguish nearby source versions in the local cache. Some unlinked
sections also occur in other versions and packages. This evidence leaves
the historical Cargo graph and concrete types of shared templates open.

* CLIs read the signed ELF and compiled objects statically. The
  [comparison report](linked-comparison.json) retains the FDE addresses,
  source units, symbols, raw hashes, every field and negative hashes. The
  verifier checks old interval endpoints and body hashes before writing
  the existing IDs. Rust disambiguators are shortened only in print.
* Source section order and alignment determine candidate positions. The
  four RawWaker methods point back through the same 32-byte table.
  Compiler locations use crate paths, lines and columns, the observed
  vendor prefix and RELATIVE entries. Two repeated wake-list records
  immediately precede the park.rs locations and waker methods. A
  110-byte unique concatenation of source literals anchors unpark, and
  the preceding 60 bytes at the [codec](../RE-002-node115-tokio-codec-link/README.md)
  literal boundary anchor the Once error. The intervening 25 bytes are
  excluded from these literal checks.
* Repeated Tokio helper shapes are restricted to the local Tokio address
  band. The direct weak drop excludes GOT-addressed copies. The panic
  path is selected by separately linking its BorrowMutError display
  reference, formatter tag and panic GOT slot. The [dispatcher](../RE-002-node115-tracing-dispatch-link/README.md),
  [URL formatters](../RE-002-node115-url-text-link/README.md) and
  [allocator witness](../RE-002-node115-openssl-io-link/README.md)
  supply the remaining shared bindings.
* Two parking_lot helpers, RawMutex::lock_slow and
  Condvar::wait_until_internal, each occupy one intervening FDE between
  independently located same-order sections. Each has one GOT slot.
  Their placement is an inference. The report preserves their input and
  target hashes and lengths, including the 1,709 versus 1,693 byte mutex
  mismatch. Neither helper is credited here.
* A unique 80-byte CONTEXT initializer at offset 80 in .tdata supplies
  the TLS location. With the original segment dimensions, rust-lld
  relaxes the GOTTPOFF load from the source object. Moving the initializer
  eight bytes rejects the method. Shifting each of 200 ordinary fields by
  one byte also fails independently. Two incorrect io::Error tables fail
  the complete globals_init comparison. The prior exact drop has three
  additional shift controls. No target instruction operand supplies any
  input field.

## Open cases

Three uncredited probe sections remain inside the explored blocks.
At 0x5cfc310 the VecDeque witness resolves one of three grow_one GOT
aliases, while Defer uses another symbol. At 0x5cfd6a0 the current
parker and future links remain open. A 528-byte future-poll candidate
at 0x5ce95c0 was found only by omitting the listed relocation and TLS
relaxation positions for discovery. At 0x5cfe520 the push_front
specialization failed to select one of the assertion helpers. No other
functions between the runs or runtime behavior receive credit.

## Replay

Use the cached archives in [Cargo.lock](probe/Cargo.lock), Rust 1.95.0,
GNU as, the native tikv-jemalloc-sys build tools and pyelftools 0.33.
The [offline log](offline.log) includes a cold locked build and replay.
Neither executable was run. Execute from the repository root with #8266
or later proof inputs.

```sh
p=research/work-items/RE-002-node115-tokio-runtime-link
d="$(mktemp -d)"
export CARGO_TARGET_DIR="$d/target" CARGO_BUILD_JOBS=1
cache="${CARGO_HOME:-$HOME/.cargo}/registry/cache/index.crates.io-1949cf8c6b5b557f"
git show 548a6abdb8c0b6e1cdea1bd86c7c83e79198ed21:research/byte-windows.json > "$d/base.json"
bash "$p/compile.sh"
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

To regenerate the lock independently from the existing Wave 6 probe,
use the same local registry snapshot in a temporary copy.

```sh
cp -r "$p/probe" "$d/relock"
cp research/work-items/RE-002-node115-rust-vendor-wave6-census/w6_tokio_1531_deep/Cargo.lock "$d/relock/Cargo.lock"
cargo +1.95.0 tree --offline --manifest-path "$d/relock/Cargo.toml"
cmp "$d/relock/Cargo.lock" "$p/probe/Cargo.lock"
```
