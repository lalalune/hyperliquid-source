# RE-001 #3906 · Why does the UniqueKeyState reader construct an iterator?

Foundation allocation, serde_json and rust-core dependencies. Linux x86-64
hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference e63905d80d plus the adjacent [ValueState comparison](../RE-001-foundation-value-json/).
Static only. No captured code or compiled probe runs.

## Observations

The [name census](../RE-001-node115-decoder-type-names/functions.tsv) gives
UniqueKeyState. These are ELF VAs with exclusive ends. Subtract 0x1000
for file offsets in .text. Both .eh_frame and its header give these extents.

| FDE | Raw equal | Outside fields | Fields | LSDA bytes |
|---|---:|---:|---:|---:|
| 0x1f38bd0..0x1f39a2b | 3318/3675 | 3299/3299 | 94 | 248 |
| 0x1da58e0..0x1da59f4 | 246/276 | 240/240 | 9 | 40 |
| 0x1da9030..0x1da9086 | 68/86 | 66/66 | 5 | 12 |

Two calls at 0x1dbd281 and 0x1dc965f reach the reader. The qst and vts
field strings are at 0x5d5317 and 0x5d531a. The dispatch table at
0x5d1850 has four arms. Both reading paths call 0x289be20 and 0x2d97000.
At 0x1f3930c negating the capacity branches on signed overflow to
0x1f3910c. This path tests the root and sets up both ends of the range
before the call at 0x1f391db to 0x247fd40. Otherwise the second sentinel
0x8000000000000001 skips cleanup. The deque path calls 0x24fd190 and
multiplies capacity by 304 at 0x1f39333.

The reader calls the state drop at 0x1f39414 and the Result drop at
0x1f39921, 0x1f39936, 0x1f39992 and 0x1f399a7. The Result drop tail
jumps to the state drop at 0x1da9066. All six object references name the
corresponding emitted symbols. The state drop shares 0x247fd40 with the
reader. See [census.json](census.json) for every offset and destination.

## Implementation and comparison

[stage.py](stage.py) instantiates a tracker in the locked JSON probe.
The assumed 240-byte VoteGlobalAction and two maps totaling 64 bytes
explain the 304-byte stride. The model uses Validator, Address and unit.
The vote ordering from RE-008-node115-vendored-p02-decoders compares
discriminant hashes only. It is a layout probe and cannot establish
ordering, keys, quorum rules, tracker ownership or production semantics.

With just the tracker, the 3,633-byte reader calls BTreeMap::drop.
Exposing the address of the consuming iterator destructor produces a
3,675-byte reader that calls IntoIter::drop after constructing the range.
The control uses the same source, excluding that exposure. The comparison
checks the control's extent, relocation role and hash in [offline.log](offline.log).
Two separate positive builds agree byte for byte in units 00 and 13.

[census.py](census.py) reuses the ValueState ELF and data checks. Only
four-byte R_X86_64_PC32, PLT32 and GOTPCREL fields with addend -4 are
masked. The destination lists are measured from #115, independent of the
compiled bytes. They check drift without predicting final placement. The
check covers the jump table arms, both Expected vtable headers and method
slots, field strings, missing and duplicate field formats, the struct
message, GOT RELATIVE bindings, memcpy GLOB_DAT, _Unwind_Resume PLT,
CFI instruction streams and the three LSDA sections. All 32,296 single-bit
changes fail, as do shifted starts, extents changed by one and redirected
calls that pass the mask alone.

The masked state drop has 18 candidates but only 0x1da58e0 has these
absolute destinations. The Result drop has a second same-destination copy
at 0x1daa3e0. Only 0x1da9030 is registered here, selected by the four
incoming calls. Each compiled symbol is counted once.

## Reproduce

From the repository root on Linux x86-64 with fresh directories,
Python 3.12.3, pyelftools 0.33, rustc 1.95.0 and LLVM 22.1.2.

```sh
d=research/work-items/RE-001-foundation-key-json
python3 "$d/stage.py" work/unique12
python3 "$d/stage.py" work/ucontrol12 --control
for out in work/u12a work/u12b work/uc12a; do
  src=work/unique12
  if test "$out" = work/uc12a; then src=work/ucontrol12; fi
  CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path "$src/Cargo.toml" --target-dir "$out"
done
python3 -B "$d/census.py" work/u12a work/u12b work/uc12a >work/replay-key12.log
cmp "$d/offline.log" work/replay-key12.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1f38bd0 --stop-address=0x1f39a2b artifacts/node/115/hl-node
```

Append `--write` to the census command to regenerate the JSON and compiled
body pack. Run `python3 -B "$d/register.py"` and `make catalogue` for registration.

## Limits

3,632/4,037 raw and 3,605/3,605 outside 108 fields. No raw-equal window.
As in the [release analysis](../RE-002-node115-serde-json-release-sites/),
the serde_json 1.0.154 reader location is 597:9 versus 570:9 at 0x64229e8
and source paths differ. The concrete release is unresolved. Helper and
vtable method bodies, dynamic resolution, CIE/personality and linked data
remain open. No gate change. Next compare the 1,976-byte iterator drop
at 0x247fd40 and its dying_next edge at 0x247fd5a.
