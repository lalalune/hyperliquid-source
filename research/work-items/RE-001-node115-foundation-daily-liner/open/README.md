# RE-001 #3906 · Daily stream creation

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Repository input `ec9355f7054ca17a7e8c0d3eb26a93d6d7cb0ed5` plus the accompanying
constructor changes. All addresses are original ELF virtual addresses.
This comparison counts only [0x1546700, 0x1546a6a), the 874-byte FDE
reached from the call at 0x1545dcb through slot 0x64e0f98.

## Which directory and which day?

The [independent Rust build](driver.rs) imports the existing base writer
and Day formatter, the [static config](../../../../src/global-constants/src/static_config.rs)
and the [registration retry implementation](../../RE-001-node115-foundation-registration-retry/main.rs)
with its actual mutex, allocator and suffix producer. Slot 0x64e0918
points to 0x64f06c0. The initial word there points to 0x17785f0 and the
Once state at +80 starts at 3. The branch at 0x1546765 takes the slow
path for a nonzero state. The addition at 0x154676b selects the String
at +24 for the first formatting argument. This is `cham_dir`, the resolved
application directory. Selecting the home directory at +0 gives 870
bytes and fails the extent check.

Both clock calls resolve to 0x1629690. The first precedes validation.
The constructor rejects either boundary slash, with a Location at
0x63fdc08. The remap in [build.sh](build.sh) selects the recovered path
`base/src/daily_liner.rs`. Line 27 column 13 is the actual panic site
in this source. The 11-byte group at 0x466d9c and the formatted path
reach 0x1560ab0. The second format takes the name returned by registration
and the first UTC date. After opening the writer at 0x14c3b30 the code
clones the registered name, then reads the clock again at 0x15468df.
The output places the directory, registration and writer at offsets
0, 24 and 72. The date and second timestamp occupy offsets 152 and 156.
The stores at 168 and 170 clear the optional hour tag and extra-flush byte.

The [integrated version](../../../../src/node115-base/src/daily_liner.rs)
accepts a resolved directory, injected naive UTC clock and random word.
The second read now takes place with the stream, directory and token still
local. Its failure reaches the directory release before the writer and
registration drops. The new Rust test observes the empty file and reuses
the registration without requesting a suffix. The compile-only build
uses a UTC DateTime field. The 12 bytes do not distinguish all possible
Rust timestamp types.

## Comparison and limits

Two builds agree on [body.bin](body.bin) and [records.json](records.json).
756 bytes agree directly. All 750 bytes outside the 31 four-byte PC32,
PLT32 or GOTPCREL operands agree. Every field has addend -4. The verifier
checks each symbol role and linked destination, including the memcpy
GLOB_DAT and unwind PLT import. It rejects a one-bit mutation at each
of 874 positions, checking redirected operands separately. The 64 bytes
at 0x1795f8 agree with the object LSDA, including all nine call-site
regions. This is a compiler comparison before linking.

The two formatting functions, both Once callbacks from 0x63fdbb0 and
the registration drop agree outside their references. These comparisons
add no coverage. One retained counterexample is the writer drop at
0x154f2a0. Here its first call is indirect through a six-byte instruction
and the object measures 133 bytes. The target uses a five-byte direct
call to 0x14c3950 and measures 132. Both complete bodies remain in the
records. There is no aligned score for this helper or the home control.

[trace_open.py](trace_open.py) interprets the constructor over 26 synthetic
cases, including cold and ready state, a renamed stream, midnight rollover
and five failure scenarios in each state. The interpreter supplies call
results for clocks, formatting, registration, allocation, copying, I/O
and disposal. Its exception transfers follow the decoded call-site
table. A failure on the second clock releases the copied directory,
writer and registration. A second failure during writer cleanup goes
to the abort call. The observations cover call arguments, ownership,
output and control flow at the constructor boundary. They leave
concurrent initialization, helper internals and full unwind equivalence open.

[paired.py](paired.py) follows the [seven parent pairs](../../RE-001-node115-copy-followup/README.md)
identified by 0xQueenQ in #16276. The 176-byte spacing agrees with this
layout. All seven parent tables protect [85,90) with landing +112.
The tail at +107 has no local landing. The cleanup at +125 has action
1 with landing +138. The paired records cover 133 regions across 32
distinct FDEs including the nested buffer, registration and writer
functions. The test rejects 75 individual nonzero landing-pad changes.
No new claims about the action type filters or ownership of these
functions are made. The component denominator and identity gate remain open.

## Offline reproduction

Use Bash, Python 3.14.10, rustc and Cargo 1.95.0 with the three locked
dependency sets cached on Linux x86-64. Rust compilation uses ThinLTO,
16 codegen units for the probe and checked arithmetic. No captured
program or constructor probe is run. The static replay works directly
from the stored records. To regenerate the exports add `--write` to
the invocation with both builds and the control.

```bash
set -e
p=research/work-items/RE-001-node115-foundation-daily-liner/open
d=work/3906-open-replay
for b in a b; do
    bash "$p/build.sh" "$d/$b" "$d/$b/obj" fresh
done
bash "$p/build.sh" "$d/a" "$d/control" control
python3 -B "$p/verify.py" --builds "$d/a/obj" "$d/b/obj" "$d/control" > "$d/rebuilt.log"
cmp "$p/offline.log" "$d/rebuilt.log"
python3 -B "$p/verify.py" > "$d/replay.log"
cmp "$p/offline.log" "$d/replay.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_foundation_daily_open_115.py
CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_TARGET_DIR="$PWD/$d/tests" \
    cargo +1.95.0 test --release --offline --locked --manifest-path src/node115-base/Cargo.toml \
    --lib --test daily_liner --test liner_rotation --test record_writer --test collector_producer
```
