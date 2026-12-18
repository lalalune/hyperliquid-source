# RE-002 #11388 #3929 · Hyper override poll at 0x16f6f90

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / Hyper fork. Base e2148750b6. Can the
[connector ABI](../RE-001-i11388-r6w22-connector-poll-abi) at the second
poll site be reproduced with the [P01 override](../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch)
and the address list declared before the URL?

## Observations

One complete object STT_FUNC matches the FDE at ELF VA
0x16f6f90..0x16f7eb6. It has 3,502/3,878 bytes equal raw and 3,499/3,499
equal outside the recorded relocation fields and TLS instruction rewrite.
The CFI instructions agree after stripping trailing zero padding. All 236
object LSDA bytes agree at the target pointer. The parent 0x17457f0 has
four E8 calls at 0x17461de, 0x17463ae, 0x17463d9 and 0x1746592. In the
early formatting probe the HttpConnector::call future references this symbol at four call
sites (+2590, +3054, +3097, +3538). That caller is 10,645 vs 10,479 bytes.

* [poll_remote.py](poll_remote.py) uses all 94 object RELA fields. PC32,
  PLT32 and GOTPCREL each cover four bytes. The one GOTTPOFF is Tokio
  CONTEXT at +1612. The repository comparator checks the initial-exec to
  local-exec rewrite at +1609, 4c8b3500000000 to 49c7c6d0eeffff, retaining
  r14. The signed offset -0x1130 falls at +0x50 in the 0x1180-byte TLS
  block. No other instruction bytes are masked. Removing the first field,
  shifting the target by one, flipping the first bit or changing the TLS
  destination register fails.
* Three PC32 fields select two jump tables starting at 0x47d4ac and
  0x47d4bc. All nine case offsets agree and land at decoded instructions.
  The diagnostic at 0x44e4d0 prints the override. The resume and timeout
  Locations resolve to the fork's http.rs at 558:85, 698:8 and 700:32.
  The success and error tracing metadata at 0x645a248 and 0x645a2c0
  name 576 and 580. Their callsites, metadata back pointers, text and
  source lines agree after accounting for the target z_forks/ prefix.
* Of 12 distinct references with a unique local probe body found by
  the script, 11 qualify. These include socket setup 0x2e7db50 via
  0x64e14a8, the 994-byte TcpSocket::connect poll at 0x16f5e80, timeout
  drop 0x16f1690 and error constructor 0x1750fb0. RawVec growth at
  0x2e8d9a0 is 88 vs 100. Other imported helpers, complete vtables,
  jump table ownership outside this body, TLS symbol identity, CIE,
  LSDA extent, recursive references and final link remain open.

## Compiler comparisons and inference

The [probe](main.rs) retains a TLS connector and a boxed socket future.
[lib.rs](lib.rs) retains timeout error conversion and declares jemalloc.
Both are independent Rust harness code. Hyper 0.14.16 with the MIT P01
patch uses address list, URL, timeout and override in that declaration
order. The positive build blanks the debug event at line 573, preserving
subsequent line numbers. The observed branches support this event
selection. They cannot establish how the original source disabled it.

| Control | Object bytes | Observation |
| --- | ---: | --- |
| Three root CGUs, allocator in library | 3878 | +27 loads rbx from [rsi], then reads state +0x319 |
| Same, allocator in binary | 3878 | 10 fixed differences. Uses rsi directly and stores state from al instead of cl |
| Same as positive, retain line 573 | 4910 | Full extent rejected |
| Two root CGUs | 3820 | Also tested at 0x15aeae0 and 0x2b11c60. Both have 84 fixed differences |

Moving `let dst_url = dst.to_string();` from line 338 to 358 after
DNS, as suggested by the [URI evidence](../RE-001-i11388-r6w19-hyper-override-uri)
at 0x1745eb3 before the selector call at 0x1745f38, preserves the
3,878-byte poll. The caller now spans 0x17457f0..0x17480df with all
four E8 sites at the target offsets (+2542, +3006, +3049, +3490).
It has 9,513/10,479 raw and 9,426/9,428 fixed bytes equal after the
recorded relocations and TLS rewrite. The two differences at +10412
and +10414 are in cleanup. The object compares byte [rbx+0x123] to
zero and branches on equality. The target compares to one and branches
on inequality. A non-Boolean value distinguishes these tests. Both
bytes count as mismatches.

One viable build context does not uniquely identify the original profile
or allocator placement. The function is a specialization of core's
Pin Future::poll containing the private Hyper remote state machine.
The packet keeps the full comparison for #11388 and holds registration
for ownership review with the rust-core lane. No sibling, helper,
registry or gate credit. Next resolve the cleanup flag comparison at
0x17457f0 and check the caller unwind and helper references.

## Reproduce

Run from the repo root on Linux x86-64. [replay.py](replay.py) checks the
[stored bodies](bodies.bin) and [records](records.json) against #115.
For fresh compiler comparisons use cached crates, fresh work/i27pin-*
directories and [build.sh](build.sh). The [lock](probe.lock) pins
hyper-tls 0.5.0, Tokio 1.53.1, h2 0.3.26 and tracing 0.1.41.
[probe.toml](probe.toml) uses ThinLTO, overflow checks and opt-level 3.
Two Cargo target directories reuse dependency caches. The verification
compares all selected records and bodies from both directories.
No captured or probe executable runs. Versions are in [offline.log](offline.log).

```sh
q=research/work-items/RE-002-hyper-remote-poll
(cd "$q" && sha256sum -c MANIFEST.sha256)
python3 "$q/replay.py"
bash "$q/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, capstone, elftools;print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum -c "$q/inputs.sha256"
python3 "$q/poll_remote.py"
make verify catalogue-check
```
