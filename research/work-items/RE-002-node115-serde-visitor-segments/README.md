# RE-002 · Shared fields in the remaining Serde visitor methods

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting registry at `4093a40db6d64d40736e7a71b650a34d0e4dc700`.

Can the four shared references be placed even where the type-specific
Expected table remains unknown? This extends the
[visitor stride comparison](../RE-002-node115-serde-visitor-stride-link/README.md).
The [comparison](comparison.json) covers all 2,910 remaining complete
FDEs from the serde_core 1.0.229 default and layout censuses. Of 339,703
bytes, raw equality increases from 285,214 to 328,887. The 23 complete
matches cover 2,795 bytes. For the remaining 2,887, all 10,816 raw
differences are inside the single unresolved PC32 field of each method.
These bodies remain partial.

## Derivation

1. Recompile the three locked probes with Rust 1.95.0 and compare all
   28,184 methods with the two compiler archives, including the five
   object relocation roles. Reproduce the list of 25,274 earlier complete
   placements. Start with the [non-visitor helper results](../RE-002-node115-serde-visitor-peer-link/README.md)
   and admit earlier placements only when every recorded visitor witness
   has already been admitted. This yields 1,244 eligible outside
   references. No visitor in the remaining cohort can supply one.
2. Zero all 2,910 measured bodies before locating the shared fields.
   Obtain the Unexpected formatter slot and message from the earlier
   standalone source check and unique ELF template. Check all six
   MessagePack error constructors against compiler sections with their
   original relocation masks. Hypothesize that each method uses the
   last such constructor before its address. Check this for every one
   of the 1,244 witnesses and authenticate the complete outside
   functions, their Expected tables and Display thunks.
3. In four intervals all witnesses for an interval agree on its
   Display thunk. In the two small intervals without a witness,
   require every visitor in the interval to select the same nearest
   complete 16-byte Display thunk with no tie. These are within-image
   layout hypotheses, developed after exploring this binary. The
   partition does not recover the build graph or a unique generic type.

| Constructor | Display thunk | Outside witnesses | Measured |
| --- | --- | ---: | ---: |
| 0x14a9620 | 0x15ebb90 | 4 | 12 |
| 0x1741ff0 | 0x1717e50 | 0 | 2 |
| 0x18be120 | 0x2d49fb0 | 403 | 1,082 |
| 0x3046740 | 0x452a050 | 390 | 653 |
| 0x4761680 | 0x4785e10 | 0 | 2 |
| 0x4892290 | 0x57a6f70 | 447 | 1,159 |

4. Generate [placed code](placed.bin) from compiler sections.
   In each aligned run of identical methods, attempt at most one
   table prediction per function. Use the nearest eligible witness by
   index, breaking ties toward the earlier function. Advance by a signed
   32-byte stride for each step and check the candidate table layout and
   formatter. Freeze all proposals before comparing to the originals.
   There are 2,005 missing witnesses, 92 invalid tables, 790
   [rejected predictions](rejected.bin) and 23 exact predictions.
   Restore the compiler's unlinked zero field on every failed prediction.
   An eight-byte shift at each of 11,663 resolved references breaks the
   associated raw operand. The failures make this stride unreliable
   as a general rule. Only raw equality earns complete credit.

## Evidence retention and replay

Each new record refers back to its complete [previous entry](previous.json),
ordered by start address and reproduced from the pinned prior registry.
Inlining those 2,910 records would duplicate 2,851,047 bytes and put the
registry over GitHub's 100 MiB file limit. The packet stores the earlier
records once with a registry-pinned digest. All prior source archives,
comparisons and failed trials are preserved.

```sh
p=research/work-items/RE-002-node115-serde-visitor-segments
d="$(mktemp -d)"
git show 4093a40db6d64d40736e7a71b650a34d0e4dc700:research/byte-windows.json > "$d/base.json"
CARGO_BUILD_JOBS=2 python3 -B "$p/rebuild.py" --registry "$d/base.json" --build-dir "$d/build"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[Offline output](offline.log) includes a clean build and an earlier
independent set of saved compiler objects. To reuse a finished build,
replace `--build-dir` with `--deps` and its
`x86_64-unknown-linux-gnu/release/deps` directory. The replay used Python 3.14.10,
GNU objdump and cached licensed crate inputs. No captured code ran.
