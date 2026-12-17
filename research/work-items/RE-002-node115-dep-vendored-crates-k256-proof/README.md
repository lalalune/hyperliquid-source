# RE-002 #3929 · k256 generator initialization on node #115

Linux x86-64 ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9ec5f780ecdb112366fdb99e1096568d990782c7`. Static offline comparison only.

## Result for integration

Three existing relocation-qualified windows can be upgraded together using one
k256 rlib object. These are shared core and once_cell instantiations emitted
inside k256. Keep the existing IDs and attribution in [offline.txt](offline.txt).
No new address coverage or gate change.

| Start | Source definition | Prior raw equal | Linked equal / FDE |
| --- | --- | ---: | ---: |
| 0x2f33ca0 | FnOnce vtable shim | 223 | 231 / 231 |
| 0x2f33d90 | OnceCell initialize | 63 | 71 / 71 |
| 0x2f33de0 | initialize closure | 226 | 234 / 234 |

The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
and [build provenance](../RE-002-build-provenance/provenance-115.json)
agree with the three ELF paths and first offset in the log. All lack versions.
The [prior k256 link](../RE-002-node115-k256-link/README.md) used mixed
0.13.3 and 0.13.4 builds. This probe uses crates.io k256 0.13.4 with default
features, once_cell 1.21.4 and the registry checksums in Cargo.lock. The release
profile enables overflow checks and sets lto=false. These are reproducible
candidate pins. Neither original Cargo resolution nor absence of private
changes follows from shared generic code.

## Observations and inference

The verifier checks the catalogue body hashes against the ELF, decodes the
caller and three callee FDE headers using their CIE encoding, and checks
instruction boundaries for local direct branches. In the previously matched
mul_by_generator at 0x2f32c00, state at 0x64f3cd8 unequal to 2 takes the
branch to 0x2f3309d. Both arguments point to that state. The direct call at
0x2f330a7 reaches initialize and returns to a jump back to the state+16 load
address calculation. The initializer passes the 40-byte vtable in rdx to
initialize_or_wait. Its indirect call at 0x5bab069 uses slot +32 (closure).
Slot +24 names the shim. Both object relocations agree with ELF RELATIVE
entries. The two slots do not imply that both functions run.

The closure reads and clears the pointer at +0x7bd0, branches on null to the
poison path, otherwise calls through rax and requests a 0x7bc0-byte copy.
The static RELATIVE at state+0x7bd0 binds the previously matched generator
precompute at 0x2f265e0. This supports lazy generator initialization. Actual
dispatch, state transitions under concurrency and loaded memcpy remain unobserved.

## Link method and controls

For each of ten object PC32 or GOTPCREL fields write S+A-P, with A=-4
and P the field VA. No target instruction displacement is used for placement.
Use unique GOT slots for the catalogue-matched panic_fmt and initialize_or_wait
and the named memcpy import. Locate the vtable by its two callback bindings.
For panic data choose the lowest matching address of each of three copies.
Match the compiled location by replacing the registry path with the observed
vendor path and length, retaining line 1321 and column 25. File offsets equal
VAs for these strings in this ELF. The log lists choices in address order.
This placement rule is specific to the measured bodies. Choosing the highest
copies changes six bytes each in shim and closure. A one-bit corruption in
the final displacement of each target copy fails the same full comparison.
No masks or unresolved code fields remain within these three bodies.
An initial location search tried to read non-file-backed RELATIVE destinations.
Filtering by the unique path addend before reading the record fixed that failure.

## Offline replay

Use an empty work/k256-proof with the locked registry inputs cached.
Tested with rustc 1.95.0 (59807616e), GNU ar 2.42, Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32. The verifier uses the base catalogue
for the historical equal counts. Future registry upgrades may change those
columns. No target execution is needed.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-k256-proof
cargo +1.95.0 build --manifest-path "$p/Cargo.toml" --release --locked --offline -j2 --target-dir work/k256-proof
python3 "$p/verify.py" work/k256-proof/release/deps/libk256-*.rlib >work/k256-replay.txt
diff -u "$p/offline.txt" work/k256-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
