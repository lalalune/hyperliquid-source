# RE-002 #3929 • rand_core 0.6.4 caller reconstruction

Can the public OsRng implementation explain both native callers of the
fill_bytes GOT entry? Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed against 432db8c9373b55616a0158da5f6b7e5af638032c. Addresses are
ELF VAs unless marked as file offsets. New Rust and verifier are MIT.

## Observations

RE-002-build-provenance records two directory hits starting at file offset
0x44a02f. RE-002-node115-vendor-inventory has impls.rs and os.rs and three
in-line coordinates. The absolute paths start 29 bytes before the vendor
prefixes. The verifier follows R_X86_64_RELATIVE entries to both paths and
checks the length, line and column of each location. The seed catalogue
has no inferred addresses. Range checks use the actual PC-relative FDE
records selected from work/index/node-115-fde.tsv and full Capstone decodes.

* At 0x273ff2d the remaining count is 64 minus the word index. The code
  takes the smaller of four times that count and 32 minus bytes written,
  rounds bytes up to words, then checks words against available words
  and bytes against rounded capacity. Both unsigned above branches reach
  calls to 0x16817e0 with impls.rs line 92 columns 64 and 79 respectively.
  This agrees with the two nested slice bounds in the little-endian copy.
  The enclosing 558 bytes remain unassigned here.
* The 156-byte function at 0x5bbba70 returns on empty input or zero helper
  result. Its failure arm stores the error in a four-byte allocation and
  supplies the Error prefix, formatter at 0x5bbbb10 and os.rs line 63
  column 13 to the panic path. The formatter loads the boxed Display
  adapter at 0x5bbbb50. This supports the public std configuration.
* Two RIP-relative loads at 0x5bb8b29 and 0x5bb8e29 put the same GOT
  entry in r14. The straight-line callers request four bytes per call
  and return the first byte of each draw in order. The 20-byte result
  consumes 80 requested bytes and the 32-byte result consumes 128 on
  success. These counts describe the Rust interface, not OS syscall counts.

## Coordinator candidates

No overlapping start/end ranges found in research/catalogue/byte-coverage.json
at the reviewed base. No registration or gate changes.

| Half-open range | Independent Rust | Equal outside relocation | Equal after resolution |
| --- | --- | ---: | ---: |
| [0x5bb8b10,0x5bb8e0b) | draw20 | 759/759 | 763/763 |
| [0x5bb8e10,0x5bb92d3) | draw32 | 1215/1215 | 1219/1219 |

Each object has one R_X86_64_GOTPCREL at +0x1c, addend -4, naming the
compiled OsRng fill_bytes definition. The unique relative relocation to
that FDE selects slot 0x64ec1b8. Compute the displacement as slot minus
(caller VA + 0x20). No other bytes change. offline.log retains raw
differences, hashes and destinations. Mutating the slot displacement or
changing the first request from four to five bytes fails for each caller.

The catalogue already includes 0x5bbba70 and 0x5bbbb10 under multi-version
labels. This replay narrows compatibility to a concrete build of 0.6.4.
For these existing bodies only, mask the four bytes at each logged object
relocation (types 2 PC32, 4 PLT32, 9 GOTPCREL). All 112 and 39 remaining
bytes agree respectively. Targets are logged separately. The allocation,
getrandom, panic, cleanup, vtable and formatting dependencies have no
independent whole-body proof here. No additional credit for either body.

## Replay and limits

From repository root with the locked archives cached and GNU ar available,
run the following. The verifier builds a fresh static library under work/
using cargo +1.95.0 build --offline --locked --release -j2 with the packet
manifest and a temporary target directory. No captured code runs.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-rand-core-0-6-4-proof
make doctor
make verify
python3 "$p/verify.py" > work/rand064-replay.log
diff -u "$p/offline.log" work/rand064-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Cargo.lock pins the comparison inputs including getrandom 0.2.17 and
rand_core 0.6.4 (MIT OR Apache-2.0, archive SHA-256
ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c,
also checked against inventory archive-checksums.json). Default release
rlib inspection gave 167 bytes for fill_bytes, including an allocation
shim call. Explicit next_u32_via_fill arrays in a ThinLTO staticlib
gave 755 and 1327 bytes, retaining receiver setup. Calling next_u32
directly in the array expressions reproduced both callers. The chosen
ThinLTO profile and lock are sufficient replay inputs. Exact original
flags, private edits elsewhere, caller names and higher-level use remain
unknown. No unique version, full crate identity or whole-node match follows.
