# RE-004 #3908 · Can the spot tick caller and its hash chain coexist in one object?

Assets, Linux x86-64 #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bdff81bce1284c9b5b4bdf698ff15d81d9574725, MIT harness, rustc sysroot.
Observed byte comparisons, inferred field names and compilation context.

## Reproduce

From repository root with work/ present

```sh
D=research/work-items/RE-004-i3908-spot-meta-and-px-diff/tick-hash-chain
python3 -B "$D/chain.py" > work/chain3908.log
cmp work/chain3908.log "$D/offline.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
cargo test --offline --locked -q --manifest-path src/node115-assets/Cargo.toml
```

## Evidence

Change types: non-ui
Test results: 24 asset tests passed. Each variant produced two identical
objects, with the temporary directory remapped to chain. No Cargo inputs
for this standalone experiment.
Runtime logs: offline.log records tools, options, inputs, object hashes,
complete bytes and placements. Static only.
Proof of change: ../tick-caller had a scalar hash substitute. chain.py
composes its Rust with hash.rs and a RandomState field at +128.
In one object the caller at ELF VA 0x3d1a200 and probe at 0x3ed2180
still match 158/180 and 212/244 raw, 180 and 244 after 14 placements
per ../tick-caller/compare.py. The caller's first call now reaches
a matching digest, which passes a stack word and length eight to the
matching writer. Full .eh_frame extents and compiler symbol sizes agree.

| ELF VA interval | Raw | Placed |
|---|---:|---:|
| 0x47172c0..0x4717433 | 367/371 | 371/371 |
| 0x45927a0..0x4592977 | 471/471 | 471/471 |

One PLT32 at digest +124 uses writer VA minus field VA minus four.
No writer relocations. Across four functions one raw match, three
relocation-only, zero unmatched, no final masks. Rejected 842 single
byte mutations plus 16 caller/probe controls.

The other two direct calls at 0x47174b4 and 0x4717624 carry 20 and 16
bytes. Modeling those widths permits the compiler to test remaining
capacity r8 against four at writer +33. Generalizing 20 to a slice
produces a real mismatch at +35 (fb vs f8, testing the minimum r11).
This does not establish all possible callers or safety for arbitrary
lengths. The comparison checks no external runtime state.

## Limits

Digest, writer and probe already have dependency records. Retain only
the earlier caller proposal, no duplicate registration or gate. Panic
data, allocator, original build graph and whole ELF remain open.
Next verify actual linked destinations and differential execution of
this independent four-function Rust build on synthetic inputs.
