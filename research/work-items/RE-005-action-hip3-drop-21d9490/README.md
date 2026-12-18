# RE-005 #3912 · Hip3DeployAction cleanup in the recursive Action path

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component action-wire. Static analysis on ed4de2b882 with the
[proxy probe](../RE-005-i3912-hip3-prices-drop/build.sh) from def114e978.
Which of four relocation-qualified copies is called from the boxed
Action drop at 0x21dae40? Only the interval [0x21d9490, 0x21d9f51)
is submitted. The underlying compiled text is shared with the previous
0x3b62c50 result. This is one more placement of the same implementation.

## Callers and identity

[The census](census.json) preserves the 72 call sites and both Action
tables. [Replay](census.py) checks 18 complete [RE-010 reader bodies](../RE-010-alt-action-deserializers/)
against #115, then follows each of their four PLT32 references to the
Hip3DeployAction drop. All 72 land at 0x21d9490. The search is bounded
to the stored reader records with starts in [0x2100000, 0x21c0000).
For example, the 6291-byte reader at 0x2139550 calls it at 0x213a278,
0x213abfc, 0x213ac11 and 0x213ac8d. No reader credit here.

The 1582-byte function at 0x21dae40 loads through the incoming pointer,
subtracts 134 from the first word, substitutes tag 20 on borrow and
subtracts one. Indices above 89 go straight to the 240-byte release
at 0x21db3e1. The 90 signed offsets at 0x5e4dfc reach 32 destinations.
Only index 67 reaches 0x21db1b0. It passes payload +8 relative to the
boxed allocation, calls 0x21d9490 at 0x21db1b4 and jumps to that release.
The mapping agrees with tag 68 in the [writer table](../RE-005-i3912-action-enum-calls/operands.tsv).
Other index controls include tags 3 and 4. Their vector releases multiply
capacity by 16 and 20, consistent with the [cancellation sequences](../RE-005-action-cancel-seq-255ccc0/).
Tag 25 calls 0x21d9280.

In the probe the unboxed 1482-byte Action drop uses the same tag
arithmetic and 90-entry indexing. Its entry 67 passes +8 and tail-jumps
to the exact Hip3DeployAction object symbol at operand +838.
The probe separately keeps the destructor for Box&lt;Action&gt; reachable.
That symbol is 4358 bytes and has a 228-entry first table and no direct
edge to the selected symbol. The parent types are inferred and both
parents remain unqualified.

## Object and controls

The proxy build uses the previous packet's wrapped optional cap,
common funding and price map type, and optional CancelAll assets, in
a disposable copy of the RE-010 crate. The original source is unchanged.
Two fresh ThinLTO builds of the additional boxed probe agree.
The [object body](bodies.bin) has 2536/2753 bytes equal raw and 2517/2517
outside 59 four-byte RELA fields (addend -4). FDE 0x10dc1ec, CIE, CFI,
116 LSDA bytes, and all 17 signed table entries at 0x5e4b8c agree.
The 35 GOTPCREL operands resolve to the allocator or panic-in-cleanup
slots, three PLT32 branches reach unwind resume and one PC32 field
selects the table. Of 20 other PLT32 edges, 11 qualify outside their
own relocations, five differ at fixed offsets and four differ in extent.
See the [compact log](offline.log) for every destination.

At operand +1462 the four matching bodies select four different
Hip3StarProxyOperation drops. This copy calls 0x21da710. The
190-byte proxy matches outside relocations, including a separately
checked six-entry table at 0x5e4db4 and both allocator references.
Substituting the 0x3b63e90 destination passes a masked comparison and
fails the binding check. Individual changes to all 17 table entries,
fixed-byte corruption and truncation fail. No vtable was found in
the submitted body. No other twin, helper or caller is registered.
Helper closure, the compiler's precise wrappers, data placement,
linked unwind relocation identity and the component gate stay open.

## Replay

From the repository root with Python 3, pyelftools, Rust 1.95.0 and
fresh work directories. Commands only compile and inspect objects.

```sh
d=research/work-items/RE-005-action-hip3-drop-21d9490
p=research/work-items/RE-005-i3912-hip3-prices-drop
m=research/work-items/RE-010-alt-action-deserializers/harness/Cargo.toml
CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 RUSTFLAGS="-C save-temps --remap-path-prefix=$PWD/src/node-runtime/vendor/serde-1.0.229=/home/ubuntu/hl/code_Mainnet/z_vendor/serde" cargo +1.95.0 build --jobs 4 --target-dir work/depdrop74 --target x86_64-unknown-linux-gnu --offline --locked --release --manifest-path "$m" --bin alt-action-harness
bash "$p/build.sh" work/hip74proxy work/depdrop74 proxy
bash "$d/build.sh" work/boxed74a work/depdrop74 work/hip74proxy
bash "$d/build.sh" work/boxed74b work/depdrop74 work/hip74proxy
python3 -B "$d/census.py" --builds work/boxed74a work/boxed74b
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write with the paired comparison to refresh the evidence. Register
with `python3 -B "$d/register.py"` and regenerate with `make catalogue`.
