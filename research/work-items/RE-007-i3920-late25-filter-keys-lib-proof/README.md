# RE-007 #3920 · DEX registry initial key selection

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `67e4c2e9fbab12b463dc5025c96ea566b0611673`. The shared checkout advanced
to `ec24eb22a5a00d1adcfd3087caaeaef3f46f8582` during analysis. Git showed no
change between these revisions in the crate, filter shard or #3916 packet.
The sole implementation change is `l/src/keys.rs` in
`src/node115-dex-registry-l1map-filter-keys`.

## Question and result

When does a supplied key expand to a filtered snapshot? RE-010-node115-account-preparation
describes the first route. RE-007-node115-new23-dex-registry-607-proof compares
the collectors and identifies paired calls. This check follows the lookup result
through the selector and singleton bypass for three paths, including both callers
of the second copy. Addresses are ELF virtual addresses.

| Wrapper | Call to selector | Call to filtered collector | Result at rsp + |
| --- | --- | --- | --- |
| 0x2a88af0 | 0x2a88b92 → 0x2a84e60 | 0x2a84fd7 → 0x22b2120 | 0x280 |
| 0x5588d90 | 0x5588e32 → 0x5582180 | 0x55822f9 → 0x5aca0f0 | 0x228 |
| 0x5588f30 | 0x5588fd2 → 0x5585290 | 0x5585409 → 0x5aca0f0 | 0x228 |

Each wrapper saves RDX in R15. A zero byte at post-prologue rsp+0x130
goes directly to R8=0. Otherwise the map at RBP+0x6c8 is searched for
that saved key. Subtracting its first word from zero overflows only for
0x8000000000000000, selecting the tree. A null root skips lookup.
Tree search 0x35bf460 writes a zero tag on equality and one on leaf miss.
Ring search 0x4556410 compares unsigned keys at stride 184 and returns zero
on equality. The wrappers use the tree tag byte or ring RAX to select R8=1
on a hit. They forward R15 as R9 in either case.

Each selector compares R8 with one. On mismatch it requests eight bytes
via slot 0x64df480, stores the saved R9, writes (1, pointer, 1) and jumps
past the collector. On equality the same map supplies a tree iterator with
tag 0/1 or a two-slice ring iterator with tag 2. The output address is the
same as on the singleton path. First and later accepted keys both require
a nonzero qword at value+0x48 (row+0x50 for the inline ring). The lookup
does not apply this predicate.

## Rust interpretation and boundaries

`initial_keys` models this initial vector for ordered unique u64 keys, valid
map storage and successful allocation. Disabled expansion or a miss returns
the requested key even if absent or rejected. A present zero-word key can
trigger selection of other keys or an empty result. The supplied boolean
models the wrapper byte's nonzero test. The original types, word meaning,
other callers' mode construction, later unfiltered pass, allocation failure
and downstream clearinghouse mutations remain open. No ABI or gate claim.

## Offline replay

Run from the repository root with the #115 FDE index, pyelftools (tested
0.33), Capstone (5.0.7, x86-64 Intel syntax) and Rust 1.95.0.

```sh
p=research/work-items/RE-007-i3920-late25-filter-keys-lib-proof
python3 -B "$p/verify.py" >work/recheck &&
diff -u "$p/offline.log" work/recheck &&
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier checks ten indexed ranges against .eh_frame and decodes them
fully. It checks selected instruction sequences and prints compact raw
witnesses. Inverting JE to JNE on the ring result at wrapper+0x8d in memory
failed all three checks as expected. No node execution. Both target and
stored #3916 candidate hashes are checked against the shard. Direct byte
comparison without masks still gives 727/813 and 728/813 equal, with every
raw difference offset in offline.log. This compares the existing candidates,
without claiming a new linked match.

The log includes the exact locked offline Cargo command. Three library tests
passed, including all eight split positions times 256 predicate masks with
only bit 63 set on accepted rows and nonzero neighboring words on every row.
The tests also exercise empty maps, a multi-level tree, disabled expansion,
misses and rejected hits. Replay used a temporary copy under work/ for the
prior packet. Central doctor reported analysis ready and exact rebuild
unready. Central verify passed import and manifest checks.

## Additional scoped checks

The Linux library object built offline on macOS arm64. GNU objdump showed
0xb8 stride multiplies and GOTPCREL fields for filtered_keys and rust_alloc
in initial_keys. This is a relocatable object, with no link or node execution.

```sh
s=src/node115-dex-registry-l1map-filter-keys
CARGO_TARGET_DIR="$PWD/work/late25-build" cargo +1.95.0 rustc --locked --offline -j1 \
  --manifest-path "$s/Cargo.toml" -p dex_registry_filter_keys --lib \
  --target x86_64-unknown-linux-gnu -- -C opt-level=3 --emit=obj
gobjdump -dr -Mintel work/late25-build/x86_64-unknown-linux-gnu/debug/deps/dex_registry_filter_keys*.o
TMPDIR="$PWD/work" CARGO_BUILD_JOBS=1 CARGO_NET_OFFLINE=true \
  python3 -B -m unittest discover -s tests -p test_dex_registry_l1map_filter_keys_115.py -v
```

In the temporary replay tree the two stored-body and shard tests passed.
The third test, test_rebuild_is_identical, failed with
`no post-ThinLTO codegen-unit objects`. Its native build on macOS produces
Mach-O while the #3916 verifier selects ELF objects only. A linked Linux
rebuild is still needed to check that original ThinLTO comparison.
