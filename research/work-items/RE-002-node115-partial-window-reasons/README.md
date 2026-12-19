# RE-002: why the last seven core/alloc/std partial windows of node #115 are still partial

- Component ID: foundation (windows owned by foundation; dependencies rust-alloc, rust-core, rust-std). Issue #11390, part of #3929.
- Target release and full SHA-256: Linux x86-64 node #115, `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: origin/main `cc5c7fb130` and later. Rust 1.95.0 (59807616e 2026-04-14).
- Claim status: observations for every byte and layout fact; inferences are marked. No gate change, no window added or changed.
- Scope included: the seven windows that remain partial (equal only outside a non-relocation difference) with a
  rust-core, rust-alloc or rust-std dependency and foundation ownership after #12083: `0x144dd50`, `0x2c8dca0`,
  `0x15a9c50`, `0x174d9c0`, `0x2aa31b0`, `0x22f3160`, `0x29aef60`. Excluded: `0x4c2b990` (owned by transport,
  packet RE-012-i3911-writer-iterator-cleanup) and every relocation-qualified window.

The issue's closing condition asks that no partial window be left without a written reason. This packet gives
one per window, derives each from the pinned binary and the registered candidate, and adds two new rebuilds
that settle what the candidates got wrong. The node and the probes were never executed.

## Reasons

| Window | Bytes | Registered candidate differs in | Reason it stays partial |
| --- | ---: | --- | --- |
| `0x144dd50` `RawVecInner::finish_grow` | 134 | 2 B: the element size (shl 4 / shr 0x3c; node shl 6 / shr 0x3a) | The node specialises it to 64-byte, 8-aligned elements. The new rebuild has the right size and reproduces the only caller, `grow_one` 0x144dcf0, exactly, but two independent instructions come out in the other order (below). |
| `0x2c8dca0` `drop_in_place<ArcInner<Chan<T, _>>>` | 227 | 7 B: a 40-byte payload (block 0x520, frame 0x28) and the niche bound | The node's payload is 24 bytes (block 0x320 = 32 x 24 + 32; next pointer at +0x308; frame 0x18). The new tokio 1.53.1 rebuild with `Vec<u8>` differs only in an equivalent form of one signed comparison (below). |
| `0x15a9c50`, `0x174d9c0`, `0x2aa31b0` hyper `HttpConnector` call-future drop | 3 x 257 | 2 B each: the state-byte offset, node `+0xe98`, candidate `+0xd38` (RE-002-i3929-hyper-fork-tracing-log-census: crates.io hyper 0.14.16, the fork's base, with tokio 1.53.1) | The node's future is 0x160 bytes larger before its state byte. The connector is the private hyper fork (`z_forks/hyper-fork`), which is known to have changed its client code. The fork's source is not available, so the layout cannot be rebuilt. No hyper 0.14 source is on the build box either, and downloads are not allowed. |
| `0x22f3160` `Once::call_once_force` closure | 535 | 28 B in two spans | Both spans hold the same instructions in another order: four stores at +0xec..+0x105 and three loads at +0x1c5..+0x1d3. Nothing else differs outside relocation fields. |
| `0x29aef60` `HashMap Entry::or_default` | 766 | 15 B in one span | The same four instructions copy a 20-byte key in another order (+0x126..+0x137). The key and value types are first-party: the default value clones an `Arc` from a lazily set global and seeds a hasher. |

`records.json` holds the derived values: difference offsets, element and slot sizes, state offsets, and the
permuted instruction lists of both orders.

## New rebuilds

**finish_grow 0x144dd50.** `probe/finish_grow` grows one `Vec<[u64; 8]>` in an upstream crate. Its allocator is
the repository's vendored tikv-jemallocator 0.6.0, built over tikv-jemalloc-sys 0.6.1 (cfg `prefixed`) and libc
0.2.191. It is compiled with rustc 1.95.0 into bitcode rlibs (`-C linker-plugin-lto`, the flag cargo passes for
`lto = "thin"`) and linked with `-C lto=thin`.

- **grow_one:** the 88-byte `grow_one` is equal to the registered 0x144dcf0 outside its 8 relocation bytes. Its
  SHA-256 `b4eabdf6...` is that of the RE-002-node115-revm-alloy-wave18-census body.
- **finish_grow:** has the node's shifts and allocator calls (`_rjem_realloc`, `_rjem_malloc` through the GOT).
  It differs only at +0x26..+0x2d: the node has `or cl, al; mov r15d, 1`, the rebuild `mov r15d, 1; or cl, al`.
- **Variants tried:** the probe keeps `mov` first under every variant below.
  - codegen units 1, 2, 4 and 16;
  - `-C debuginfo` 1 and 2, `panic=abort`, PIC, `target-cpu=x86-64-v2`, `overflow-checks` off, fat LTO and `embed-bitcode` instead of linker-plugin LTO;
  - a second user of the element type through `reserve_exact`, `try_reserve`, `extend_from_slice`, `with_capacity`, `insert` and `VecDeque::push_back`;
  - element size 16.
- **Context:** the registered 16-byte candidate from the larger RE-002-node115-thinlto-wave2-census w2a build
  has the node's order. The order therefore depends on build context, not on the element size. That context
  is not identified.
- **Inference:** a second, non-cold user in the same crate (here `Vec::reserve`) is needed for `grow_amortized`
  to be inlined into `grow_one`, as in the node. With `push` alone, `grow_one` stays 38 bytes.

**Chan drop 0x2c8dca0.** `probe/chan` uses the tokio 1.53.1 recipe of RE-002-node115-tokio-mpsc-receivers-link.
That is the release whose `list::Rx::pop` is registered at the drop's callee 0x2cce7a0.

- **Result:** with a `Vec<u8>` payload, the drop equals the node except at +0x24 and +0x55.
  - Node: `movabs rbp, 0x8000000000000001; cmp rsi, rbp; jle exit`.
  - Rebuild: `movabs rbp, 0x8000000000000002; ...; jl exit`.
  - For signed 64-bit values, x <= C is equivalent to x < C + 1. Both leave the loop exactly on the two niche
    values (`Read::Closed`, `None`) of a capacity-niche payload.
- **Variants that give the same two bytes:** `String`, `PathBuf`, `OsString`, `Vec<i8>` and `Vec<bool>`, an
  unbounded channel, tokio 1.52.3, and opt-level 2. Opt-level s and 1 give other lengths.
- **Related cases:** RE-002-node115-tokio-niche-release-link leaves three receivers with the same 2-byte kind
  of difference. RE-008-node115-server-queues names this queue "external tx" with 24-byte elements; this
  packet derives the same size from the block constants.

## Reproduce

Run at the repository root, with Rust 1.95.0, Python 3 and Capstone. The Cargo cache must hold tokio 1.53.1
(`.crate` SHA-256 `202caea871b69668250d242070849eb495be178ed697a3e98aebce5bc81a0bed`) and the locked
dependencies of the two manifests named in build.sh. Nothing is downloaded.

```sh
p=research/work-items/RE-002-node115-partial-window-reasons
bash $p/build.sh work/pwr-a && python3 -B $p/rebuild.py work/pwr-a   # compiled bodies equal probes.bin
python3 -B $p/verify.py                                                 # offline; needs no build
(cd $p && sha256sum -c MANIFEST.sha256)
```

- **Vendored sources used:**
  - tikv-jemallocator-0.6.0 `src/lib.rs` `51a213a3...`, from `src/node115-risk-spot-keyed-refresh/vendor`;
  - tikv-jemalloc-sys `src/lib.rs` `faecbb28...`, from the same vendor directory;
  - libc-0.2.191 `src/lib.rs` `929ad684...`, from `src/net-utils/vendor`.
- **Determinism:** two independent builds (`work/i3/pkA`, `work/i3/pkB`) gave identical bodies (`offline.log`).

## verify.py

- **Recomputes from the binary and the registry:**
  - every target digest, and the comparison of each registered candidate (registry source, relocation pointer,
    `byte_progress.compare`);
  - the layout constants named above;
  - the single direct caller 0x144dd19 of 0x144dd50, which lies inside `grow_one` 0x144dcf0;
  - the probe comparisons.
- **Checks:** `records.json` must equal the recomputation.
- **Order classification:** splits target and candidate at their common instruction boundaries and joins
  adjacent differing segments. Each joined span must hold the same instruction multiset, with relocation
  bytes zeroed.
- **Controls:** 59 one-byte changes must be rejected. These are each byte of the three permuted candidate
  spans, plus three changed niche bounds or condition codes.

## Results and limitations

- **What is shown:** 7 windows (2,433 B) have a binary-derived reason for remaining partial. Two of them have
  rebuilds that correct the registered candidate's type size.
- **No registry change:**
  - The 0x144dd50 rebuild has 7 differing bytes against the candidate's 2.
  - The 0x2c8dca0 rebuild (2 bytes) remains partial.
  - Replacing the candidates would not qualify either window.
- **Unknowns:**
  - the build context that orders `or`/`mov` in finish_grow and the copies in 0x22f3160 and 0x29aef60;
  - what makes rustc/LLVM pick `sgt C` rather than `slt C + 1` for the Chan niche loop;
  - the original key, value and payload types;
  - the hyper fork source.

Next question: does a build of a crate that also instantiates 16-byte `finish_grow` copies (as w2a does)
change the `or`/`mov` order of the 64-byte copy? If so, the order depends on module contents, and a
whole-crate rebuild of the owner of `grow_one` 0x144dcf0 is the way to close it.
