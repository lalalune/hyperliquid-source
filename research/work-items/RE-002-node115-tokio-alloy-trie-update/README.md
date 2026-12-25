# RE-002 · Three Alloy HashBuilder update and mask-resize pairs

The six complete FDEs below agree on **68,085 / 68,085 bytes** under the
observed node #115 layout, including 1,101 compiler relocation fields.
The only ELF is Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This adds 3,890 raw-equal bytes over the corresponding registrations at
`aa0e84d1eb6b4ad7e2ea094f56f4d26656da6516`.

| FDE start | Method | Equal before link | Linked bytes, all equal | Fields |
| --- | --- | ---: | ---: | ---: |
| `0x141f730` | resize_masks | 965 | 1,027 | 16 |
| `0x141ff10` | update | 20,307 | 21,668 | 351 |
| `0x14413e0` | resize_masks | 967 | 1,027 | 16 |
| `0x1441bc0` | update | 20,347 | 21,668 | 351 |
| `0x5bc6520` | resize_masks | 979 | 1,027 | 16 |
| `0x5bc6d00` | update | 20,630 | 21,668 | 351 |
| Total | | 64,195 | 68,085 | 1,101 |

The [published Alloy trie probe](../RE-002-i3929-p01-alloy-trie-update/README.md)
was compiled twice in independent roots with its original locked graph.
The update section reproduces the prior compiler digest. The fresh
[input sections](input.bin) agree on all 63,681 bytes outside the compiler
fields and 514 bytes inside them. The [linked sections](linked.bin) are
unmodified rust-lld output. [links.json](links.json) records all offsets,
addresses, addends, original raw misses and controls.

## Layout evidence

* The checker locates three update FDEs by replacing all candidate fields
  with 00 and again with ff. Of four compatible mask-resize functions, it
  uses the nearest one to each matched update. The fourth group has a
  different update specialization and receives no credit.
* Concatenating 20 compiler string sections in object order gives a
  547-byte sequence found in exactly three places. A corresponding run
  of 56 records spans 1,472 bytes. It includes 41 source locations checked
  by crate-relative suffix, line and column. Only the path lengths are
  adjusted to compare those file-backed descriptors. A leading 32-byte
  unrelated table does not recur with the run and is excluded from this
  data model. These checks do not credit the data or pointer targets.
* The checker resolves 17 tracing callsites through two-way metadata
  references, target strings, source lines, metadata structure and names.
  File names in the event labels are remapped with the same source suffix
  check. The MAX_LEVEL data anchor comes from the pinned
  [HTTP stack comparison](../RE-002-i3929-elf-http-stack-locations/check.py).
  Its eight bytes also reproduce the compiler initializer.
* [Registered helper anchors](anchors.json) come from
  `7d2f6c337ac86e8b3f242831feb0dd7fcb25b2db` and
  `504e51cc9ddaea02a126e6725826e4251cdb4758`. They constrain the link by
  existing labels and FDE digests. Repeated families follow the order of
  the three update groups. The two dispatcher specializations are
  distinguished by whether the compiler emitted the 448-byte variant.
  The two integer Display slots share one destination. The slot closer
  to the tracing level slot is selected.
* A first placement selected the nearest Arc drop to each update entry.
  This failed at offsets 16,772 and 16,773 in `0x1441bc0`. The retained
  map replaces a BranchNodeCompact with an Arc-backed hash list. Selecting
  the Arc helper nearest each group's BranchNodeCompact constructor gives
  the observed slot in all three copies. The checker reproduces the failed
  placement as a separate link.

These layout choices were made with knowledge of earlier target
observations. The observed destination layout is an input to this
experiment. No target code bytes are supplied to the linker. A matching
reference does not establish the body of that callee. The earlier
differences in tracing, dispatcher, reserve and insert helpers remain
separate. No whole-crate, full-ELF or completion gate changes.

## Offline replay

Use a populated Cargo cache for the locked probe, Rust 1.95.0, the Linux
x86-64 C toolchain with GNU as, Python with assertions, Capstone and
pyelftools. The checker imports the pinned
[helper scanner](../RE-002-node115-tokio-alloy-trie-helpers/check.py) and
[link projection](../RE-002-node115-tokio-alloy-trie-link/project.py).
From the repository root run the following.

```sh
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-trie-update
h=research/work-items/RE-002-i3929-p01-alloy-trie-update/harness
(cd "$p" && sha256sum -c MANIFEST.sha256)
mkdir -p work
out=$(mktemp -d "$PWD/work/trie-update.XXXXXXXX")
for k in first second
do
    cp -a "$h" "$out/$k"
    CFLAGS=-g0 CARGO_INCREMENTAL=0 CARGO_TARGET_DIR="$out/$k-target" \
        RUSTFLAGS="-C save-temps" cargo +1.95.0 build -j2 --release --locked --offline \
        --manifest-path "$out/$k/Cargo.toml"
    python3 -B "$p/check.py" "$out/$k-target/release/deps" "$out/$k-link"
done
cmp "$out/first-link/placed/normal" "$out/second-link/placed/normal"
```

Both builds gave identical linked ELFs and reports. The output directory
retains `raw-symbols.json` with compiler-local suffixes. After all checks
the shared report drops numeric `.llvm.` suffixes in symbol names only.
No source or target instruction field is normalized in the final
comparison. [offline.log](offline.log) records 68,085 rejected byte flips,
12 rejected one-byte shifts, 1,101 misplaced link fields and 291 incorrect
pool references. The node, Cargo probe executable and linker outputs
were never executed.
