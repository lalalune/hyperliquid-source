# RE-011 · #3917 · File names of a set of paths

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE: `0x155ca60..0x155cd0e`, 686 bytes. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Observations

This is the loop that turns a set of path strings into a list of strings. For
each path it takes the last component. If there is none, or it is not UTF-8, it
takes the whole path. It copies the text into a new string and frees the path.
The vector collector `0x153f7b0` calls it at `0x153f873`. An
[earlier packet](../RE-002-node115-alloc-std-glue/) matched the collector and
left this function open: one test and one length check differed. Its record
stands as the state at that time.

## Reconstruction

The closure in [probe.rs](probe.rs) calls a generic helper in two steps. The
first uses `?` and returns an `Option`. The second falls back with
`unwrap_or_else`. The matched function
[`file_numbers`](../RE-012-i3927-node-runtime-dec24-wave23/) already uses the same
helper, and its source is taken from there. Written inline, in more than a
hundred forms, the closure did not match. So the node very likely shares this
helper between both functions. This is an inference. In test builds
the function matched with 8 and 16 codegen units and not with 1 to 4.

`words` is not in the node. It is a second user of the string set and gets no
credit.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-file-name-set
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/file-name-set
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of all 14 fields, what each
import and panic slot holds, and the calling instruction in the target. It
rejects every single-byte flip, each omitted or redirected field and a truncated
body. [Three tests](probe.rs) cover names, paths without one, and equal names in
small and large sets. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The window
  is relocation qualified.
- The memory functions are declared, not built. The tests use the system
  allocator.
- `from_utf8` and `from_utf8_mut` have one body in the node. The registered
  window there carries the second name.
- The caller of the set conversion was not looked for. The component is the one
  that the ownership list gives.
- All names are ours. Unwind records and exception tables were not compared.
