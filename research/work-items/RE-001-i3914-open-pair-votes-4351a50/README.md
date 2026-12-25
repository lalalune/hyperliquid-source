# RE-001 · #3914 · Open votes of one voter, two voter kinds

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE, `0x4351a50..0x4351ddd` (909 bytes), component `l1-shared`. Addresses are ELF VAs. Static comparison only; no
captured executable ran. No gate change.

## Observations

- The only direct call is at `0x368f4a5` in the signature tracker add `0x368eeb0`. It refuses a new vote when the
  returned count exceeds 2,199 ([caller packet](../RE-010-node115-signature-tracker-pair-add/)).
- The body walks the tracker entries and, in each open entry, the votes. The first byte of the voter selects one of two
  maps at `+0x0` and `+0x20` of a 64-byte vote row; the key is the 20 bytes that follow. Both kinds use the same ring search
  `0x4555910` and the same tree search `0x35be600`.
- The nine relocation fields have the types and roles of the three one-kind counters `0x4352850`, `0x4353290` and
  `0x4353610`. The two panic locations are the same.

## Reconstruction

[probe.rs](probe.rs) has the generic counter of [the packet of those counters](../RE-011-i3917-bridge-open-vote-counts/),
unchanged, for a tracker without a key or a voted value and with two 20-byte voter kinds. All 873 bytes outside relocation
fields are equal; 874 of 909 bytes are equal before the fields are filled. The caller packet had this function as an open
callee with a stand-in of 2,426 bytes.

The entry point has the component of its caller. That is an inference; the function itself names no source file of the node.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-001-i3914-open-pair-votes-4351a50
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/open-pair-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It checks type, addend, symbol and destination of
each field, the GOT slots, both panic locations and the calling instruction. It rejects every single-byte flip, each omitted or
redirected field and a truncated body. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The window is relocation qualified.
- The build options (ThinLTO import limit 60, no `#[inline]` on the map iterator) are those of the earlier packet. With limits
  75 and 100, or with `#[inline]` on `size_hint`, the size differs from 909.
- All names are ours. The unwind record is compared in [the data packet](../RE-001-i3914-l1-shared-data-objects/).
