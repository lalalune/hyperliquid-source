# RE-002 #3929 · Hyper mpsc sender cleanup

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The original same-extent census has 28 cleanup functions of 233 bytes each. Every original candidate differs at offsets 100 through 105 outside the six relocation fields. The paired build reuses the published Hyper 0.14.29 harness of RE-002-i3929-h2-tracing-log-census and the two-package lockfile change in RE-002-node115-tokio-h2-atomic-waker. The lockfiles differ only in the version and checksum entries for futures-core and futures-channel. The earlier 0.3.34 build emits a zeroing exchange in the waker release. Version 0.3.31 emits the locked AND that clears the wake bit in the capture.

## Two independently emitted methods

Hyper uses a sender of `Result<Bytes, hyper::Error>` for body data and a sender of `Infallible` for connection lifetime. The compiler emitted separate named drop sections. Their instruction bytes before linking are identical, but the symbols in their relocation tables differ. The replay follows those symbols through the local executable and compares the referenced Arc cleanup bodies separately to the corresponding destinations from the capture.

| Typed section | Sites | First GOT slot | Arc cleanup lengths | Non-relocation agreement |
|---|---:|---|---|---:|
| Body | 14 | 0x64dfda8 | 337 and 107 | 2,926 / 2,926 |
| Infallible | 12 | 0x64dfd98 | 275 and 107 | 2,508 / 2,508 |

Both methods have the same second GOT slot at 0x64dfdb0. Each repeats its pair on the unwinding path. For each typed section, all six target destinations must agree across the sites attributed to that section. Substitution of the other sender type fails the first Arc cleanup extent. The two offsets in `bodies.bin` correspond to these independently emitted sections. The local executable and object symbols and every matched source copy are retained in `local.json`.

The 26 candidates cover 6,058 bytes. Their unmodified compiler sections agree on 5,439 raw bytes, up from 5,283. All 156 four-byte fields remain unresolved, and none of the complete bodies is raw-equal. The operand observations classify the two methods only. No target-derived operand enters either compiler section.

Two additional sites at 0x2a9cbf0 and 0x2e71740 use a different first GOT slot, 0x64e6fb0. The latter also has a different second slot, 0x64e89c8. Both reach 337- and 107-byte helpers of the same code shape, and the unlinked candidates agree on 418 of 466 raw bytes. Their separate destination vectors preclude reuse of the primary sections for registration. They remain in `withheld` with the failed 0.3.34 comparisons.

## Offline checks

With rustc 1.95.0, cached Cargo packages, GNU readelf, Python 3, Capstone and pyelftools, run from the repository root

```sh
packet=research/work-items/RE-002-node115-tokio-futures-senders
scratch=$(mktemp -d)
for tag in a b
do
    python3 -B "$packet/compare.py" --target-dir "$scratch/active-$tag" \
        --negative-dir "$scratch/control-$tag" --build
done
(cd "$packet" && sha256sum -c MANIFEST.sha256)
```

The retained replay uses two independent 0.3.31 compiler roots and a shared 0.3.34 negative build. The script checks each local link against the objects from that build, all 28 target FDEs, both typed Arc cleanup paths, 5,852 individual non-relocation byte flips and 168 omitted fields. Use `--strict-local` to require identical build-specific metadata or `--output-dir` to export a fresh comparison. No captured or compiled executable was run.
