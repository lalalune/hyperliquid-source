# RE-002 · Linux process methods from sysinfo 0.29.11

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [code file](linked-code.bin) contains 27 exact functions totaling
20,333 bytes. Before linkage 19,160 bytes agreed. Nineteen upgrades
preserve the registry IDs, extents and original compiler section
hashes. Eight additions represent 2,709 rust-core bytes at 0x5cb3710,
0x5cb3cb0, 0x5cb3df0, 0x5cb4180, 0x5cb4250, 0x5cb4290, 0x5cb4580
and 0x5cb4780. Every function has a complete .text FDE. The
[shared compiler probe](../RE-002-node115-sysinfo-start-link/probe/src/main.rs)
uses the pinned sysinfo archive and its [MIT notice](../RE-002-node115-sysinfo-start-link/sysinfo-LICENSE).

All 31 FDEs across 0x5cb3710..0x5cb89c0 match, with four earlier
matches credited only once. The [aligned text](linked-text.bin) joins
the previous CPU image for a total of 78 FDEs and 49,056 bytes at
0x5caca20..0x5cb89c0, including 623 bytes of linker padding.

## Evidence

* The [script](rebuild.py) uses the adjacent CPU name pointer table to
  locate fifteen ordered source coordinates, including process.rs.
  Two [53-entry switches](linked-jump.bin) occupy the gap from the CPU
  switches through the next live string block. An external single-byte
  literal in CGU 13 uses the run through the network statistics names.
  Merged word addresses are bounded by the prior 8-byte pool and
  the shared floating-point constant for 100.
* Helper copies are placed with aligned groups in their source units,
  independent of caller operands. A separately linked Clap usage
  function identifies the String growth GOT slot. The readlink
  formatter uses the earlier exact std method and its name. Identical
  124-byte Vec drop methods at 0x5cb4080 and 0x5cb4100 are represented
  as aliases. Source order predicts the PathBuf and String calls.
  Both exchanged assignments fail the complete callers. The helpers'
  own bytes cannot distinguish their types.
* Process::new uses the RandomState KEYS TLS variable. One disjoint
  panic counter FDE supplies an independent witness. Exactly one of
  203 aligned TLS placements matches. The next 24-byte section starts
  at offset 3376. Rust LLD regenerates the GOTTPOFF relaxation and a
  shifted load under the same TLS geometry.
* The [raw report](linked-comparison.json) records 367 individual
  field shifts for the 27 matches, nine shifts and a one-byte XOR for
  previously covered functions, 1,373 alternative placements and 106
  changed switch entries. All fail. Relocation positions are omitted
  only during candidate search. The final comparisons are unmasked.
  Neither the captured node nor the probe ran. This does not identify
  every original generic type or establish full crate or ELF equivalence.

## Offline reproduction

Follow the [CPU build commands](../RE-002-node115-sysinfo-start-link/README.md#offline-reproduction)
through the locked compilation step. Keep the three snapshot files,
the shared target directory and cache path. Rust 1.95.0 with its
x86_64-unknown-linux-gnu sysroot, GNU as, LLD and Python 3.14 with
pyelftools 0.33 were used. Two independent target directories produced
the [same output](offline.log).

```sh
p=research/work-items/RE-002-node115-sysinfo-process-link
python3 -B "$p/rebuild.py" --target-dir "$CARGO_TARGET_DIR" --registry "$d/base.json" --latest "$d/latest.json" --snapshot "$d/snapshot.json" --crate "$cache/tokio-1.53.1.crate"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
