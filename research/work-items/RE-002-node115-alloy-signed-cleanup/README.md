# RE-002 #11389 · Signed transaction cleanup

Linux x86-64 node #115 at `artifacts/node/115/hl-node` has SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the signed cleanup functions be compiled with the right field offsets
and placed using only outside references?

| ELF start | Compiler specialization | Prior equal | Compiler equal | Placed equal |
|---|---|---:|---:|---:|
| 0x1718220 | Signed<TxEip7702> | 235 | 235 | 279 / 279 |
| 0x176bce0 | Signed<TxEip4844> | 77 | 79 | 113 / 113 |

The baseline is `a36dd65e75a1e806415596d785c67d3a2c53ac6b`. The first
compiler body is identical to the [earlier layout model](../RE-002-i11389-four-drop-partials/).
The [earlier second candidate](../RE-002-i3929-harness-same-extent-census/)
used a signed EIP-7702 specialization. It loaded the Once status at +0x128
in both normal and unwind paths. The published EIP-4844 type gives +0x138
at both instructions. Taking the drop function pointer keeps this 113-byte
function separate. Both candidates use the project's [allocator ABI probe](../RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs).
Each compiler body has one equal-length .text FDE with the same bytes
outside compiler relocations in this image.

## Link evidence and limits

[rebuild.py](rebuild.py) checks the two complete Rust sections, then
resolves their fields twice, with both measured FDEs filled with zeroes
and then with 0xff. Both plans must agree. No captured field bytes are
used as input to the placement.

* The allocator and panic addresses are hypotheses from the
  [allocation](../RE-002-node115-alloc-vector-link/) and
  [sysroot](../RE-002-node115-sysroot-call-link/) work. Replay pins
  each helper by its complete FDE and SHA-256 and requires one RELATIVE
  GOT binding. The _Unwind_Resume trampoline follows the named JUMP_SLOT.
* The unsigned transaction cleanup has 15 whole-function matches after
  allocator placement. The nearest to 0x176bce0 is the 178-byte
  [existing child](../RE-002-node115-wave20-alloc-panic-link/) at
  0x176c1a0. All 14 other choices fail the signed comparison.
* The compiler's invalid Once state message and file, line and column
  occur repeatedly. Among 281 outside calls to the panic formatter,
  the nearest compatible call on each side must agree on the literal
  and descriptor. At 0x1718220 the two witnesses are 0x17181f0 and
  0x1718be1. At 0x176bce0 they are 0x176bcb0 and 0x176bd7d.
  Exchanging either member between these pairs fails all four controls.
* Each of 20 compiler fields is initially zero, has addend −4 and
  receives the signed displacement to the inferred destination.
  Shifting each destination separately and corrupting each of 312
  compiler literals separately always breaks full equality.

[Raw compiler bytes](input.bin), [placed bytes](linked.bin) and
[comparisons and bindings](records.json) are separate. The unlinked
count includes two zero bytes in relocation fields. The 392 placed bytes
agree with no masks. The proximity choices are empirical and the probe
uses the observed layout. Concrete type identity, release versions,
a unique link layout and whole-ELF equivalence remain open.

## Reproduce offline

Use rustc 1.95.0, a populated Cargo cache for the supplied lock,
Python 3 and pyelftools. The two runs in [offline.log](offline.log)
used fresh directories. Only compiler tools and static readers run.

```sh
p=research/work-items/RE-002-node115-alloy-signed-cleanup
mkdir -p work
out=$(mktemp -d "$PWD/work/signed-cleanup.XXXXXXXX")
bash "$p/build.sh" "$out/build"
python3 -B "$p/rebuild.py" "$out/build"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The independent probe and replay are MIT. The locked dependencies retain
their original licenses, including Alloy under MIT or Apache-2.0, bytes
under MIT and the Rust standard library under MIT or Apache-2.0.
