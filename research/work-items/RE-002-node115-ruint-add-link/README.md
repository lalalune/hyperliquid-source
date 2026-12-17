# RE-002 · Four-limb overflowing addition

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Two previously unregistered complete FDEs match public `ruint::Uint<256,4>::overflowing_add` unmasked. Each is 49 bytes, SHA-256 `9b53b28d56b050e0fb3b421ec6eadfe83deb4d37b53dad0b4c3b0328190dcce4`, without any relocation. The 98-byte archive consists of compiler output in address order.

| FDE VA | Earlier target observation | Next aligned FDE |
| --- | --- | --- |
| 0x29fc880 | [Wide add carry](../RE-001-node115-wide-add-carry/) | 0x29fc8c0 |
| 0x4fb12f0 | [Four limb carry](../RE-001-node115-four-limb-carry/) | 0x4fb1330 |

The script compiles before opening the target, scans the entire text section for the compiled method and checks the matching extents with the actual unwind records. Both end at a return followed by 15 bytes of int3 padding and an independently placed 1,052-byte [ruint Debug](../RE-002-node115-ruint-serde-link/) body. Both +1 byte shift controls disagree at all 49 positions. The native store sequence updates four limbs and writes the carry to the extra byte. These are plausible dependency matches. Function ownership and the original release cannot be determined uniquely from the arithmetic.

## Build distinction

Both the MIT [ruint 1.18.0](https://crates.io/crates/ruint/1.18.0) and [1.21.1](https://crates.io/crates/ruint/1.21.1) archives supply the same result with their default features disabled. The two source probes compile unchanged upstream source. Only Rust 1.95.0, its sysroot and the MIT [ruint-macro 1.2.1](https://crates.io/crates/ruint-macro/1.2.1) are needed. Package SHA-256 values are pinned in the script.

* Ordinary optimization inlines both direct calls. The 102-byte caller is retained as negative evidence. To observe each separately named method, the script obtains its generated name from unoptimized LLVM IR and applies the LLVM `noinline` attribute to just those two monomorphizations on the second compilation. The compiler object relocation from each probe caller identifies its exact method. The named 256-bit body matches. The 255-bit body has 81 bytes with 50 differences including length. The specific intervention is an experiment and the original compiler flags are unknown.
* Separately, the ordinary compiler build of `local.rs` uses a private Rust adapter marked `#[inline(never)]` that simply returns the public call. No LLVM override is supplied. Its 256-bit body independently produces the same 49 bytes. The narrower adapter fails.
* Taking the unmodified method's address in `add.rs` yields a 52-byte body with 27 differences including length. The report retains all source probe bytes, symbols, hashes and difference counts. No source, target or registry bytes are patched. No shared library or whole-node comparison is implied.

## Replay

Use Python 3.12+ with pyelftools 0.33 and Rust 1.95.0. Place the three published `.crate` archives in the local Cargo cache or supply `--cache`. Both runs expand and compile in independent temporary directories. No captured executable runs.

```sh
set -e
packet=research/work-items/RE-002-node115-ruint-add-link
(cd "$packet" && sha256sum -c MANIFEST.sha256)
tmp=$(mktemp -d)
git show e8fba7168dcb004575c2aed553214b9ecfda1c14:research/byte-windows.json > "$tmp/registry.json"
python3 -B "$packet/rebuild.py" "$tmp/registry.json"
python3 -B "$packet/rebuild.py" "$tmp/registry.json"
```
