# RE-002 #3929 · HTTP response with out-of-line Box cleanup

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [HTTP comparison](../RE-002-node115-tokio-http-pairs/records.json) withheld
`0x15dfb80` because the compiled payload had 694 bytes versus 651 in the node.
With three final codegen units and default cold inlining, the same offline source
graph emits one 128-byte `http::Response<hyper::Body>` cleanup whose direct payload
has 651 bytes. The [checker](compare.py) requires the complete object section,
link map, relocation symbols and FDE for the wrapper and checks each of the six
direct helpers against its full target FDE. The prior 694-byte negative and the
other excluded wrapper at `0x2e89d20` (526-byte payload) remain unchanged.

## Result and limits

* 88/128 unlinked wrapper positions and 96/128 local executable positions match.
  All 88 non-relocation bytes agree. All ten 4-byte fields remain unresolved.
  All 88 one-byte mutations and ten omitted-field controls fail.
* The primary distinguishing edge in the 651-byte Body helper at `0x15dd730` is
  the out-of-line Box cleanup through field +570 to `0x15e7650`. The 43-byte
  helper agrees at all 39 literal positions. The four jump destinations relative
  to Body, repeated calls and the MPSC receiver's shared destructor and Arc slot
  agree structurally. The unwind import and panic text are checked separately.
* The call through Body +284 reaches `0x15e7b80`, a 1,357-byte MPSC destructor.
  This probe emits a 1,516-byte destructor at that second level. The direct
  wrapper result stops at its immediate callees.
* Separately, the 1,516-byte section matches 1,288 positions at `0x1714e50`
  and all bytes outside relocations. This is the deeper target in the four
  earlier response cases with mismatched MPSC extents. The alternate section
  does not fix the earlier links. The original observations are preserved in
  [records.json](records.json).
* No helper, original twin alias, or complete function receives new exact credit.
  No target operand was used to build or link the probe.

## Offline replay

Use Python 3 with pyelftools 0.33 and Capstone 5.0.7, GNU objdump, Rust 1.95.0,
the cached crates of the [HTTP packet](../RE-002-node115-tokio-http-pairs/)
and the Ubuntu 24.04 GCC 13.3.0-6ubuntu2~24.04.1 wrappers with binutils 2.42.
Set `u` to the toolchain bin directory. The Hyper 0.14.16 stream and H2 0.3.26
profiles use 64 and 256 units. The allocator enables stats and profiling.

```sh
packet=research/work-items/RE-002-node115-tokio-response-box
(cd "$packet" && sha256sum -c MANIFEST.sha256)
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
for root in work/response-box-a work/response-box-b; do
    python3 -B "$packet/compare.py" --target-dir "$root" --build
done
```

The original independent controls comprise a clean build and a separate root
using the retained HTTP dependency build. Both links had SHA-256
`418779bd9f226cc958fbb5613c446fb44962b990fd5b3b17c5c780b58eecf3a1`.
Use `--strict-local` without `--build` to verify the recorded metadata on
existing roots. Default replay checks new compiler objects against their own
link and requires the same stable comparisons and section bytes. The allocator
object hashes including path-dependent debug data were
`eea7cfd3f2b80a12538eee287ca0402cc74a370f8fde162f9a4bb6267f301ded` and
`aaab5de0f799c18d61b3ca3d0663f06d2bb4341e2084755c6b2a1abb9781a872`.
The allocator code and relocation metadata agree. No executable was run.
