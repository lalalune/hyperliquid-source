# RE-009 #11359 · Materializer release of the restart field pair

ABCI / storage, Linux x86-64 node #115, artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision f1429ce4a4d560d27e248bbbae0ee3080d3c3b6a.
The MIT [boxed candidate](../../RE-009-i3923-abci-ownership-erased-owner/boxed.rs)
is unchanged. The [staging study](../../RE-009-i3923-abci-ownership-unwind-staging/README.md)
attributes the inputs to +0x2758 and +0x2760. This comparison starts
at the direct call, independently checked at ELF VA 0x3c2f31b.

## Reproduce

From the repository root with Python 3.12.3, GNU binutils 2.42 and
rustc 1.95.0 on x86_64-unknown-linux-gnu. Static only.

~~~sh
mkdir -p work
b=research/work-items/RE-009-node115-i11359-a/restart-erased-body
python3 -B "$b/compare.py" >work/i11359-body
cmp "$b/offline.log" work/i11359-body
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence

offline.log records the exact compiler commands (temporary output
basenames), hashes, raw bodies, exception tables and relocation rows.
The original flags reproduce 104 bytes. Changing only LLVM's cold
callsite inline threshold to 1000 yields identical objects in two
builds. The cleanup now fits in the same function. This experimental
setting establishes a possible build, without recovering release flags.

## Implementation and comparison

Controller candidate for abci, release_owner, complete .text.release_owner
against FDE [0x3cf0200,0x3cf0287), RX file offset VA minus 4096.
One normalized-only window, zero raw-equal, zero unmatched in the
tuned build. 123/135 raw bytes and 123/123 outside actual object
relocations agree. Exclude only four bytes at each of +0x48 and +0x7b
(GOTPCREL release) and +0x83 (PLT32 _Unwind_Resume), all addends -4.
Both target release displacements reach 0x64df4a0 bound by RELATIVE
to 0x635de30. The PLT at 0x63f0a50 uses JUMP_SLOT 0x64ee178.
The 12-byte LSDA matches without masks, including the destructor
call at +0x1b protected by [24,29) with cleanup at 82 decimal.
Reject one bit flipped at each target byte separately, a missing
relocation and an altered landing pad.

## Results and limitations

The optional boxed trait object model is consistent with this helper.
Concrete vtable, allocator implementation, source CFI, final link and
whole ELF remain unproved. No gate or registry edit. Next compare
both inline restart drops to this complete helper across normal return
and unwind. No checkpoint or certificate validation is claimed.
