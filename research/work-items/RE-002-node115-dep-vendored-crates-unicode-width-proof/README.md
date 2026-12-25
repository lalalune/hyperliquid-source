# RE-002 #3929 · Unicode width in clap before/after help on #115

Change types: non-ui

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested checkout 2c805381113feb492106d1a1f7125d14f4204835 plus this packet.
The coordinator can upgrade existing foundation / vendored-crates row
`node115-i3929-p01clap-1648200` at 0x1648200..0x164838d from 337 to
397 equal bytes. This adds zero windows. Only this README, verifier,
offline log and manifest change.

## Proof of change

The [p01 object](../RE-002-i3929-p01-clap-parser-help/) left six callee
and one data reference outside its build. The [width comparison](../RE-002-clap-width-013/)
matched fixed bytes. Here the archived object bodies agree exactly with
each other, including all sixteen zero fields and relocation layouts.
The verifier parses the actual .eh_frame entry from the indexed FDE and
holds out the entire caller. For each symbol, relocation type and addend
it requires unanimous destination VAs from disjoint peer functions using
their signed displacements and distinct field addresses. The recorded
target operands in records.json are ignored. It evaluates S + A - P
with the resolved GOT slot, direct destination or PLT entry as S.
The log preserves source hex, full symbols, peer counts and sample field
VAs, relocation encodings and helper hashes. All 333 fixed bytes and
64 calculated bytes agree without masks. Four field bytes already agreed
in the unplaced object.

Eight local helper bodies agree with raw-equal catalogue hashes and names
after removing section prefixes and Rust legacy hash suffixes. The four
local GOT callees have RELATIVE bindings. memcpy uses GLOB_DAT and the
unwind PLT stub jumps through its named JUMP_SLOT. The two-byte c000
format literal is ambiguous in isolation. All 21 other references to that
object symbol select 0x43b857, consistent with [the data packet](../RE-002-clap-width-data/).

At 0x1648268 EDX is cleared before the indirect width call. Eighteen
peer fields predict slot 0x64e1d40, the unique GOT RELATIVE for
0x5d01bc0. Its full 821 bytes agree with the [placed public implementation](../RE-002-node115-unicode-width-link/).
The unsigned comparison against [r14+0x10] at 0x1648274 takes the
replacement and wrap_help path even at equality. Below the threshold,
a false pattern result skips both calls. We infer ordinary non-CJK
width and a wrap limit from the compatible source and register use.
The eventual indirect writer dispatch and exception handling remain
outside the behavior claim.

## Provenance and limits

[Inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) give no
version. The ELF has one vendor suffix each for lib.rs and tables.rs
at file offsets 0x4444e0 and 0x446cfd. The archived Rust 1.95.0 Linux
x86-64 ThinLTO release probe used opt-level 3, overflow checks, clap
2.34.0 without defaults and textwrap 0.11.0 from
[clap.lock](../RE-002-node115-clap-alloc-roles-link/clap.lock), with
unicode-width 0.1.13 from [build1](../RE-002-node115-vendor-census/build1/Cargo.lock)
(checksum 0336d538f7abc86d282a4189614dfaa90810dfc2c6f6427eaf88e16311dd225d).
This replays archived compiler output without a new build. The prior
0.1.14 control produced 394 bytes. Neither that difference nor this
placement uniquely identifies the private lock, features or fork history.
Peer symbol attribution depends on the archived relocation exports.
No whole-ELF, runtime or gate claim.

## Test results and runtime logs

From repository root with the FDE index present, Python 3.12, Capstone
5.0.7 and pyelftools 0.32, run the following static checks.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-unicode-width-proof
make doctor
make verify
python3 -B "$p/verify.py" > work/uw-replay.log
cmp "$p/offline.log" work/uw-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Verify exited 2 on the existing packet digest mismatch for
src/node115-agent-erase-state/nonce.rs. Before Boat refreshed main,
f7af0efa5b failed on ../../../tools/node115_lu_bintableinit_caller_6sites.py.
[Offline replay](offline.log) passed including independent one-bit
corruptions of the width GOT displacement and unsigned branch opcode.
No captured binary ran. Full suite and PR checks stay with integration.
