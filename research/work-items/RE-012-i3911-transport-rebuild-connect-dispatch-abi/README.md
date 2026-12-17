# RE-012 #3911: connect poll indirect copies and timeout dispatch ABI

Component: transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Parent commit: `57d589960f89bd19d1a28a48d13f7b7b8d037606`.
This is additional static helper/ABI evidence, not new Rust compilation or
function identity. It leaves prior packets, registries and gates unchanged.

## Missing proof resolved

The [prior call partition](../RE-012-i3911-transport-rebuild-connect-call-partition/README.md)
left seven calls opaque and suggested excluding tag 3 from the completion
guard domain. This packet resolves six of those calls and shows why that
particular domain restriction is incorrect for native timeout completion.

Six register calls load the same slot as seven direct RIP-relative calls.
The native slot `0x64df508` has an actual R_X86_64_GLOB_DAT relocation naming
`memcpy`. Native register-call sites are `0x5ab275c`, `0x5ab277c`,
`0x5ab2808`, `0x5ab2822`, `0x5ab29a8`, and `0x5ab2a1f`.
Their EDX lengths are respectively 232, 232, 240, 624, 240 and 352 bytes.
The retained compiler output has the same six lengths and a single slot that
joins its seven direct copy calls. This extends destination-class reasoning
from 46 to 52 of 53 calls per body; it does not identify the source slot's
symbol without its original linked ELF, or prove any helper implementation.

The remaining indirect call at `0x5ab2d7d` is specifically an object dispatch:
the preceding guard requires `r14d == 2`, `rax = [r13]`, and
`rdi = r13`, followed by `call [rax]`. Its pointer expression is
`load64(load64(r13))`, not a GOT/RIP-relative slot. The local ABI is now
explicit; the concrete error-object vtable and its destructor targets remain
unresolved. The block lies in the cleanup tail; its exception-table ingress
is not established by this packet.

## Completion routing

The branch-only replay starts after the connector's result-tag load
(native `0x5ab2a8a`, source +`0x404`). It follows decoded instructions to
pending, stream-replacement or error-cleanup entry, abstracting every call.
For supplied tags 0, 1, 2 and 3, both possible delay-poll AL results give the
same routing on both sides:

| Connector tag | Delay AL | Native and retained source route |
| --- | --- | --- |
| 0 or 1 | either (delay not polled) | replace stream |
| 2 | either (delay not polled) | keep stream / error cleanup |
| 3 | nonzero | pending |
| 3 | zero | keep stream / timeout error cleanup |

Native timeout preserves tag 3 through formatting, jumps
`0x5ab2b59 -> 0x5ab2be4`, and reaches `cmp r14d,2; jae` at
`0x5ab2bf9`. The source preserves the same tag but jumps
`+0x4e8 -> +0x58e`, bypassing `cmp r14d,2; jne` at +`0x588`.
Thus comparing only the two final guards at tag 3 invents a source path
that its timeout arm does not take. No tag rewrite to 2 is needed.

This establishes branch routing under the supplied tag/ABI assumptions,
not full behavior equivalence. Tags 4, 0x7fffffff and 0xffffffff still
route differently. Counterfactual values 0x100000000, 0x100000002 and
0x100000003 retain the important distinction between the first 64-bit
comparison and later 32-bit comparisons. They are controls, not evidence
that malformed tags can arise. Proving the connector/stream constructor
only produces the intended tag domain remains open.

## Evidence and method

[records.json](records.json) contains exact instruction bytes at copy loads
and calls, whole span hashes, copy-slot joins, the dynamic relocation, three
four-entry native state tables, and all 20 branch traces.
[observations.txt](observations.txt) contains short original instruction
excerpts. Coordinates are native ELF virtual addresses or source offsets
from an unknown original linked base. No masks, patches to the artifact,
truncation or byte transplantation are used.

The replay authenticates the whole node, decodes its real
`.eh_frame` FDE `0x5ab2680..0x5ab2e59`, and completely decodes its 2,009
bytes plus the 2,066-byte archived compiler body. The latter is authenticated
by SHA-256 `232768be2cec20fa11a7129aac2e69752e66e61b5ea5702333655bbfdb563905`.
It comes unchanged from the prior connect-poll packet, not a fresh build.

For each register call the checker finds the last register definition,
requires a RIP-slot load, rejects intervening register writes or branches,
and checks no direct branch enters the span's interior. Native valid-state
dispatch table entries (states 0..3) are also checked for interior ingress
and instruction boundaries. Source dispatch-table bytes are unavailable,
so its proof is local to entry through the recorded load. Calls are assumed
to preserve R14/R15 under x86-64 SysV ABI. The branch replay invalidates flags
at calls and flag writes; each traversed branch requires a known comparison.
It does not model payload memory, unwinding, helper side effects, or invalid
coroutine-state dispatch.

Eight negative controls change six copy-load displacement fields (three per
body) and two branch operands/opcodes. The former must split the slot class;
the latter must incorrectly route timeout to replacement. Twenty supplied
tag/delay combinations include valid-domain, boundary and high-word controls.

## Replay and verification

From the repository root on Linux with Python, Capstone and pyelftools:

```sh
p=research/work-items/RE-012-i3911-transport-rebuild-connect-dispatch-abi
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates records/excerpts; ordinary replay compares them exactly.
[verification.txt](verification.txt) records commands, results, versions and
the offline build failure. Only static captured-artifact reads and offline
checks are performed. No captured code, sockets, services or chain activity
are run.

Fresh compilation was retried with Rust 1.95.0, two jobs, --offline --locked,
and the existing driver manifest; it still fails because the local crates.io
index cannot resolve tokio. No dependencies or lockfiles were modified.
The helper's single-command form avoided a local controller heredoc temporary
file failure (`no space left on device`); the remote checkout has free space.
This did not require tooling changes.

Current-main overlap was checked after the one authorized fetch using git
diff, without updating the checkout. Its changed paths contained no transport,
net-utils, tcp-client, connect-poll or client-deadline path. The seed catalogue
has no inferred address seeds; transport's reviewed registry retains both
connect and write as extent mismatches.

## Remaining gaps

No new Rust build, complete 23-class callee identity, source relocation table,
producer-domain proof, unwind/LSDA proof, original crate partition or whole
ELF identity is claimed. The 2,009-versus-2,066-byte mismatch remains.
Next: bind the tag-2 object's producer to its vtable, and prove the connector
constructor's successful tag domain before promoting this local routing
result to a semantic equivalence claim. No full-scope gate is requested.
