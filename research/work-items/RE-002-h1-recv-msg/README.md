# RE-002 #3929 · Hyper Client::recv_msg at 0x16cae70

Foundation allocation, vendored-crates, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b18f68971b. Static analysis only. Can a consumer that boxes
Hyper errors reproduce the remaining cleanup instruction in the
[near comparison](../RE-002-i3929-p01-hyper-fork-near/)?

## Observation

The ELF VA interval [0x16cae70, 0x16cb526) is a complete FDE. The
ThinLTO STT_FUNC is 1,718 bytes. Two clean builds per variant agree.
recv.bin holds the unlinked positive body. It matches 1,537 raw bytes
and all 1,502 bytes outside 54 four-byte PC32, PLT32 or GOTPCREL fields.
The object has zeros there. The CFI matches after trailing zero padding
and the 156 emitted LSDA bytes agree. Shifting the comparison one byte,
flipping the first bit or removing the first field rejects the match.

The POST control propagates the request error via Rust's question mark
operator. It reproduces the old digest, 1,536 raw equal and one fixed
difference at +1636. The positive POST uses a probe-only generic Client
method in client/client.rs to box the same error. Neither variant edits
dispatch.rs. At +1635 the object changes from 48 8b 7c 24 08 to
48 8d 7c 24 08, passing the address of the stack slot. This is the
only changed byte in the unlinked caller. The e8 a3 2b 00 00 call
at 0x16cb4d8 enters 0x16ce080. Both compiler referents are 179 bytes.
The control fails at +9 in the drop, while the positive referent
agrees on 159/159 fixed bytes. The comparison follows the actual
section reference at +1641, including object locality.

Three direct calls from the 10,368-byte FDE at 0x16d05d0 enter
recv_msg at sites 0x16d208c, 0x16d20ca and 0x16d2613. The compiled
poll_catch has three calls but spans 10,302 bytes. records.json
contains the fields, decoded destinations and helper comparisons.
Of 14 distinct direct callees compared, 11 qualify. Callback drop
0x16cce60 is 301 vs 273 bytes, Callback::send 0x16d3680 is 230 vs
1,470, and Body drop 0x16ce360 differs starting at +244 of 694.
The tracing get_default call and external/GOT referents remain
outside that count.

## Data and limits

The adapter's error vtable and Display upcast table have the same
unrelocated contents as 0x640a088 and 0x640a068. They share the
drop referenced by recv_msg. The only two R_X86_64_RELATIVE addends
equal to 0x16ce080 are their first slots. The upcast pointer at +40
leads to the shorter table.

| Error table offset | Target VA | Observation |
| ---: | --- | --- |
| 24 | 0x2e85b70 | Debug, 459 fixed equal |
| 32 | 0x2e85d70 | Display, 114 fixed equal, same symbol as recv_msg +1200 |
| 48, 72 | 0x16d0440, 0x1741480 | source and cause, identical 17-byte bodies |
| 56 | 0x16cff50 | type_id, 10 fixed equal, different 16-byte constant |
| 64 | 0x16cfe90 | description, 9 fixed equal and same 40-byte string |
| 80 | 0x16cfee0 | provide, one-byte return |

The TypeId load points to 0x451b10, bytes
`936c04cb5d074c19d7715ab803c6ca9e`. The build emits
`1e750c99194313c370484ef2a8d16480`. This blocks data identity.
The cancellation, want panic and FieldSet literals agree. The
tracing callsite links back from its metadata and names dispatch.rs
line 619. Location suffixes and line/column values agree at 619/29
and want/src/lib.rs 164/18, with different path prefixes. The
Arguments table at 0x6409dd8 points to 0x5d00090.

The adapter tests a way to keep the pointer ABI through a vtable.
Its presence in the node, exact private source, crate graph and
production CGU settings remain unknown. No helper, twin, vtable,
caller or gate credit. Final placement, recursive closure, CIE,
personality and independent LSDA ends remain open. Next compare
the TypeId against a build with default package CGU settings.

## Reproduce

From the repository root prepare work/i11tls through the
[tls-only-probe.patch step](../RE-002-h2-client-eos/#reproduce).
This uses the locked MIT Hyper 0.14.16 and hyper-tls 0.5.0 probe,
its inferred fork changes, h2 0.3.26, Tokio 1.53.1, tracing with log,
jemalloc, release ThinLTO, overflow checks and strip=symbols.
Use fresh source and output directories. No probe or node is run.

```sh
p=research/work-items/RE-002-h1-recv-msg
cp -R work/i11tls work/i14post
patch -d work/i14post -p1 <"$p/post.patch"
cp -R work/i14post work/i14adapter
patch -d work/i14adapter -p1 <"$p/adapter.patch"
export CARGO_BUILD_JOBS=5 RUSTFLAGS="-C save-temps"
for name in post adapter; do
  for copy in a b; do
    cargo +1.95.0 build --locked --offline --release --manifest-path "work/i14$name/Cargo.toml" --target-dir "work/i14$name-$copy" --config profile.release.package.hl_hf_probe.codegen-units=5 --config profile.release.package.h2.codegen-units=8
  done
done
python3 "$p/recv.py"
python3 "$p/register.py"
python3 -m unittest tests.test_i3929_p01_hyper_fork_near_115
make verify catalogue-check
```

offline.log records versions, hashes and results. To regenerate use
recv.py --write, register.py --apply and make catalogue. The original
failure remains under prior_candidate and the registration test
rechecks it after checking the new comparison.
