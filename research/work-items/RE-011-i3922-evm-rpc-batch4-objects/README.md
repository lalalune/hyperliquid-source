# RE-011 #3922 · Object capture of the identity-batch-4 build

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Lead lane of evm-rpc. This packet registers no code windows. It keeps
the compiled objects of the existing
[identity-batch-4](../RE-011-node115-evm-rpc-identity-batch-4/README.md)
harness (method registration builder and its callbacks), so that the
data those 32 registered windows read can be compared in
[RE-011-i3922-evm-rpc-harness-data](../RE-011-i3922-evm-rpc-harness-data/README.md).

## Build

[build.sh](build.sh) NEW_DIRECTORY repeats the batch-4 build
(`src/evm-rpc/src/registration.rs`, `method_router.rs`, batch-4
`harness.rs`, Cargo.toml and Cargo.lock; rustc 1.95.0, edition 2021, -O,
overflow checks, one codegen unit, ThinLTO, save-temps) and runs
[extract.py](extract.py) on the post-LTO object with
[addresses.txt](addresses.txt), the 32 node115 windows whose source is
batch-4. extract.py, link.py, target.py and verify.py are copies of
the method-map packet tools (`RE-011-i3922-evm-rpc-method-map-insert`).

objects.bin holds the section bytes with relocation fields zero, as
rustc left them; objects.json lists the 125 sections (58 code).
The committed files come from a first build by the same commands;
build.sh in a fresh directory gave identical objects.bin and
objects.json ([offline.log](offline.log)).

## Placement

[verify.py](verify.py) places every compiled function on its window
offline and writes [records.json](records.json): 32 of 32 functions
(7,776 bytes), 344 relocations: 83 equal, 32 differ, 229 open. No
function has every reference equal, so this packet makes no code-window
claim. Controls: a call reference moved by eight bytes, one code byte
changed and two data references swapped each lose a function.

## Reproduce

    python3 research/work-items/RE-011-i3922-evm-rpc-batch4-objects/verify.py
    research/work-items/RE-011-i3922-evm-rpc-batch4-objects/build.sh "$TMPDIR/b4"
    cmp "$TMPDIR/b4/out/objects.bin" research/work-items/RE-011-i3922-evm-rpc-batch4-objects/objects.bin
