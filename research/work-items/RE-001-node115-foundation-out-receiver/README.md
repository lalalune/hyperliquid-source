# RE-001 #3906 | Teardown of the out_recver capture at offset zero

Foundation dependency, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison in `artifacts/node/115/hl-node`, ELF VAs, reference
tree e63905d80d with the sibling foundation header-index comparator.
New code MIT. One dependency window. No gate change.

## Observations

The [launch teardown](../RE-001-node115-foundation-launch-drops/) tests
the byte at +0x220. State 3 calls 0x5a572a0 at 0x5a5cd2a, state 0 at
0x5a5cd40. Both pass the capture base. This resolves one of the two
opaque fields on those paths. The complete .text FDE is
[0x5a572a0, 0x5a574c1).

The first pointer supplies the flag at +0x1b8, the word at +0x1c0
whose low bit is set and the waiter structure at +0x188. After the
notify call, bit 1 is set in the word at +0x110 by compare-exchange.
A prior zero can lead to an indirect call through +0x18.
Both drain loops call 0x5819d10 with +0x1a0 and +0x80. For a first
word at most 0x8000000000000007 unsigned they atomically subtract
two at +0x1c0, branching to abort on borrow. They recheck the tag
before calling 0x5a4cfe0. An exceptional path passes a stack guard
to 0x5a472b0. Normal and exceptional paths release the first pointer
and the distinct Arc at capture +8, through slots 0x64e72e0 and
0x64e6eb0 respectively.

## Reproduce

Use Linux x86-64, Rust/Cargo 1.95.0, Python 3, pyelftools 0.33,
binutils and Bash from repository root. Only the initial fetch may
need network access. No built or captured program runs.

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-sender-arc-drop-bytes/Cargo.toml
d=research/work-items/RE-001-node115-foundation-out-receiver
python3 "$d/check.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a572a0 --stop-address=0x5a574c1 artifacts/node/115/hl-node
```

[Build](build.sh) checks the sender probe manifest and pins vendored
Tokio 1.53.1 and the unmodified [RE-008 batch 17 message model](../RE-008-node115-consensus-identity-batch-17/source/messages.rs).
The latter supplies the channel users in an upstream crate.
[main.rs](main.rs) retains the drop of an UnboundedReceiver plus shared
atomic counter. This is an inferred layout. Two codegen units, ThinLTO,
rotation limit 4, cold threshold 75 and inline threshold 225 yield 560
bytes without forced imports. LLVM force-import-all yields 545 bytes
twice. LLVM reports failed imports of external declarations while both
rustc commands succeed. See [offline.log](offline.log) for counts and
examples and work/re001-out-receiver/{first,repeat}/diagnostics.log for
all messages. Original compiler options remain unknown.

## Comparison and limits

[Check](check.py) compares two [compiled bodies](body.bin), symbols,
relocation records, CFI and LSDA. [Records](windows.json) retain all
15 four-byte GOTPCREL and PLT32 fields and their destinations, including
section-relative addends. The target matches 503/545 bytes raw and
485/485 outside these fields. One qualified match, zero raw-equal,
zero unmatched in this selected set. Every low-bit flip, truncation
and extension fails. To register use the check with `--register` then
`make catalogue`.

Helper lengths still differ for notify, pop, message, mutex contention
and the exceptional drain. In particular the compiled exceptional
call targets Guard::drain, 117 bytes against 148 at 0x5a472b0.
Matching operand roles do not establish helper identity. No helper
is counted here. Waker vtable, payload identity, personality, placement
and whole-component identity remain open. Next resolve the +0xa8
capture at 0x5a4e800.
