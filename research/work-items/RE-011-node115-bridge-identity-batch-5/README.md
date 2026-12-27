# RE-011 · #3917 · Bridge agent ABI pair

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `0183120b006e66d29007eebb0728218d24b5c5a1`. Can the helper at
the [agent builder](../RE-011-node115-bridge-identity-batch-3/)'s
0x4526f31 direct call be compiled in full including its unwind paths?

## Evidence

All addresses are ELF VAs. The [preimage analysis](../RE-005-node115-bridge-preimage/)
identifies the 52-byte input and normal two-word output. The
[cleanup comparison](../RE-011-node115-bridge-identity-batch-4/) distinguishes
the three destructor destinations at this site. Here the Rust caller
and all three destructors are emitted together with a single recursive
token type. The 369-byte FDE spans 0x4302cd0..0x4302e41.

* The first allocation requests 80 bytes at 0x4302ce4. The address
  occupies the first token at +1 and the tag is zero. A second allocation
  requests 32 bytes at 0x4302d11 and receives the two input chunks from
  +20 and +36. The tag at +40 is one, with a vector at +48.
* The slot at 0x64e0140 resolves to 0x169e350. It receives a slice of
  two tokens. Normal cleanup steps by 40 and releases 80 bytes. A
  separate allocator error, partial construction and unwinding account
  for the cold paths extending beyond the return at 0x4302dc1.
* [probe.rs](probe.rs) models Address and FixedBytes by their storage.
  Other variants constrain compiler drop behavior. Names and the ABI
  library attribution are inferred. Encoding the slice itself remains
  an unresolved import. This helper is allocated as shared dependency
  code like [the tuple encoders](../RE-001-i3917-bridge-abi-and-state-serialize/).
  The `Token` enum in the probe follows ethabi 18.0.0, `src/token/token.rs`
  (https://github.com/rust-ethereum/ethabi): the same ten variants in the same
  order, with payloads reduced to their storage. The earlier statement that no
  upstream source was copied is withdrawn. ethabi is Apache-2.0
  ([license](LICENSE-ethabi-Apache-2.0)). The rest of the probe is project
  code. Neither captured nor probe code runs.

## Reproduction

From the repository root with Python 3.12.3, binutils 2.42 and
rustc 1.95.0. Cargo.toml pins opt-level 3, overflow checks, ThinLTO,
16 codegen units and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-5
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x4302cd0 --stop-address=0x4302e41 artifacts/node/115/hl-node
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```

[Verification](verify.py) uses the prior packet's table search and RELA
placement arithmetic. [Records](records.json) preserve all four symbols'
bindings and the pair comparison. The first direct vec construction
with one codegen unit measured 373 bytes. Splitting token code across
units gave 363 bytes. Factoring token construction into an inline
function reproduced the additional panic-in-cleanup call at 0x4302df3.
Two fresh builds agree. The 15 four-byte GOTPCREL and PLT32 fields are
mapped by compiler symbol role, unique GOT entry for each helper and
known drop and unwind entries. The two token destructors have different
targets for their nested calls. Their own table and call relocations
and the vector destructor are checked against the three complete FDEs.

[Object](body.bin) agrees on 309/369 bytes, all 309 outside relocations.
[Placed output](placed.bin) agrees on 369/369 with no masks. One new
raw-equal window, zero normalized-only and zero unmatched over the one
new comparison. Prior destructor entries are unchanged. Six instruction
mutations, 15 addend shifts and merging the two token drop destinations
are rejected. This does not establish linker order, exception metadata
or the complete ABI library. No gate change. The 0x4526230 dispatcher
and remaining first-party callers still need independent comparisons.
