# RE-008 · #3926 · Consensus configuration constructor (0x24b7920)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what does a #115 validator check about itself when it starts, and what does its consensus configuration hold?
- Claim status: observation for bytes, destinations, data and unwind records; inference for names and source shape.
  No gate is requested.

## Findings

The #115 FDE 0x24b7920..0x24b8a7f (4,447 bytes) is a constructor in `node/src/consensus/config.rs`. It is equal outside its 83
relocation fields, and equal in full after S + A - P. FDE and exception table are equal.

1. It takes the exchange state and the wallet by value. The wallet's 32 key bytes are cleared on every path that drops it.
2. The validator is the one whose signer is the wallet's address. All validators are visited, and the last match counts. Without a match
   it panics: "CONFIGURATION ERROR: running with wallet that is not a validator" (line 29).
3. The validator is a root validator if it is among the signers of the root set in the chain's configuration.
4. Unless the chain byte is 0, the public IP address of the host is parsed.
   - If it does not parse, a critical message is reported (line 52) and the start goes on.
   - If it differs from the address in the state, a validator that is not a root validator panics (line 45).
5. The addresses of the active nodes are collected, with this validator as an extra one. A validator that is not a root validator
   must be among them, or it panics (line 61).
6. The cached program arguments are initialized. The result holds the chain, the validator, the wallet and the addresses,
   shared behind a profiled lock named `node_ips` (line 68) without wait limits.

The match also fixes source shape:

- **The IP address type is a tuple struct `Ip` with a derived `Debug`.** 0x24b8a80 is that `fmt`. It is a local copy, as derived
  methods are inlinable; an ordinary `fmt` is reached through the GOT.
- **The lock is bound to a local before `Arc::new`.** Otherwise its stack slot is shared and the frame is 16 bytes smaller.
- **The two wait limits are passed as one pair.** As two arguments they are folded away and the function has 3,858 bytes.

## Limits

- Only this function is credited. Callees are bound by address and not compared here.
- Functions that are only called have opaque bodies in the model. `Exchange`, `Staking`, `Profile` and `Wallet` have just the fields and
  sizes that this function shows. The meaning of the chain byte 0 (`Local`) is an assumption.
- The module `fill` and the functions `spare` are scaffolding: they stand for other callers in #115 and decide the codegen units, and
  with them which library functions are inlined. They are no claim about #115 source.
- Names are inferred, except those in the messages.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution. Takes about a minute.

```bash
P=research/work-items/RE-008-node115-c3926-config-constructor
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two clean builds, one flipped bit in every byte, changed operands and
constants, and seven source edits that must not match. [Comparison](records.json), [unlinked body](rebuilt.hex).
