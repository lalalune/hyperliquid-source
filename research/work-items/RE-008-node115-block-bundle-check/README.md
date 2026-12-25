# Consensus block bundles: the check of a received one and the lookup of the last committed one

- Component: consensus; dependencies: none. Issues: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `75a8049475`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,700 bytes, 1,662 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4fadcc0` | 1,083 | main | `consensus block bundle check: child presence, certified round and parent hash, signed block, batch hashes and order, child certificate` |
| `0x5a5d950` | 617 | main | `consensus last kept block bundle that has a child, cloned under its lock` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Two functions over one value, `Bundle { Arc<Certified>, Arc<Batches> }`: a block with an optional child, and the batches it names. All names are descriptive.

**0x4fadcc0, the check.** It takes the expected round (+0), the validator set (+8), an optional expected parent hash (+0x10) and a flag that says whether a child is expected (+0x31), and stops at the first failure. In order:

1. a child without the flag gives error 0x1a;
2. the round of the parent certificate must be the expected one, else error 0x16 with both rounds. For a timeout parent the certificate is the extra one if present, else the high certificate;
3. the certified hash must equal the parent hash if one is given, else error 0x17 with both hashes;
4. the signed-block check 0x57e8970;
5. the Keccak-256 of every batch must be the hash stored beside it, else error 0x18 with that hash;
6. those hashes must be the block's own batch list, same length and order, else error 0x19;
7. without the flag the bundle is good here. With it, a missing child gives error 0x1b, and 0x4fae100 checks the child against the digest of the block (0x57e8d40) and the block's round, which is the parent round plus one, saturating.

**0x5a5d950, the lookup.** It locks the store at +0x30, walks the map at +0x38 of the locked value from the last key down, and returns a clone of the first bundle whose block has a child (`Option` niche at +0x188 of the `Arc` allocation), or `None`.

What the code showed about the source: the comparison of the parent hash is in a function that is generic over the compared type (a non-generic one keeps a copy of the hash on the stack); the batch check is a `find`, not a loop with a `return`; the iterator of the hybrid map is a struct around the enum of its two forms (with a bare enum one instruction is missing, `mov cl, dil` at 0x5a5d997); the lock guard is a temporary of the returned expression.

Harness devices: `weights!` gives three modules units of their own, so that the tree iterator's `next_back` stays a call. Callees that are not modelled are stand-ins with the right arguments and results; they are bound by address, not compared here. The types carry sizes, offsets, niches and ownership only.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 5 equal body; 4 different body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `parking_lot::raw_mutex::RawMutex::lock_slow` | `0x5bb59d0` | IP registry parking_lot contended lock (RE-012-node115-timed-acquire) | different body: 1709 bytes built, 1693 in the node |
| `server::bundle::check_child` | `0x4fae100` | consensus next-block validation: check signed block, validate QC, verify parent  (RE-008-node115-agy-consensus-b1) | different body: 75 bytes built, 486 in the node |
| `server::bundle::check_signed` | `0x57e8970` | Consensus hashing and admission: check a signed block (RE-008-node115-consensus-identity-batch-23) | different body: 40 bytes built, 597 in the node |
| `server::bundle::digest_of` | `0x57e8d40` | Consensus hashing and admission: hash a signed payload (RE-008-node115-consensus-identity-batch-23) | different body: 25 bytes built, 831 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-block-bundle-check/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-block-bundle-check/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
