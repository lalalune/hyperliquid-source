# RE-008 · #3926 · Timeout quorum handler (0x2e112f0)

- Component: consensus. Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Question: what source compiles to the handler that turns the timeouts of a round into a certificate?
- Claim status: observation for bytes and destinations; inference for names and source shape. No gate is requested.

## Findings

The whole #115 FDE is equal outside relocation fields, and equal in full after S + A - P.

| Function | Bytes | Raw equal | Relocations |
|---|---:|---:|---:|
| 0x2e112f0, act on the timeouts of a round | 2,059 | 1,986 | 20 |

The behavior is that of the [round progression packet](../RE-008-node115-round-progression/README.md): one third of the
stake makes this node send its own timeout, and a quorum builds a certificate and advances the round. New here:

- The highest certified round is found with `max_by_key` over the map's values. On equal rounds the last one wins.
- The voters are a `BTreeSet` of the addresses that have stake at that vote's epoch. The timeouts are then taken out of
  the state and filtered by that set before 0x5960010 builds the certificate.
- The flag at state + 0x8d0 is compared with one, which the model gets from a two-variant enum but not from a `bool`.
- The function has no `rax` return of its output pointer, so it is internal to its codegen unit.

## What decided it

| Change to the model | Bytes |
|---|---:|
| map iterator without its own `next` step | 2,143 |
| voters collected in place, not in their own function | 2,059, other registers |
| epoch read inside the call | 2,059, other order |
| certificate passed in place | 1,957 |
| function visible outside the crate | 2,062 |

These are controls in the verifier, with one semantic one. In #115 the B-tree step 0x238e850 stays a call. In the model
that needs the map iterator to wrap a second one in another module: the import limit of thin LTO shrinks with each call
level. 16 and 8 codegen units match, 4 do not.

## Limits

- Stake lookup, sums, quorum test, certificate builder, round advance and proposal are stand-ins here. Only their
  arguments and addresses are compared. Some of them are matched in other packets.
- The two layers of the map iterator explain the calls. The bytes do not show which types form them.
- Filler code keeps the stand-in modules in codegen units of their own. It has no counterpart in #115.
- Unwind tables are not compared or registered.

## Reproduce from the repository root

Needs rustc 1.95.0, cargo, pyelftools and the vendored crates. No registry, network or captured execution.

```bash
P=research/work-items/RE-008-node115-c3926-timeout-quorum
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B "$P/verify.py"
```

[validation.txt](validation.txt) is its output: two independent builds, 2,059 one-bit corruptions and six source edits
that must not match. [Source](source/server.rs), [comparison](records.json), [unlinked body](rebuilt.hex).
