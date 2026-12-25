# RE-012 #3927 #3926: Two profiled read closures of the consensus server

- Component: consensus; dependencies: none. Issues: #3926, #3927.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `3d8b6f3c93`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (3,201 bytes, 2,849 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2a59160` | 1,736 | main | `profiled read closure: IPv4 address of a 20-byte key, consensus server` |
| `0x4fc2970` | 1,465 | main | `profiled read closure: hand one shared frame to all links (0x57e7b00)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Each function is the closure that the profiled reader-writer lock runs inside its outer lock scope. RDI points to the closure environment.

Observed in the node code

| Function | Environment | Protected data | Reader | Result |
|---|---|---|---|---|
| 0x2a59160 | &lock, &20-byte key, &call site | 0x68 bytes (enabling byte at lock+0x718) | copies the key, looks it up in the map at lock+0x6b0 | tag byte in the low byte of RAX, four value bytes in bits 8 to 39 |
| 0x4fc2970 | &lock, shared frame, &call site | 0x38 bytes (enabling byte at lock+0x6e8) | 0x57e7b00(&data, frame) | none |

- The map at lock+0x6b0 is a sorted ring of 24-byte rows (key 0, value 0x14) searched by 0x57f8e00, or a B-tree (word 0 is i64::MIN) searched by
  0x4d38140 with the values at leaf+0xe4. The value has size four and alignment one: tag and value are packed into five bytes. The harness uses
  `Ipv4Addr`, which has this layout; the caller of 0x2a59160 names its lock use `server_listen_get_node_ip`.
- 0x2a59160 is reached from 0x2af8be0 (node/src/consensus/server.rs:530), 0x4fc2970 from 0x5a7dce0 (server.rs:193) and 0x5a7f3a0 (server.rs), each through one outer lock scope.
- 0x4fc2970 owns the frame: 0x57e7b00 takes it, and the unwind paths release it through 0x5a8e7c0, after the read guard.
- 0x4fc1c60 has the same code as 0x2a59160; its window belongs to RE-012-node115-agy-runtime-batch4.
- The lock sequence around the reader is the one described in RE-012-node115-dex-named-reads.

What the source shape had to say for equal bytes

- The lookup returns the copied value (`hosts.get(&address).copied()` in a function of its own). With the copy in the closure the block order differs.
- In 0x4fc2970 the closure environment has a stack slot because the release of the frame takes its address. The node uses the values from
  registers behind the acquisition and, on the unwind paths, behind the release of the guard. LLVM forwards them only while these two atomic
  operations are still calls. So the harness puts the raw lock into a codegen unit of its own: the acquisition without an inline hint, and a
  call in the release that compiles to nothing but keeps cold releases above the inline limit until ThinLTO. What in the node has this effect is
  not known. The lookup is equal with and without it.

Inferred: all names. `broadcast` is a placeholder; its body 0x57e7b00 is open, as is the caller 0x2af8be0.

Build devices: `#[inline(never)]` on the outer scope and on the placeholders; the raw lock in another unit (above); `lookup::bulk`, `other::others` and
`other::find`, which keep the two searches functions of their own; the crate `sampler` for everything outside the reading crate, which also contains
the instance of `Arc::drop_slow`; the lazy report value in another module. 0x2a59160 is equal at 6 to 16 codegen units and differs at 1 to 5; 0x4fc2970 is equal at 5 to 16.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 15 referenced symbols: 9 equal body; 3 static or table; 3 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `node_state_reads::model::broadcast` | `0x57e7b00` | bound to symbol /^_RNvNtCs[0-9A-Za-z]+_16node_state_reads5model9broadcast(\.llvm (RE-012-node115-node-state-reads) | different body: 88 bytes built, 1050 in the node |
| `sampler::sample_one_in` | `0x1562120` | Random one-in-N sampler (RE-012-node115-timed-attempt-placement) | different body: 20 bytes built, 469 in the node |
| `sampler::record` | `0x4771f70` | net_utils/src/rw_lock.rs blocked-writer delay recorder (RE-002-node115-hashbrown-rwlock-entry-link) | different body: 22 bytes built, 633 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-012-node115-node-state-reads/harness/Cargo.toml
python3 -B research/work-items/RE-012-node115-node-state-reads/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
