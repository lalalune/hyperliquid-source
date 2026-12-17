# RE-010 #3924: request wrappers called by the direct and timed routers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

The routers 0x2bdbaa0 (direct) and 0x55f99b0 (timed) each call their own copy of these
wrappers. One Rust source, generic over the copy, rebuilds nine wrappers and covers 18
complete FDEs, 3,700 bytes.

| Wrapper | Direct | Timed | Bytes each | Behaviour |
|---|---|---|---:|---|
| reserve | 0x285e2d0 | 0x58c2300 | 153 | amount check, inner call |
| vote_global | 0x29492f0 | 0x543aed0 | 169 | copies the request, returns the inner byte as reply 0xa |
| distribute | 0x283cf80 | 0x5330160 | 180 | amount check, key passed by value |
| delegate | 0x2385470 | 0x532f800 | 186 | amount check, key by value and one flag |
| gov_vote | 0x2457a50 | 0x59d7ab0 | 196 | error 0x91 when the mode byte at +0xb9a is 3 |
| link | 0x2cf8e00 | 0x58c07d0 | 232 | a flag selects start or finish, with the two keys swapped |
| finalized | 0x2986330 | 0x58c3ad0 | 234 | clones a B-tree map and passes it on |
| csigner | 0x2b70940 | 0x5aad730 | 247 | error 0x99 unless the user passes a check |
| stream | 0x285e110 | 0x514b820 | 253 | clones a string and passes it on |

Shared facts read from the code:

- A wrapper returns a 128-byte reply. Tag 0xe is success without data. Tag 0xf holds an
  error of 112 bytes at +0x10, whose 16-bit tag 0x1a2 stands for `Ok`.
- The amount check accepts values below 0x0ccccccccccccccc, which is `u64::MAX / 20`.
  Other values give error 0x154 with the amount at +8.

## What is compared

- Every function has the exact FDE extent. With each operand set to its stated address, all
  3,700 bytes equal the node.
- All 36 operands are checked: 16 direct calls and 18 GOT calls by slot and content, and two
  references to the panic location `alloc/src/collections/btree/map.rs:306:46`.
- The CIE and CFI equal the node. None of these FDEs has an exception table.

`gov_vote` and `csigner` have no operand that differs between the copies, so one compiled body
is compared at both addresses.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.

## Assumptions

- Names follow the router arms in the dispatch packets. They are not symbols from the node.
- Callee bodies are stand-ins that only keep the call boundary. `T` exists to give each copy its
  own callees. What differs between the copies in the original source is unknown.
- Field types are chosen by size and use. The value type of the cloned map is not established.
- `copy` slices the string up to its length so that rustc keeps the bound that a `Vec` clone has.
  The original may be a plain clone with another standard library build.

This adds matched bodies for 18 of the 196 direct callees that had no complete match when counted at
a8a35a4e5. The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies.

```sh
p=research/work-items/RE-010-node115-router-request-wrappers
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_router_request_wrappers_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
