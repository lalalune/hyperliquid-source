# RE-009 #3910 · Storage formatter paths in node #115

Linux x86-64 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. The eight `storage / open / formatter_write_str` entries in
[sites.tsv](../RE-009-i3910-storage-integration/sites.tsv) still receive
their writer from their caller. **On the observed construction paths**, five
tails have one destination, two have two conditional destinations and one
is excluded. No global receiver closure, runtime execution, byte-window,
mask, registry or gate credit follows.

| Tail PC | Observed callback producer | Path result if formatting reaches the argument |
| --- | --- | --- |
| `0x2773207` | L4Snapshots, 5 table uses | `0x141e8f0` |
| `0x2d4a4e7` | EvmArchiveBlock, 3 table uses | `0x141e8f0` |
| `0x38dba57` | DbAccountInfo, 15 table uses | `0x141e8f0` |
| `0x5b09407` | EvmArchiveBlock, 12 table uses | `0x141e8f0` |
| `0x3d5ca2a` | Three EVM-state routers | Kinds 26–28 exclude formatting |
| `0x57e937a` | Three RPC routers | `0x141e8f0` for allowed configuration bytes |
| `0x44e5daa` | EvmState guard | `0x5ca92d0` or conditionally `0x5ca5c70` |
| `0x5aa77aa` | Exchange and Rpc guard | Same two conditional destinations |

## What determines the method

[verify.py](verify.py) reuses the FDE and reaching-definition checks in
[indirect-fp](../RE-009-i3910-indirect-fp/README.md). Each tail obtains
the writer pair from its incoming Formatter at offsets 0 and 8, and jumps
to writer metadata +24. [records.json](records.json) separates this lookup
from the Expected table +24 used to *invoke* each Serde formatter.

The four Expected tables are `0x6438098`, `0x644fd18`, `0x646bdd0` and
`0x64bb5c8` in table order above. All 35 table addresses flow to argument
1 of `0x44f07a` through a pointer to a data/metadata pair. Five go through
`0x5c54bd0` and 30 use local stack pairs. The 16-byte forwarding thunks
load the Expected method and preserve the Formatter in RSI. The alternate
helpers at `0x3463170` and `0x4c293f0` are called through GOT slots
`0x64e8c28` and `0x64e2f88` by `0x3262b90` and `0x1968f20` respectively.
The former decoder is called by `0x3d48330`, including the route from
`0x3d4af52`. The snapshot chain includes `0x273ec5e` into `0x1fb58f0`,
then two calls into `0x1fba100`.

For aligned argument arrays the adapters call `0x141e3a0`, which forms a
String and supplies `0x63f3d50` to `0x1680500`. This last function saves
the metadata at `0x1680530` and restores it to Formatter +8 before
`0x1680666` dispatches argument `i` at `args + 16*i + 8`. The verifier
checks each short literal and ordered `0xc0` marker. The selected writer
slot `0x63f3d68` has RELATIVE destination `0x141e8f0`, with a capacity
check, append through `memcpy` and a length update.

The routers use argument 0 of `0x431b95`. The [earlier shard study](../RE-009-node115-db-shard-guards/README.md)
describes the predicate. This replay checks the immediate ESI at each
call, register origins, both branch arms, incoming edges to the formatter
block and all 65,536 kind/configuration byte combinations. `0x38c2690`
passes 26, 27 and 28. `0x5b57a00` passes 21 and 22 and `0x51cf360`
passes 23. Only 21–23 pass the kind predicate. Configuration bytes 10,
19–26 and 32 also suppress the call. Enumeration does not establish which
configuration values occur at runtime.

## The shard panic

The guard callbacks use argument 0 of `0x44dbf5` at `db/src/db_home.rs`
line 85, column 13. `0x44699c0` supplies tag 2. `0x5a007c0` supplies 0
or 1. `0x1680e80` packages the aligned arguments, and `0x5c812d0` wraps
them in a fresh payload with sentinel `0x8000000000000000` and table
`0x64c31c0`. At `0x5c9b316` the result of `0x5c9f150` selects the path.

* **AL = 2**. Both hook arms invoke payload +40, `0x5caa0d0`, before the
  hook. The sentinel takes the uncached arm. It builds a String with
  `0x64c30f8 + 24 → 0x5ca92d0`. Hook choice leaves this method unchanged.
* **AL = 0**. The abort template `0x447421` uses payload argument 1.
  `0x5cad560` supplies `0x64c2ec0`. The thunk `0x5ca73a0` invokes payload
  +24, `0x5ca5f50`, which forwards that writer to the original format
  program. `0x64c2ed8 → 0x5ca5c70` calls imported `write` with descriptor
  2. The child branch of `fork` at `0x5c85f02` can set the relevant high
  bit on `0x6500090` at `0x5c86b35`. A DB guard executing in that child
  remains unproved. This destination is conditional on the abort state
  and successful earlier writes.
* **AL = 1**. Nested panic takes payload +48, `0x5cad600`, returning null.
  The replacement message passes an empty string to `0x5ca7380` and
  bypasses both shard callbacks.

## Census, limits and replay

[census.py](census.py) checks RIP-relative disp32 operands including up to
eight trailing bytes, near and short direct transfers at decoded FDE
instruction boundaries, and dynamic RELA destinations in the image. It
queries the eight entries, all bytes of each Expected table, the resulting
42 producer entries, and selected outer callers and GOT slots. There are
43 LEAs, 63 calls and eight pointer relocations in [references.tsv](references.tsv).
Four of the slots directly name the Serde formatters. No unowned disp32
candidates remained. [fde.tsv](fde.tsv) gives 107 FDE extents and complete
body hashes. [instructions.tsv](instructions.tsv) preserves 1,143 selected
instruction byte strings with RIP-relative operands rendered as `@VA`.

The census cannot exclude computed addresses, interior entry, data
assembled at runtime, or unmodeled transfers. An observed caller edge
alone does not prove reachability. Results assume ordinary System V
callee saves, valid Rust values and stack borrows, successful prerequisite
calls, and the original relocation bindings. Neither early errors nor a
caller supplying an unrelated Formatter has been promoted to a target.
No captured code ran.

From the repository root with Python 3.12 and Capstone 5.0.7, run

```sh
p=research/work-items/RE-009-i3910-formatter-paths
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -BO "$p/verify.py"
python3 -BO "$p/verify.py" --scalar
```

NumPy is optional. [offline.log](offline.log) records matching NumPy and
standard-library scans on the same staging tree using `--root` to point
to that tree. Both compare all four exports and reject 14 changes to
decoded inputs, reference lists, template or relocation facts. Use
`--save DIR` for a separate export.
