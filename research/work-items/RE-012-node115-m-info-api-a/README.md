# RE-012 #3921 · extraAgents response reader

Can the complete reader between the request closure and the row fold be
rebuilt from its observed allocation and ownership protocol? MIT, info-api,
Linux x86-64 #115 only. Input SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Main rechecked at 45bdeafe4ff102700e1fd6186ba8396f6b380345.

The [lalalune issue](https://github.com/lalalune/hyperliquid-source/issues/3921)
is identified locally by RE-015-i3921-asset-positions-115. The reconstruction
gap is valid. No live issue metadata was queried. The catalogue at assessment
had no info-api extent mismatches and no window overlapping this FDE.
The empty seed catalogue supplies no boundaries. RE-015-node115-info-api-query-map
identifies the state reader. RE-012-info-extra-agents-fold-115 already covers
the projection and records cleanup. Existing get, fold and drop windows start
at 0x4716a30, 0x294a930 and 0x23124e0. New here are the enclosing reader Rust,
complete unlinked codegen, branch comparison and isolated ownership tests.

## Static observations

The FDE index gives 0x2b7c650..0x2b7c756 (FDE 0x1186110, LSDA 0x26a240).
Calls at 0x2a4f6d1 and 0x2a4f80c in 0x2a4f580..0x2a4fc4b reach it.
The lookup takes state + 0x46a8 and the key. Null returns words (0,8,0).
Otherwise +16 supplies count. The reader shifts it left six and compares
unsigned against 0x7ffffffffffffff8. Above that bound the error arguments
are zero and shifted size. A nonzero bounded size goes to GOT 0x64df480.
Null allocation passes eight and shifted size to the same failure slot
0x64df498. A zero size bypasses allocation but still reaches the fold.
Input begins at the pointer loaded from +8 and ends count * 56 bytes later.
The fold gets a pointer to the length word, zero and the output pointer
as one stack record. The return copies the updated three words. The final
block passes the stack vector to cleanup before _Unwind_Resume.

## Interpretation and limits

The Rust model assumes a valid borrowed input slice and opaque 64-byte
output rows. The fold owns initialization and commits length. Tests replace
the external interfaces with synthetic fixtures. The production object uses
local call boundaries with unresolved lookup, projection, allocation, failure
and release services. No complete linked implementation is claimed.
The cold block is classified from its instructions and prior fold evidence,
without independently decoding exception actions.

Both builds give 263 bytes versus 262. For example rustc keeps size in r15
and puts the unsigned-above failure after the return. The capture uses rsi
at the compare and branches over that failure. The replay compares ordered
branch outcomes and helper roles across five entry paths and one cleanup
path, reversing conditions for inverted branches. It checks selected operands
and every call relocation. This does not prove register dataflow, exception
routing or callee identity. No byte masks, placement, aligned score, gate
or coverage credit. candidate.json is an extent-mismatch proposal only.
reader.bin contains only the compiler symbol. The log retains both raw bodies.

## Offline replay from repository root

Requires the authenticated ELF and work/index/node-115-fde.tsv. Python 3.12.3,
Capstone 5.0.7, pyelftools 0.32, GNU objdump 2.42 for inspection and
rustc +1.95.0 (59807616e). The script invokes rustc +1.95.0 -O --edition=2015
--crate-type=lib --emit=obj twice and rustc +1.95.0 -O --test on the baseline
and three single changes. Only synthetic Rust tests run. FAILED lines under
mutations are expected. Four local target copies change branch sense, lookup
destination, map offset and unsigned condition respectively.

```sh
p=research/work-items/RE-012-node115-m-info-api-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > work/m-info-api-a.log && diff -u "$p/offline.log" work/m-info-api-a.log
objdump -d -Mintel --start-address=0x2b7c650 --stop-address=0x2b7c756 artifacts/node/115/hl-node
```

make doctor passed. Initial make verify stopped at tools/elf_index.py on
bf0aa9064. A repeat on the refreshed revision above passed before staging.
No shared files were changed by this packet.
