# RE-001 #3929 · Separating JSON quantity readers called by orderbook and vaults

Assets. Static Linux x86-64 node #115 at artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Catalogue snapshot c4898211e5 with the [order writer delta](../RE-001-node115-l1-order-writers/).
All addresses are ELF VAs, ends exclusive.

## Observations

The Book branches at 0x1f19570 and 0x1f71f30 call 0x269d730 and
0x269de40 respectively. Each size reader has eight distinct incoming
functions and fifteen observed call sites. The same pairing recurs in
BookOrder and TwapSchedule in [the market analysis](../RE-006-json-orders-1ebf600/).
The reader bodies alone do not tell the markets apart.

[delta.tsv](delta.tsv) records all 90 direct sites across thirteen complete
unwind intervals and their graph destinations. No mapped panic Location,
address-taken incoming edge or non-GOT RELATIVE slot was observed on
these readers. The assets inference follows two independent paths.

* A JSON reader calls the sequence visitor at +296. Its PC-relative
  field at +152 and two reader fields point to the same Expected vtable.
  The two fields start at +752 and +1091 for unsigned amounts, +728 and
  +1067 for signed ones. The table starts with 0, 0, 1 and its +24
  RELATIVE entry selects a 141-byte formatter. The formatter at +37
  refers to a Rust format string with the integer and private type.
* A separate error path calls a 62-byte formatter for a failed integer
  conversion. The displacement starts at +537 for the unsigned readers,
  +1396 or +1402 for the signed ones. The destinations are bound to the
  [assets error comparisons](../RE-004-i3908-assets-priv-qty-serde-errors/).
  Each selected reader has a distinct sequence visitor and table.
  The error handlers and expected text can be shared.

| Private type | Reader starts | Error | Expected text template |
|---|---|---|---|
| SzPriv | 0x269d730, 0x269de40 | 0x2b93c30 | 0x433b2a |
| NtliPriv | 0x25df3b0, 0x25e0f30, 0x25e1640 | 0x23bbc50 | 0x449d67 |
| NtliPriv | 0x46a7a50, 0x46a9530, 0x46a9b40 | 0x41fd040 | 0x449d67 |
| NtlPriv | 0x25de660, 0x25e08a0 | 0x2d11460 | 0x439d67 |
| NtlPriv | 0x46a7390, 0x46a8f20 | 0x41fb070 | 0x439d67 |
| NtlPriv | 0x50bf0d0 | 0x4d612c0 | 0x439d67 |

## Implementation and controls

[build.py](build.py) specializes the MIT [vaults probe](../RE-010-i3925-vaults-ntl-json/)
using its two JSON struct models and the [private quantity visitors](../RE-004-node115-priv-qty-visitors/).
Read placeholders select the Rust field types. No addresses become code bytes.
The setup inherits the vaults drop references and uses distinct newtypes
to preserve specialization. Names of the public wrappers and module
boundaries remain uncertain. The signed visitor uses inline(never).
Its sequence helper builds to 172 versus 182 bytes. A separate 64-unit
build of the assets probe matches that helper outside its six fields.
The helper comparisons receive no additional credit.

[qty.py](qty.py) compares pairs of fresh builds and retains the selected
STT_FUNC bodies in bodies.bin, the target bytes, relocations, actual
operand destinations and results in windows.json. Of 20,090 bytes,
18,125 agree raw and all 18,010 outside the 520 four-byte compiler
PC32, PLT32 and GOTPCREL fields agree. Frames use the vaults CIE and
FDE placement procedure. All placed 32-byte CIEs, 64-byte FDEs and
88-byte LSDAs agree. Truncation, extension and three opcode changes
fail per reader. Flipping a field byte at each of four checked sites
passes masking and changes the destination.

For all thirteen readers the PC32 field at +229 selects a 33-entry
dispatch table. The unlinked objects contain zero words with 33 PC32
relocations back into the reader. Subtracting each word's offset from
its addend gives the local block offset. Placing the words at the
observed table VA reproduces all 429 target entries.

Twelve readers have another selected instance of the same private type
and code layout in their region. In a separate placement check, use
the other reader's 40 observed destinations as linker inputs. That
substitution fails in every case. Exactly four destinations differ,
the dispatch table, sequence visitor and two references to Expected.
Use the selected reader's own four checked destinations there and
retain the other 36 from its peer. All 18,546 bytes then agree without
masking. This comparison uses target addresses and gives no independent
prediction of global layout. The singleton at 0x50bf0d0 has no such peer.

The Sz mask also passes seven unrelated 1,544-byte bodies. The Ntl
mask passes 0x46a8200 despite BigNtlPriv there. The signed mask
passes 0x269e4d0 despite SziPriv. Matching requires the error path
and Expected text to agree on the type. Four positive Ntl controls
at 0x25decf0, 0x25e0210, 0x46a6d80 and 0x46a8910 were already
compared by the vaults probe and are excluded from this delta.

## Inventory and limits

[inventory.py](inventory.py) adds one member per start to the pinned
snapshot. The assets proposal is 769 members, 761 compared including
one length failure, eight open. The eight-component union is 9,059,
8,962 compared including 65 failures, 97 open. Other scopes are
unchanged. The inferred owner is based on shared private quantity
conversions and their assets helpers. The caller component alone
cannot establish ownership. Generic JSON methods, indistinguishable
public newtypes, indirect edges, the remaining field referents, global
layout and full inventory closure remain open. No gate change.

## Replay

Linux x86-64, Python 3.12, pyelftools 0.33, Capstone 5.0.7 and rustc
1.95.0. Use fresh work directories. The probes are compiled only.

```sh
set -eu
make fde-index
p=research/work-items/RE-001-node115-l1-quantity-json
q=research/work-items/RE-004-node115-priv-qty-visitors
for i in a b; do
    for k in size signed ntl; do
        python3 "$p/build.py" "$k" "work/q115-$k-$i"
    done
    CARGO_TARGET_DIR="$PWD/work/q115-$i" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
        cargo +1.95.0 build --manifest-path "$q/harness/Cargo.toml" -j4 --release --locked --offline
done
python3 "$p/qty.py" work/q115-size-a work/q115-size-b work/q115-signed-a work/q115-signed-b \
    work/q115-ntl-a work/q115-ntl-b work/q115-a work/q115-b >work/q115.log
cmp "$p/offline.log" work/q115.log
python3 "$p/inventory.py" >work/q115-inv.log
cmp "$p/inventory.log" work/q115-inv.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m pytest -q tests/test_assets_priv_qty_visitors_115.py tests/test_assets_i3908_priv_qty_serde_errors_115.py
make verify catalogue-check reproduce
```
