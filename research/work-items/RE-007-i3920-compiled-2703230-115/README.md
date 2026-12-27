# RE-007 #3920 · dex-registry · owned success cleanup at 0x2703230

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static call-site result only. Identity remains false. No registration or gate change.

## What changed

The compiled fold now has **one tag comparison instead of three** and both
cleanup relocations resolve to the same Done drop section. Settlement and
both drops use the success payload in place. The whole-function similarity
scores regress, so keep the prior candidate for that comparison.

The header entry at index 27387 and FDE 0x1132e90 give
[0x2703230,0x27039e1), 1,969 bytes, 381 instructions. The #115 call at
0x270354a passes rsp+0x210 as output. The tag comparison is at 0x2703557.
On success the length, value and flag loads at 0x2703562/6a/77 precede
the length test. The settlement call at 0x2703749 uses rsp+0x218 as RSI.
The normal and cleanup calls at 0x2703756 and 0x2703993 both pass that
address in RDI to 0x2775db0. Names and Rust types remain inferred.

In the prior object the rechecks at +0x52d and +0x74f guard different
calls. The +0x542 relocation names Done drop, but +0x764 names
Result<Done, Error> drop and passes the tag address. In the new object
the result starts at rsp+0x248. The only comparison is +0x312. Loads at
+0x32c/334/344 recover the same +24/+64/+89 byte offsets before the
length test. RBX holds rsp+0x250 through settlement (+0x530), then
supplies RDI for drop (+0x539). The output tag store follows at +0x53e.
The cleanup path reloads rsp+0x250 at +0x727. The +0x53a and +0x730
R_X86_64_PLT32 relocations both name drop_in_place<Done> with addend -4.
This establishes the local call pattern, not the identity of that helper.

## Controls

| Build | CGUs | fee2 | Bytes | Instructions | Mnemonic | Normalized operands |
|---|---:|---|---:|---:|---:|---:|
| Borrowed baseline |16|engine|1974|379|337|158|
| Owned, Ok inside arm |16|engine|2018|387|338|110|
| Owned, Ok after match |2|engine|2018|387|340|110|
| Owned, Ok inside arm |2|root|1915|365|313|63|
| Owned, Ok after match |2|root|1922|367|317|62|

Moving fee2 changes compilation partitioning without changing its body.
Ownership alone left a payload copy. With the helper at crate root the
direct-Ok control writes the output tag before dropping Done. Returning
the settled value from the match and constructing Ok afterward puts the
drop first. Err returns immediately from the map closure. Both overflow
selections remain cmovb. The Cell and helper stand-ins retain the prior
assumptions, including no interfering writes. No claim about original
source, runtime semantics or build partitioning.

The new body is 47 bytes short with a 0x2b8 frame versus 0x288. It uses
indirect handle and settle calls and writes directly into the output
payload. Node call displacements, helper bodies, GOT, data, vtables,
unwind tables and ELF identity remain open. No byte masks or aligned
byte credit. Scores sum difflib SequenceMatcher blocks with autojunk off,
using mnemonics alone or paired with operands replacing 0x-prefixed runs
of five or more hex digits by X. Node addresses use VA, objects use zero.

## Offline replay from repository root

MIT. fold.rs and replay.py adapt the prior RE-007-i3920-115-2703230
experiment. The baseline is reconstructed locally and hash checked.
Only the pinned MIT RE-005-node115-clearinghouse-fold/src/main.rs and
ev/src/lib.rs under research/work-items are needed beyond this packet
and artifacts/node/115/hl-node. No node or emitted code executes.
Tested on macOS arm64 with Python 3.12.14, Capstone 5.0.7, pyelftools
0.33 and rustc 1.95.0 (59807616e) with the Linux x86-64 target installed.

    p=research/work-items/RE-007-i3920-compiled-2703230-115
    (cd "$p" && shasum -a 256 -c MANIFEST.sha256)
    PATH="$HOME/.rustup/toolchains/1.95.0-aarch64-apple-darwin/bin:$PATH" python3 -I "$p/replay.py" | diff -u "$p/offline.log" -

offline.log includes target excerpts, both full baseline and candidate
object disassemblies with raw bytes and relocations, control hashes and
three in-memory corruption tests. The replay rejects a shifted cleanup
pointer, a carry-condition inversion and substitution of the Error drop.
