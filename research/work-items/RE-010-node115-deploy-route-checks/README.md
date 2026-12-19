# RE-010 #3920: What does #115 check before a raw 11 action reaches the deploy adapter `0x29467e0`, on the central route `0x2c1c680` and on the MultiSig route `0x2c12690` → `0x2bdbaa0`?

- Component ID: `dex-registry` (issue #3920). The callers `0x2c1c680`, `0x2c12690` and the router
  `0x2bdbaa0` are `action-dispatch` code (#3924). That component registered `0x2c1c680` as a byte
  window and described the shape of these callers in
  [`RE-010-node115-fallible-handlers`](../RE-010-node115-fallible-handlers/README.md). This packet
  adds what that one does not: run outcomes and status words for raw 11 (`setSubDeployers`), and
  the MultiSig route compared with the central route. It registers no window.
- Target release and full SHA-256: Linux x86-64 node #115 `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: base `b5d09975674b5ef3fe8adc731e7fe370edf8f8fe`. No reference
  source was used.
- Claim status:
  - Observation: the FDE extents, table entries, anchors, status texts and static references in
    [`validation.txt`](validation.txt), and the records in [`routes.tsv`](routes.tsv). Each record
    runs one caller from its entry in `tools/x86_115.py` until it reaches the adapter call (hooked)
    or returns. The interpreter only reads the ELF; the captured node is never executed.
  - Inference: role names ("two-hop map", "alias map", "address set", "class"); that the set at
    state +0xb78 holds users limited to reduce-only orders, read from its status text; that
    `0x36c30f0` classifies reducing actions, read from where its result goes.
  - Open: what the class byte (account record +0x3d) and row +0x408 mean; the other variant of the
    two-hop map; whether a caller undoes the class write when a later step fails.
- Scope included: raw 11 through `0x2c1c680` (central) and through `0x2c12690` → `0x2bdbaa0`
  (MultiSig, and a MultiSig nested in a MultiSig), each from its entry, with every check run from
  its bytes: `0x2a8ab70`, `0x4717440` (with `0x45927a0`), `0x3ed25b0`, the two set searches,
  `0x36c30f0`, `0x2bdb5b0`, `0x2947ff0` (with the action packet's row-by-name bodies),
  `0x26d5bb0`, `0x2c202b0`, `0x2c206b0`, `0x2443a40`, `0x4200710` (with `0x4200a50`,
  `0x4200d90`), `0x2b6e750` and `0x2c94f00`; the router `0x2bdbaa0` from its own entry; a byte scan
  of the static references.
- Scope excluded: the adapter and the dispatcher (hooked here; see
  [`RE-010-node115-set-sub-deployers-adapter`](../RE-010-node115-set-sub-deployers-adapter/README.md));
  the router's continuation `0x2bdc94e` after the adapter returns; the other 91 central-switch
  entries; the paths of `0x2c202b0` and `0x2c206b0` for element tags other than 6 (`0x3c48920`,
  `0x3c07600`, `0x3c49e70`, `0x4527670`); the hash variant of the two-hop map (`0x24cd450`); account
  maps with more than one element (`0x2b6e540`, `0x26fe6d0`); the timed and recording stacks
  (`0x551dcf0`, `0x550b430` and the routers `0x55f99b0`, `0x55faa80`); any progress gate.

## Answer

Both routes make the same checks in the same order before the adapter, with the same results on
23 vectors. `0x2c1c680` makes them itself. `0x2c12690` makes them on the Action that its payload
+0x18 points to, adds a reduction classifier that lets the address-set check run for 0xca, and
then calls the router. The router checks nothing itself, but only `0x2c12690` and the
router's own arm 52 call it.

| step | central `0x2c1c680` | MultiSig `0x2c12690` | refusal (out +0 = 0xf, u16 at +0x10) |
| --- | --- | --- | --- |
| 1. effective user | `0x2a8ab70` at `0x2c1c6a2`; else the alias map: count 1 inline (`0x2c1c6f8`), count ≥ 2 `0x4717440` (`0x2c1c74e`) and `0x3ed25b0` (`0x2c1c761`); else the identity | the same at `0x2c126b2`, `0x2c1275b`, `0x2c1276e` | none |
| 2. reduction class | none: always runs step 3 | `0x36c30f0` through GOT `0x64e7a78` (`0x2c127af`); 0xca → `0x79afb0[68]` = `0x36c3115`, returns 0 | none |
| 3. address set at state +0xb78 | identity (memcmp `0x2c1c811`), then the effective user (`0x2c1c8a1`) | the same (`0x2c12841`, `0x2c128d3`), skipped when step 2 returns nonzero (`jne` at `0x2c127bb`) | 0x120 `Can only send reduce-only orders.` (`0x2c1c916`, `0x2c12a78`) |
| 4. selection | `0x2947ff0` (`0x2c1c92f`) | `0x2bdb5b0` (`0x2c12954`); its arm for 0xca, `0x60a080[68]` = `0x2bdb67f`, calls `0x2947ff0` at `0x2bdb686` | 0x158 `Invalid input length` (name over 100 bytes, `0x2948029`); 0x156 `Invalid perp DEX` (no row by that name) |
| 5. first check | `0x2c202b0` (`0x2c1c971`) | `0x2c202b0` (`0x2c12998`) | none for raw 11 |
| 6. second check | `0x2c206b0` (`0x2c1c9ac`), reduction byte 0 (`xor r8d, r8d`) | `0x2c206b0` (`0x2c129d9`), reduction byte = step 2 | 0x36 `User does not exist.`; 0x1a0 `User cannot trade the specified asset` |
| 7. adapter | `0x29467e0` at `0x2c1c9e1`: `rdi` = out, `rsi` = the value, `rdx` = the original identity, `rcx` = state | router `0x2bdbaa0` at `0x2c129f7` (payload, original identity); its arm 68 calls `0x29467e0` at `0x2bdca84` with `rdi` = its frame +0x70, `rsi` = the Action +8, `rdx` = a copy of the original identity, `rcx` = state | |

The status texts are those of the action-error Display arms (table `0x7d8c1c`, as in the adapter
packet): 0x120 → `0x46f1178`, 0x158 → `0x46f1f2d`, 0x156 → `0x46f0d64`, 0x36 → `0x46f3064`,
0x1a0 → `0x46f1541`.

What each step does on raw 11:

- **Effective user.** `0x2a8ab70` reads the map at state +0xa18. With the word there equal to
  i64::MIN it walks a B-tree (root +0xa20, height +0xa28; leaf keys at +0x7f0, 20 bytes; values at
  +8, 0xb8 bytes, with a 20-byte address at value +0xa0). On a hit it looks that address up once
  more and returns the second address if it is a key, otherwise the first. Without a hit, the
  caller reads the alias map at state +0x3ca0 (48-byte entries, key at +8, value at +0x1c). The
  two-hop map wins when both hold the caller (`two-hop-before-alias`). Both checks receive the
  effective user, and the adapter receives the original identity.
- **Address set.** A B-tree of 20-byte keys (root +0xb78, height +0xb80; leaf keys at +8, length
  u16 at +0xe6). The identity is searched first, then the effective user, so an alias in the set
  is refused too (`alias-set`).
- **Selection.** Raw 11's arm `0x5fe5ac[11]` = `0x294801b` checks the name length, finds the row
  by name (GOT `0x64e6a68` → `0x446af70`) and builds a set with one element (tag 6, flag) at
  `0x294839b`. The flag is 0 for the Main row (row +0x378 = i64::MIN, `0x29482ef`) and otherwise
  `row +0x408 != i64::MIN+1` (`0x294830d`). Errors are copied to out +0x10 at `0x2c1ca4b`, with
  tag 0xf at `0x2c1ca4f`.
- **First check.** The index into `0x60a730` is the element tag − 2, or 1 for tags 0 and 1
  (`sub rsi, 2` at `0x2c204ac`, `cmovb` at `0x2c204b5`). Element tag 6 is entry 4, `0x2c20320`: it moves to
  the next element without a test. The 0x16e refusal (`User actions frozen for token`) belongs to
  tag 1 (entry 1, `0x2c20518`, which tests only tag 1: GOT `0x64e7a88` → `0x3c48920` on state
  +0x90) and tag 4 (entry 2, `0x2c20572`: a key search in the 0x158-byte records at state +0xb0).
- **Second check.** Tag 6 is entry 4 of `0x60a744`, `0x2c2081e`: class = not flag. A zero user,
  or an address for which `0x4200710` answers true, passes without an account. Otherwise the
  account map at state +0x968 (`0x2b6e750`) must hold the user (0x36). Record byte +0x3d equal to 2
  takes the class (`mov [rbx+0x3d], r12b` at `0x2c20997`) and passes; an equal byte passes; any
  other byte gives 0x1a0 (`lea eax, [rcx*2+0x1a0]` at `0x2c209bb`). Status 0x19f (two classes in
  one selection) needs two elements, which raw 11's selection never builds.

So a raw 11 action can write the account's class byte before the adapter's 0x185 gate and the
dispatcher's own checks run (`unset-class`: 2 → 0; `flag0-dex-unset` and `main-dex-unset`:
2 → 1).

## Records

[`routes.tsv`](routes.tsv): 23 vectors × 4 modes (`central`, `multisig`, `nested`, `router`).
Each vector is a raw 11 action on a table of four DEX rows (Main `""`, `abc` and `N*101` with row
+0x408 = 0, `xyz` with row +0x408 = i64::MIN+1) with one item. The account, the alias map, the
two-hop map and the address set vary.

| vectors | central, MultiSig, nested | router alone |
| --- | --- | --- |
| `unset-class`, `same-class`, `flag0-dex-class1`, `flag0-dex-unset`, `main-dex-unset`, `set-other`, `alias-1`, `alias-2`, `two-hop-1`, `two-hop-2`, `two-hop-before-alias` | adapter, `rdx` = the caller | adapter |
| `system-user`, `zero-user` (no account) | adapter | adapter |
| `other-class`, `flag0-dex-class0` | 0x1a0 | adapter |
| `no-account`, `alias-1-account-of-caller` | 0x36 | adapter |
| `set-caller`, `alias-set`, `set-and-name-101` | 0x120 (before the selection) | adapter |
| `name-101` | 0x158 | adapter |
| `unknown-dex`, `no-account-unknown-dex` | 0x156 (before the account test) | adapter |

- The central, MultiSig and nested runs agree on 23/23 vectors: the same outcome (except the
  adapter's `rdi` and `rsi`, listed above), the same user given to both checks, and the same
  record byte +0x3d afterwards.
- The router alone reaches the adapter on 23/23 vectors and leaves +0x3d unchanged. For 0xca and
  0xba its prologue makes only the clock call `0x5c842e0` (modelled; it returns 0, 0).
- No run writes a byte of the 0x4000-byte state. The only write found is the record byte +0x3d.

## Who calls what

A byte scan (the adapter packet's `static_references`: every rel32 `call`/`jmp`/`jcc`,
RIP-relative `lea` and `R_X86_64_RELATIVE` slot) finds:

- `0x29467e0`: `0x2bdca84` (router arm 68) and `0x2c1c9e1` (central caller) only.
- `0x2bdbaa0`: `0x2c129f7` (in `0x2c12690`) and `0x2bdc843`, its own arm 52 (`0x60a360[52]` =
  `0x2bdc831`), which calls it again on a nested MultiSig payload.
- `0x2c1c680` and `0x2c12690`: one call each, `0x2bdb134` and `0x2bdb08a`, both in `0x2bda7c0`.
- `0x2bdb5b0`: `0x2c12954` only. `0x2947ff0`: `0x2bdb686` (`0x2bdb5b0`'s arm 0xca) and
  `0x2c1c92f`.
- `0x2c202b0` and `0x2c206b0`: 92 calls each, from 92 functions between `0x2c03000` and
  `0x2c20000`, `0x2c1c680` and `0x2c12690` among them.

A nested MultiSig is checked by the outer `0x2c12690`. The selection's and the classifier's arms
for 0xba (`0x60a080[52]` = `0x2bdb5d9`, `0x79afb0[52]` = `0x36c3120`) dispatch again on the
nested Action (`Action +0x20`), so steps 2 to 6 see the innermost 0xca action. The `nested` mode
runs this: a 0xba Action whose payload points to the 0xca Action. The router enters itself at
`0x2bdc843` and then calls the adapter.

**Correction.** The adapter packet's README (as of commit `b0a443be92`) said that the router passes the
adapter its arguments "without `0x2c1c680`'s earlier checks". That is true of the router's own
body, but every static path into the router passes `0x2c12690` first, which makes the same checks.
The README of
[`RE-010-node115-set-sub-deployers-adapter`](../RE-010-node115-set-sub-deployers-adapter/README.md)
now says so.

## Evidence

[`validation.txt`](validation.txt) is the output of `verify.py`. It holds:

- the FDE extents and SHA-256 of the 19 bodies run (`0x2c1c680` 1,353 B, the same digest as the
  action-dispatch window `node115-fp-action-dispatch-hip3_deploy-2c1c680`; `0x2c12690` 1,401 B;
  `0x2bdbaa0` 4,293 B; the checks and helpers);
- 11 table entries, 55 decoded anchors (with their RIP-relative targets) and the GOT slot of the
  first check's tag 1 test;
- the 7 status texts, decoded from their Display arms;
- the static references above;
- every record, and the instructions executed per body.

Model: the action packet's allocator, `memcmp` and panic models; the action packet's row layout
(0x510-byte rows at state +0x7c8, name in the schema at row +0x4a0) plus row +0x50 = the row's
index, which `0x2947ff0` reads after the lookup; the account map as in the adapter packet (one
96-byte element at state +0x970, count at +0x978, record = element +8); single-leaf B-trees for
the two-hop map and the address set; and the alias map. With two entries, its control bytes and
index slots are placed with the binary's own hash `0x4717440`, run on the key words written at state
+0x3cd8 and +0x3ce0. `alias-2` therefore shows that the hash and probe path runs and finds the
entry; it does not show that the interpreter's hash equals the node's.

## Negative controls

Each control changes the code or one table entry. It must change at least one record of the modes
it applies to, and each one does:

| control | modes | records changed |
| --- | --- | --- |
| status 0x120 → 0x121 at `0x2c1c916` | central | 3/23 |
| status 0x120 → 0x121 at `0x2c12a78` | multisig | 3/23 |
| `sete` → `setne` at `0x2c209b8` (second check's class test) | central, multisig | 8/46 |
| name bound 0x64 → 0x65 at `0x2948029` | central, multisig | 2/46 |
| status 0x36 → 0x37 at `0x2c209ac` | central, multisig | 4/46 |
| `jne` → `je` at `0x2c127bb` (classifier test) | multisig | 4/23 |
| `0x79afb0[68]` → `0x36c313d` (`mov al, 1`: reducing) | multisig | 23/23 |
| `0x60a080[68]` → `0x2bdb5f5` (empty selection) | multisig, nested | 32/46 |
| `0x60a080[52]` → `0x2bdb5f5` (no re-dispatch to the nested Action) | nested | 16/23 |

The `verify.py` of the adapter packet refuses an input with another digest; this packet loads the
image through the same module.

## Reproduce

```sh
python3 research/work-items/RE-010-node115-deploy-route-checks/verify.py
python3 research/work-items/RE-010-node115-deploy-route-checks/verify.py > research/work-items/RE-010-node115-deploy-route-checks/validation.txt
```

`--write` rewrites `routes.tsv`. Python 3.12.3 with capstone 5.0.7; about 6 s. `verify.py` imports
the adapter packet's `verify.py`, which imports the action and insert packets' `verify.py`.

## Implementation and comparison

Not yet implemented in Rust. `src/dex-registry` has no model of the effective-user maps, the
address set or the account class byte, so the deploy entry cannot apply these checks yet. The
records give the order a Rust deploy entry must follow: the address set (0x120), then the
selection (0x158, 0x156), then the class test (0x36, 0x1a0), then the adapter's 0x185 gate and
the dispatcher.

## Results and limitations

- 92 records: 23 vectors × 4 modes. Central, MultiSig and nested agree on 23/23; the router alone
  reaches the adapter on 23/23. 9/9 controls are detected. 55 anchors, 11 table entries, 19 FDE
  extents and 7 status texts match.
- The adapter and everything after it are hooked. The router's continuation `0x2bdc94e` is not
  run.
- Model limits: at most one account (`0x2b6e750`'s count-1 path); the two-hop map's B-tree variant
  only; single-leaf trees; four DEX rows. Element tags other than 6 are not run, so the first
  check's 0x16e and the second check's `0x4527670` path stay unexercised.
- What the class byte means is open. So is why row +0x408 = i64::MIN+1 (and the Main row) gives
  class 1. The two routes and the 0x1a0 text only show that the class must be the same for every
  selection a user makes.
- The class write happens before the adapter. Whether a caller of `0x2bda7c0` undoes it when the
  adapter or the dispatcher later refuses (0x185, the deployer test) is not established.
- The timed and recording stacks are not covered: their wrappers `0x52563e0` and `0x52562e0` are
  called from `0x551dcf0` and `0x550b430` after a 0x1a2 test, and from the routers' arm 68.
- **Next question:** do `0x551dcf0` and `0x550b430` (2,153 B each) make steps 1 to 6 for the
  timed and recording wrappers? Their routers `0x55f99b0` and `0x55faa80` call the wrappers from
  arm 68 too. If they do, the Rust deploy entry can take one check order for all three stacks.
