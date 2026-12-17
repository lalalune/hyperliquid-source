# RE-010 #3920: name lookup result ownership and error-byte propagation

- Component: `dex-registry`; worker 37, static inspection only.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Examined repository revision: `1adeb7f9141e8f00ffc700769619bc631a1c700f`.
- Observation: linked edges, complete FDE extents, instruction boundaries and
  path-conditioned byte provenance. Inference: Rust `Result`, `Option`, PDI and
  clearinghouse names. Original source ownership and spelling remain unproven.
- Scope: the result boundary between name lookup, symbol splitting and optional
  PDI conversion. No production implementation, registry edits or gate request.

## Gap and overlap check

The existing `RE-007-node115-dex-registry-identity-batch-3` packet explicitly
leaves the symbol wrapper's concrete error ABI and the spot wrapper's result
ABI outside its proof. Its external adapter projects onto `Option<Pdi>`.
`RE-007-node115-dex-registry-clearinghouses-identity` reports twelve failed
source shapes for the spot wrapper's second error copy. The name-guard packet
leaves GOT slot `0x64e6a68` unresolved. Existing lookup semantics and the broad
caller census are already covered; this packet does not claim them as new work.
Catalogue `seed-candidates.json` has no inferred reference-address seeds.

This increment supplies the missing cross-function result contract and a
mechanically checked byte-origin proof for the double copy. It does not solve
why rustc generated that copy, or claim a new compiled match.

## Evidence

All addresses are original ELF virtual addresses, not rebased analysis addresses.
`observations.json` records file offsets, actual `.eh_frame` FDE/CIE addresses,
complete-body digests and the three decoded link edges. `error-flow.tsv` retains
compact original instruction bytes for the contract and entire error-copy path.

| FDE range (exclusive end) | Role |
| --- | --- |
| `0x434fae0..0x434fc29` | Existing name guard; lookup at `0x434fb11` |
| `0x446ad60..0x446aee2` | Spot/name to optional PDI conversion |
| `0x446aef0..0x446af68` | Symbol prefix extraction and tail forwarding |
| `0x446af70..0x446b06e` | Name lookup returning a clearinghouse row pointer |

1. The guard call, optional-PDI wrapper call at `0x446addd`, and symbol wrapper
   tail jump at `0x446af62` all address `0x64e6a68`. Its symbol-zero
   `R_X86_64_RELATIVE` addend is exactly `0x446af70`. No operand is masked.
2. The lookup's successful payload at output `+8` is `r12`: the vector's base
   pointer plus zero or more `0x510` strides. Its tag is `0x1a2`. This is a row
   pointer, not an integer PDI or an Option discriminant. The symbol wrapper
   saves incoming `rdi` in `r15`, preserves it, restores `rdi`, and tail-jumps to
   this lookup. Therefore it returns that same pointer-valued result carrier.
   The adapter in batch-3 is a comparison stand-in, not this ABI's definition.
3. The optional-PDI wrapper recognizes exactly the four bytes `spot`, before
   consulting the vector. That arm writes tag `0x1a2` at `+0` and a zero qword
   at `+8`. Other successful lookups load the returned row's `+0x50` qword,
   write a one qword at output `+8`, and write that PDI at `+0x10`. Four-byte
   non-spot names use the inlined scan and the same `+0x50` projection; other
   lengths call the linked name lookup. These are different result payloads.
4. For an out-of-line lookup returning a tag other than `0x1a2`, the branch at
   `0x446aded` reaches `0x446ae0b`. A static def/use pass follows `mov`, `movzx`
   and `movaps` through `0x446aeb9`. Every output byte in `[0,112)` has exactly
   the corresponding origin in callee result storage `[rsp+0x70,rsp+0xe0)`.
   Tag bytes travel through `eax/ax`, bytes 2..7 through split stack stores,
   bytes 8..15 through `rcx`, and bytes 16..111 through six vector transfers.
   There is no truncation, tag remapping or pointer-to-index projection on this
   branch. This is byte provenance, not a claim that padding is initialized.

The four-byte inline lookup miss instead sets tag `0x156` before joining the
copy-out block. It does not initialize the full staging area. Consequently,
**the complete-byte identity statement applies only to the out-of-line error
branch**. Likewise, successful None does not initialize an optional PDI value,
and neither success arm specifies all 112 carrier bytes. These distinctions
matter for constructing future ABI comparisons without reading Rust padding.

## Reproduce

From the assigned repository root, through `./run` when using the controller:

```sh
make -j2 doctor verify > work/worker37/doctor-verify.log 2>&1
make -j2 reproduce > work/worker37/reproduce.log 2>&1
python3 -B research/work-items/RE-010-i3920-dex-registry-ownership-name-result-flow/replay.py
```

Python 3.12.3 and Capstone 5.0.7; repository `elf_index` and `fde_extents`
decode ELF sections and actual unwind records. Capstone x86-64 Intel syntax,
full linear decoding of these four extents. No captured instructions execute;
the byte-origin pass is a static, selected-basic-block analysis. It assumes the
error branch is selected, not that any runtime fixture reaches it. `--write`
regenerates the two compact evidence outputs. The default checks exact equality.

## Verification and limitations

`verification.log` records passing focused replay, `make doctor verify` and
`make reproduce`. The latter reproduced both retained inventories as part of
its standard check; no visor execution or independent visor research occurred.
Eight controls reject: wrong copy destination, Ok discriminant, spot length
boundary, PDI field offset, Some discriminant, GOT displacement, FDE end, and
whole-file digest. Byte-origin boundaries 0, 1, 2, 7, 8, 15, 16, 110, 111 and
the exclusive upper bound 112 are checked. Six instruction mutations are
validated below the digest check; modified target data remains memory-only.

The initial `git pull --ff-only origin main` exited 1 with
`fatal: fetch-pack: invalid index-pack output`.
Two `timeout 45 git fetch origin main` attempts exited 124 with empty logs.
Latest-main freshness therefore could not be established; this packet is bound
to the stated checkout revision. No network failure is treated as a pass.

No Rust implementation or new compiled comparison is claimed. No masks, new
function denominator, module ownership inference from panic locations, whole-ELF
identity, or completion credit. The vector element's original Rust type,
initialized error variant fields, unwind behavior, and all other callers remain
outside this proof. Next: recover the enum carrier and compiler/source shape
that preserves the two-stage error move, then compare the complete 386-byte
wrapper without conflating its payload with the tail-forwarding wrapper.
