# RE-001 / #11390 / #3929: two libc wrappers beside compiler-builtins

Component: foundation / native startup linkage. Target: Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reviewed checkout baseline and final fetched-main identity are in `checks.json`.
Only this new packet is changed; the preceding branch and existing evidence remain intact.

## Result and evidence status

The issue's two compiler-builtins proximity leads have **glibc nonshared wrapper
attribution**, already supported by the public-object comparison in
[CRT/PLT source link](../RE-002-node115-crt-plt-source-link/README.md).
This packet independently rechecks its retained measurements against the current
full-digest-authenticated target. It does not claim a new public-object extraction,
source build, linked candidate, or new comparison coverage.

| Target ELF VA | Complete FDE extent | Retained public member / section | Named tail destination |
| --- | --- | --- | --- |
| `0x63f09d0` | 18 bytes, end `0x63f09e2` | `libc_nonshared.a(atexit.oS)` / `.text` | `__cxa_atexit` through PLT `0x63f0f80` |
| `0x63f09f0` | 16 bytes, end `0x63f0a00` | `libc_nonshared.a(pthread_atfork.oS)` / `.text` | `__register_atfork` through PLT `0x63f1b90` |

Both use `__dso_handle` at `0x64efa20`. Its file word is **zero** and its
`R_X86_64_RELATIVE` addend is `0x64efa20`; runtime relocation has not been executed.
The wrapper loads are to rdx and rcx respectively. The first wrapper also clears
esi. The current `.rela.plt` names and JUMP_SLOT types establish the two imported
destinations independently of objdump's misleading nearest-symbol labels.

The retained public package is Ubuntu Noble `libc6-dev` `2.39-0ubuntu8`, SHA-256
`1f03b79223d9cf1a6ed3a648f6942619dcb97b2884dba8fd12e262b6771e247a`.
Archive/member identities and the prior signed-release provenance are retained
verbatim as measurements in `measurements.json`, together with hashes of the
existing packet files, all checked against its original manifest. **Those package
signatures and original objects were not freshly checked in this run.**

The exact whole-target SHA-256, both FDEs (via their indexed pointers and actual
FDE/CIE bytes), code bytes, section boundaries, DSO relocation and both PLT/GOT
chains are current observations. Symbol attribution to glibc is supported by the
retained public-object measurements, not by proximity or section membership alone.

## Comparison method and controls

For each target wrapper, independently resolve the two destinations above. Check
every 4-byte PC32/PLT32 field with `S + A - P` using the retained object's relocation
kind, symbol and addend (-4). Zero those fields **only in an analysis view** and
hash the remaining target view against the prior full unlinked-object-section
hash. This is inverse-relocation hash validation, not construction of source or a
candidate object from target bytes. The measured view has 18 nonrelocation byte
positions and 16 relocation byte positions across the two wrappers. All positions
are checked; none is excluded from the final validation. The linked target body
hashes are also checked independently against the prior records.

The unlinked comparison's coincident equal-byte counts are 13/18 and 11/16;
these include coincident zero displacement bytes and must not be confused with
nonrelocation-position counts. The prior placed comparison accounts for 34/34.
This revalidation adds **zero** new registered raw-equal bytes.

Each of the 34 byte positions is flipped individually and rejected by the
comparator. Four truncated/extended-body controls and two shifted-start controls
are also rejected. The default replay checks the committed measurement document.
No captured executable is run, emulated, copied into a reconstruction, or linked.
No Rust implementation or runtime-behavior claim is made.

The adjacent compiler-builtins `__popcountdi2` occupies `[0x63f0960,0x63f09c2)`:
98 bytes whose current hash equals the retained published-object section hash.
It has no `.eh_frame_hdr` entry at its start. Fourteen `int3` bytes separate it
from `atexit`, and another fourteen separate the wrappers. `pthread_atfork` ends
exactly at `.text`'s end, `0x63f0a00`, where the separate `.init` section begins;
`.fini` starts at `0x63f0a1c`. These checks delimit the adjacency that made a
nearest-compared-function classification misleading. No blanket claim about
ownership of other nearby functions follows.

## Reproduce and checks

From repository root, offline, with Python 3 and pyelftools:

```sh
python3 -B research/work-items/RE-001-i11390-r6w01-libc-wrapper-attribution/replay.py
(cd research/work-items/RE-001-i11390-r6w01-libc-wrapper-attribution && sha256sum -c MANIFEST.sha256)
```

`--write` regenerates only this packet's `measurements.json` for review. Exact tool
versions, baseline checks, command outcomes and acquisition limitations are in
`checks.json`. `raw.txt` contains bounded disassembly and the successful replay.
The initial authoring run rejected an incorrect assumption that the on-disk DSO
word equalled its relocation addend; the corrected replay explicitly checks the
zero file word and separate RELA record. A read-only discovery command also failed
on a nonexistent old packet `replay.py`; no missing checker was executed.

`make doctor` and baseline `make verify` both passed (exit 0); their verbose logs
remain under ignored `work/`, as requested. The final fetch found no changes
to the target, retained CRT comparison packet, or repository AGENTS.md.
No inventory or literal analysis was changed or interpreted, so `make reproduce`
is not applicable. The coordinator owns the final full suite and catalogue checks.

## Limits and next step

A repository-only filename search found no `.deb`, `libc_nonshared.a`, relevant
`.oS` member, or published `libcompiler_builtins*.rlib` input. The original
comparison replay requires package inputs unavailable here; downloads and access
to other directories are outside this worker's authorization. Consequently,
**fresh public-object extraction and relinking are blocked**. The packet provides
revalidation of retained public-object measurements, not a substitute claim that
those missing inputs were replayed. It does not establish which original package
installation supplied the node, loader/runtime behavior, whole-image equivalence,
or any full-scope gate. No registry or milestone edits are requested.

The coordinator can use the existing authenticated public-object packet to close
the attribution lead, or supply its pinned archives inside this repository for a
fresh object-level check. That check must preserve the distinction between glibc
nonshared wrappers, scalar `.init`/`.fini` CRT fragments, and compiler-builtins.

New replay/prose are independently authored MIT material. Raw target excerpts and
retained measurements keep their original upstream rights; no upstream source or
public object is redistributed in this packet.
