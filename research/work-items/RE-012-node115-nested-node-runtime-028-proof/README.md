# RE-012 #3927 · Ownership of projected startup paths during sort unwinding

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base 9cfee5563a55e8444c160e61a720e639ebd844e3.

The [projection child](../../../src/node115-startup-admission/projection/src/lib.rs)
uses its parent for supplied entry and view types. Its project_paths returns
an owned Vec<String>. This offline adapter stops before sorting that output.
The [previous producer proof](../RE-012-node115-part-node-runtime-12-proof/README.md)
establishes moves into that vector. Here the question is which object the
binary cleans up if control unwinds during the following sort.

## Observations

ELF virtual addresses from [offline.txt](offline.txt). Each wrapper passes
rsp+8 as output to its producer. It reads length at rsp+24 and, when
nonempty, pointer at rsp+16. Length one bypasses sorting. Both sort paths
pass pointer and length in rdi and rsi and normally rejoin at wrapper+0x5c.

| View | Producer call | Sort calls for 2–20 / ≥21 | Landing pad | Cleanup call |
|---|---|---|---|---|
| Directory | 0x15b5902 | 0x15b599d / 0x15b59b2 | 0x15b59bd | 0x15b59c5 |
| Non-directory | 0x15b5a22 | 0x15b5abd / 0x15b5ad2 | 0x15b5add | 0x15b5ae5 |

Both FDEs point to language-specific data areas with three call-site
intervals. Only [0xcd,0xf8) relative to each wrapper has a nonzero pad,
+0xfd with action zero. Neither the producer nor the subsequent 0x1539de0
call has that handler. Each pad saves rax in rbx, passes the same rsp+8
to 0x15bf2c0, then passes the saved value to PLT-bound _Unwind_Resume.

The helper walks the header's +8 pointer for +16 count rows at stride 24.
For nonzero row word zero it calls through 0x64df4a0 with row word one,
word zero and zero. After iteration, including the zero-count branch,
nonzero header word zero gives a tail jump through the same slot with
the backing pointer, 24 times that word and zero. RELA binds it to 0x635de30.

## Interpretation and limits

This supports ownership of both string buffers and outer storage by the
projected vector during either sort. The two cleanup calls above are
coordinator candidates for caller annotations only. Foundation window
node115-w20-unattributed-a-15bf2c0 already matches this helper under a
clap_lex RawArgs label. Shared drop code cannot uniquely identify its input
type. No new membership, byte credit, production wiring or gate claimed.
No assertion that either sort throws, that cleanup runs in a live process,
or that the release routine or exception personality is fully recovered.

## Evidence

Change types: non-ui

Test results: make doctor and make verify passed on the base. Exact rebuild
remains unavailable. The two child integration tests passed in a scratch
copy. Python 3, Capstone 5.0.7 x86-64 detail mode and pyelftools 0.32.
Run from the checkout root with a fresh scratch directory.

```sh
make doctor
make verify
s=src/node115-startup-admission
d=work/028child
mkdir -p "$d/projection"
cp -r "$s"/{Cargo.toml,src} "$d/"
cp -r "$s"/projection/{Cargo.toml,src,tests} "$d/projection/"
cargo +1.95.0 test -j2 --offline --manifest-path "$d/projection/Cargo.toml"
p=research/work-items/RE-012-node115-nested-node-runtime-028-proof
python3 "$p/verify.py" >work/028out
cmp work/028out "$p/offline.txt"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The verifier follows three .eh_frame_hdr entries to
actual CIE/FDE records, decodes all three bodies, checks internal direct
jump destinations and selected operands, and intersects direct and indirect
calls with the decoded cleanup ranges. It checks the downstream slots
against ELF relocations. No normalization or execution of captured code.

Runtime logs: [Raw offline replay](offline.txt) includes five independent
post-authentication corruptions. Both landing offsets change from 253
to 245, both cleanup arguments shift from rsp+8 to rsp, and the row
stride changes from 24 to 16, one mutation per trial. All are rejected.
