# RE-012 #3911 · Decompression error size and payload

Linux x86-64 hl-node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Transport / vendored-crates. The candidate and ID come from
RE-012-i3911-lz4-error-and-limited-display. Its offline Rust 1.95.0
ThinLTO archive retains this section at [1112, 1288). The existing
proposal was absent from the live registry. This replay checks it
against independent registered consumers before selecting just this FDE.

The conversion calls 0x4775d40 at 0x4775f2e. The constructor stages
16 bytes at +56 and eight at +72. The pointer loaded from 0x6496b38
leads to 0x477a940. The slot 24 bytes later leads to 0x4775b10,
where the candidate payload address is formed with displacement 56.
The destructor's normal tail jump and unwind call both supply size
80 to the same deallocator slot. The constructor's allocation and
failure paths request that size too.

The constructor landing pad and destructor independently compare the
tag at +8 against two and pass +16 to 0x47795c0. This links the error
cleanup paths without inferring the entire table or Rust type identity.
The constructor alone contributes 154/176 raw and 152/152 stable bytes.
Verify all six field destinations and reject one mutation per byte.
No additional table, destructor or caller credit. No target execution.

From the checkout root with the pinned index and Capstone

    a=research/work-items/RE-012-i3911-decompress-error-layout
    (cd "$a" && sha256sum -c MANIFEST.sha256)
    python3 "$a/verify.py"
    PYTHONPATH=tests python3 -m unittest test_decompress_error_layout_115
    python3 tools/byte_window_overlaps.py

Generation used verify.py --emit followed by make catalogue.
