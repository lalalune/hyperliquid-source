The original input list and manifest are preserved as inputs.original.sha256
and MANIFEST.original.sha256. The original comparator pin differs from the live hash after
3de0a64c07 added native relocation relaxation handling to the unwind comparator.
The live input list binds that exact tool revision. The replay still requires
the original observations and mutation checks. No result, expected frame,
relocation binding or comparison mask was changed for the new tool.

From the repository root, run `python3 -B research/work-items/RE-001-i11364-w12n13-watch-unwind/replay.py` and check the
packet manifest. No new coverage is claimed by this revalidation.
