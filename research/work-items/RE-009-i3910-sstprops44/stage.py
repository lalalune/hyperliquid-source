"""Select the handle reader and block modules verbatim for the focused test."""
from hashlib import sha256
from pathlib import Path
import sys

if not __debug__:
    raise SystemExit("Assertions required")
src = Path("src/node115-db/src/block_reader")
here = Path(__file__).resolve().parent
root = Path(sys.argv[1])
work = Path(sys.argv[2])
dest = work/"block_reader"
(dest/"block_contents").mkdir(parents=True,exist_ok=True)
text = src.with_suffix(".rs").read_bytes()
start = text.index(b"use node115_block_handle_codec::{BlockHandle, DecodeStatus, InputSlice, decode_into};")
end = text.index(b"\npub mod block_contents;", start)
piece = text[start:end]
print("BlockReadError, OfflineBlockReader, index_policy",sha256(piece).hexdigest())
(work/"block_reader.rs").write_bytes(
    b"pub mod footer;\npub mod stored_block;\n" + piece + b"\npub mod block_contents;\n")
for name in ("footer.rs","index_policy.rs","stored_block.rs"):
    (dest/name).write_bytes((src/name).read_bytes())
(work/"main.rs").write_bytes((here/"main.rs").read_bytes())
(dest/"block_contents.rs").write_bytes((here/"adapter.rs").read_bytes())
file = src/"block_contents/properties.rs"
(dest/"block_contents/properties.rs").write_bytes((root/file).read_bytes())
