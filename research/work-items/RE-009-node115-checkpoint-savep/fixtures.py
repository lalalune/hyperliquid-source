"""Compare synthetic checkpoint output with independently constructed byte streams."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def uint(value):
    if value < 128:
        return bytes([value])
    for tag, size in enumerate([1, 2, 4, 8], 0xcc):
        if value < 1 << (8*size):
            return bytes([tag])+value.to_bytes(size, "big")
    raise OverflowError(value)


def key(text):
    return bytes([0xa0+len(text)])+text.encode()


def check(binary):
    with tempfile.TemporaryDirectory(prefix="save115-") as tmp:
        root = Path(tmp)/"save"
        subprocess.run([binary, root], check=True)
        expected = set()
        for n in (0, 1, 9, 10, 99, 100, 127, 128, 255, 256, 9999, 10000, 65535,
                  65536, 2**32-1, 2**32, 2**63, 2**64-1):
            folder = root/str(n)
            assert (folder/"cp_checkpoint_height").read_bytes() == str(n).encode()
            assert (folder/"value.RmP").read_bytes() == uint(n)
            expected.add(folder)
        hashes, named = {}, bytearray(b"\x83")
        for field, count, size, fill in [("accounts_hash", 127, 128, 0),
                                         ("contracts_hash", 65535, 65536, 127),
                                         ("storage_hash", 2**32, 2**64-1, 255)]:
            hashes[field] = dict(n_elements=count, n_bytes=size, hash=[fill]*2048)
            named.extend(key(field)+b"\x83"+key("n_elements")+uint(count)+key("n_bytes")+
                         uint(size)+key("hash")+b"\xc5\x08\x00"+bytes([fill])*2048)
        pretty = json.dumps(hashes, indent=2).encode()
        for leaf in ["lt_hashes.json", ".rmp", "name.rmp.", "other.rmp.json"]:
            assert (root/leaf).read_bytes() == pretty
            expected.add(root/leaf)
        assert (root/"named.rmp").read_bytes() == named
        assert (root/"blocked").read_bytes() == b"file"
        assert set(sorted(root.iterdir())) == expected | {root/"named.rmp", root/"blocked"}
        print("Independent comparisons passed for 36 height files and 5 hash files")
        print("Pretty JSON bytes", len(pretty), "named MessagePack bytes", len(named))


if __name__ == "__main__":
    check(sys.argv[1])
