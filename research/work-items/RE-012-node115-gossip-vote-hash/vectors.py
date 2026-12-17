"""Recheck the same public recovery inputs with the independently built BLAKE3 crate."""
import argparse
import hashlib
from pathlib import Path
import runpy
import subprocess

HERE = Path(__file__).resolve().parent
PREVIOUS = HERE.parent / "RE-010-node115-digest-votes"


def vectors(reference):
    # Keep both the earlier hypothesis and the exact inputs it used.
    old = (PREVIOUS / "vectors.tsv").read_bytes()
    if hashlib.sha256(old).hexdigest() != "dcd2bbef6981b43a174632cf55ab6c84b53e125f501678b648d8e99ab731fc64":
        raise ValueError("earlier fixture changed")
    recover = runpy.run_path(str(PREVIOUS / "vectors.py"))["recover"]
    lines = ["height\tdigest\tpreimage\tblake3\taddress\tsha256\tsha256_address"]
    for row in old.decode().splitlines()[1:]:
        height, digest, raw, sha, prior = row.split("\t")
        preimage = bytes.fromhex(raw)
        if hashlib.sha256(preimage).hexdigest() != sha or recover(bytes.fromhex(sha)).hex() != prior:
            raise ValueError("earlier result")
        hashed = bytes.fromhex(subprocess.check_output([reference, "--reference"], input=preimage).decode())
        signer = recover(hashed).hex()
        if len(hashed) != 32 or hashed.hex() == sha or signer == prior:
            raise ValueError("digest or recovered address did not distinguish algorithms")
        lines.append("\t".join([height, digest, raw, hashed.hex(), signer, sha, prior]))
    return "\n".join(lines) + "\n"


def tracker(reference):
    old = (HERE.parent / "RE-010-node115-digest-tracker/votes.tsv").read_bytes()
    if hashlib.sha256(old).hexdigest() != "57011b993eaeaec15dd17feeee32a8e3eace27c87492b0bdf91811e711d03d80":
        raise ValueError("earlier tracker fixture changed")
    public = runpy.run_path(str(HERE.parent / "RE-010-node115-withdrawal-signatures/vectors.py"))
    rows = ["height\tbyte\tblake3\teven\todd"]
    for row in old.decode().splitlines()[1:]:
        height, byte, sha, even, odd = row.split("\t")
        msg = b"\x92" + public["curve"].encode(int(height)) + b"\xd9\x420x"
        msg += bytes([int(byte)] * 32).hex().encode()
        if hashlib.sha256(msg).hexdigest() != sha:
            raise ValueError("tracker input")
        hashed = bytes.fromhex(subprocess.check_output([reference, "--reference"], input=msg).decode())
        signers = [public["public_signer"](hashed, p).hex() for p in (0, 1)]
        if len(set(signers + [even, odd])) != 4:
            raise ValueError("parity and digest must distinguish signers")
        rows.append("\t".join([height, byte, hashed.hex(), *signers]))
    return "\n".join(rows) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("reference")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, generate in [("vectors.tsv", vectors), ("votes.tsv", tracker)]:
        result = generate(args.reference)
        path = HERE / name
        if args.write:
            path.write_text(result)
        if result.encode() != path.read_bytes():
            raise ValueError("expected vectors changed")
    print("13 equal preimages, 13 distinct digests, 13 distinct public recovery addresses")
    print("8 tracker candidates, 16 additional public recovery addresses at both parities")
