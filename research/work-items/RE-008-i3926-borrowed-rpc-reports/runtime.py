"""Bind the Rust net-utils projection to the writer with an independent line oracle."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
VECTORS = HERE.parent / "RE-012-i3911-requester-outcome/vectors.tsv"
DIGEST = "4e929bf87da7c762a1b53b76dfa004e79d9c8851f094864e41d0fd4a876d7895"


def plan():
    data = VECTORS.read_bytes()
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError("recorded inputs")
    requests, skipped, lines, packed = [], [], [], bytearray()

    def put(source, flag, length, last):
        if flag == 2:
            reply = {"Err": "RpcNoPeerResponse"}
            if length is not None or last:
                raise ValueError("borrowed error")
        else:
            if flag != int(length > 0) or len(last) != flag * 32:
                raise ValueError("status payload")
            reply = {"Ok": {"n": length, "last_block_hash": "0x" + last.hex() if last else None}}
        # A deterministic range for the test. The result vectors do not
        # contain the query bytes.
        query = {"after_round": len(requests), "until_block_hash": "0x" + "42"*32}
        line = ["2024-02-29T07:08:09.010203", ["Rpc requester response", query, reply]]
        lines.append(json.dumps(line, separators=(",", ":"), sort_keys=True) + "\n")
        requests.append(source + "\n")
        packed.append(flag)
        if flag != 2:
            packed.extend(length.to_bytes(8, "little"))
            packed.extend(last)

    for row in data.decode("ascii").splitlines()[1:]:
        _, _, source, tag, bit, word, last, _, _ = row.split("\t")
        if source in ("error:0x10", "error:0x20"):
            # These enum cases cannot be produced by PeerReply.
            skipped.append(source)
        elif (tag, bit, word, last) == ("0x12", "2", "&result", "-"):
            put(source, 2, None, b"")
        elif tag == "0x2e":
            value = b"" if last == "-" else bytes([int(last.removeprefix("item"))+1])*32
            put(source, int(bit), int(word), value)
        else:
            raise ValueError("outcome")
    if len(requests) != 8 or skipped != ["error:0x10", "error:0x20"]:
        raise ValueError("requester coverage")
    for n in range(301):
        put(f"length:{n}", int(n > 0), n, n.to_bytes(8, "little") * 4 if n else b"")
    return "".join(requests).encode(), bytes(packed), "".join(lines).encode()


def run(out):
    requests, expected, _ = plan()
    deps = out / "net"
    manifest = ROOT / "src/net-utils/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", manifest, "--features", "peer-response",
                    "--target-dir", deps, "--message-format=short", "-j2"], cwd=ROOT, check=True)
    driver = out / "projection"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", HERE / "driver.rs", "-o", driver,
                    "-Ldependency="+str(deps / "debug/deps"), "--extern",
                    "net_utils="+str(deps / "debug/libnet_utils.rlib")], cwd=out, check=True)
    wire = subprocess.check_output([driver], input=requests, cwd=out)
    if wire != expected:
        raise ValueError("net-utils projection disagrees with the recorded or synthetic cases")
    print("net-utils 8 recorded + 301 lengths", len(wire), sha256(wire).hexdigest())
    return wire
