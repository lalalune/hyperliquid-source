"""The independent schedule and reference records for the two net-utils callbacks."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
import json
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
LABEL = "Dropping tcp stream over concurrency limit"
FIXED = "2024-03-01T00:00:01.002003004"


def plan():
    inputs, expected, oracle = [], [], []

    def record(kind, label, addr):
        expected.append(f"{kind}\t{label}\t{addr}\n")
        oracle.append(json.dumps([FIXED, [label, addr]], separators=(",", ":"), sort_keys=True) + "\n")

    def hold(addr):
        inputs.append(f"hold {addr}\n")

    def deny(addr):
        inputs.append(f"reject {addr}\n")
        record("socket", LABEL, addr)

    # The listener keys its four permits on the socket IP as received
    # (0x2afa5ff..0x2afa691, RE-012-i3911-ip-key-cadence), so a mapped peer
    # is admitted while its plain spelling is full and has its own limit.
    # The wire record must retain the original spelling and the port.
    for host in (1, 17, 99, 253):
        addr = f"192.0.2.{host}"
        for port in range(100, 104):
            hold(f"{addr}:{port}")
        for port in range(100, 104):
            hold(f"[::ffff:{addr}]:{port}")
        deny(f"[::ffff:{addr}]:65535")
        deny(f"{addr}:0")
        inputs.append("clear\n")
    for scope in (1, 9, 255, 4294967295):
        for port in range(4):
            hold(f"[2001:db8::7%{port+1}]:{port}")
        deny(f"[2001:db8::7%{scope}]:65535")
        inputs.append("clear\n")
    for n in range(32):
        hold(f"198.51.100.{n+1}:8000")
    deny("[2001:db8::88]:8888")
    inputs.append("clear\n")
    hold("[2001:db8::88]:8888")

    start = datetime(2024, 2, 29, 23, 44, tzinfo=timezone.utc)
    for minute in range(32):
        instant = start + timedelta(minutes=minute)
        t = int(instant.timestamp())*1000
        bucket = instant.strftime("%Y-%m-%dT%H:%M:%S")
        for key in ("192.0.2.1", "2001:db8::5", "::ffff:192.0.2.2", "::1"):
            inputs.append(f"charge {t} {key} 5 5 accepted\n")
            inputs.append(f"charge {t+1} {key} 1 5 rejected\n")
            record("ip", bucket, key)
            inputs.append(f"charge {t+59999} {key} 8 5 rejected\n")
            inputs.append(f"charge {t-1} {key} 1 5 rejected\n")
        # First excess for a fresh key at an older time must use the
        # already-stored bucket, even on either side of midnight.
        inputs.append(f"charge {t-60000} 203.0.113.17 6 5 rejected\n")
        record("ip", bucket, "203.0.113.17")
    return tuple("".join(group).encode("ascii") for group in (inputs, expected, oracle))


def run(out):
    deps = out / "transport"
    manifest = ROOT / "src/net-utils/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", manifest, "--features", "tokio-permits,async-tcp",
                    "--target-dir", deps, "--message-format=short", "-j2"], cwd=ROOT, check=True)
    base, = (deps / "debug/deps").glob("libnode115_base-*.rlib")
    exe = out / "driver"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", HERE / "driver.rs", "-o", exe,
                    "-Ldependency="+str(deps / "debug/deps"), "--extern",
                    "net_utils="+str(deps / "debug/libnet_utils.rlib"), "--extern",
                    "node115_base="+str(base)], cwd=out, check=True)
    inputs, expected, oracle = plan()
    actual = subprocess.check_output([exe], input=inputs, cwd=out)
    if actual != expected:
        raise ValueError("net-utils callbacks")
    print("admission decisions", len(inputs.splitlines()), "callbacks", len(actual.splitlines()),
          "bytes", len(actual), sha256(actual).hexdigest())
    return actual, oracle
