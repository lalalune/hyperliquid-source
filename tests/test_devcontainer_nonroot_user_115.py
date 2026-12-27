"""The devcontainer must not run as root.

The image defaulted to root and devcontainer.json set no remoteUser. On a
Linux host the bind-mounted workspace keeps the host uid (typically 1000),
so the postCreate ./scripts/setup.sh ran git as root in a uid-1000-owned
repository and died with "detected dubious ownership", and any files it did
create (.venv, node_modules, target/) landed root-owned on the host. The
ubuntu:24.04 image already ships a non-root ubuntu user (uid 1000); running
as it lets the devcontainer tooling remap its uid/gid to the host user's
(updateRemoteUserUID, on by default on Linux) and re-own its home
directory, so the Rust homes must live under that home, not root-owned /opt.
"""
import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DevcontainerNonrootUserTest(unittest.TestCase):
    def test_remote_user_is_the_images_nonroot_user(self):
        config = json.loads(
            (ROOT / ".devcontainer" / "devcontainer.json").read_text(
                encoding="utf-8"))
        self.assertEqual(config.get("remoteUser"), "ubuntu")

    def test_dockerfile_runs_and_installs_rust_as_that_user(self):
        dockerfile = (ROOT / ".devcontainer" / "Dockerfile").read_text(
            encoding="utf-8")
        self.assertIn("FROM --platform=linux/amd64 ubuntu:24.04", dockerfile)
        self.assertRegex(dockerfile, r"(?m)^USER ubuntu$")
        # Rust homes under the remote user's home so a uid remap re-owns
        # them and setup.sh can install toolchain components as that user.
        self.assertIn("RUSTUP_HOME=/home/ubuntu/.rustup", dockerfile)
        self.assertIn("CARGO_HOME=/home/ubuntu/.cargo", dockerfile)
        self.assertIn('PATH="/home/ubuntu/.cargo/bin:${PATH}"', dockerfile)
        self.assertNotIn("/opt/rustup", dockerfile)
        self.assertNotIn("/opt/cargo", dockerfile)
        # The toolchain install itself must run after the USER switch.
        self.assertLess(dockerfile.index("USER ubuntu"),
                        dockerfile.index("rustup toolchain install 1.95.0"))


if __name__ == "__main__":
    unittest.main()
