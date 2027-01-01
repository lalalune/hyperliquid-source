import os, subprocess, sys
T = os.environ["TMPDIR"] + "/hfs"
P = os.path.dirname(os.path.abspath(__file__))
log = open(os.path.join(P, "offline.log"), "w")
def run(argv, cwd, env=None, display=None):
    rel = os.path.relpath(cwd, P)
    log.write("$ cd " + rel + " && " + (display or " ".join(argv)).replace(T, "<tmp>") + "\n")
    r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, env=env)
    out = (r.stdout + r.stderr).replace(T, "<tmp>").replace(os.path.expanduser("~"), "~")
    lines = [l for l in out.splitlines() if not l.strip().startswith(("Compiling", "Downloaded", "Locking"))]
    log.write("\n".join(lines) + "\n[exit %d]\n" % r.returncode)
    log.flush()
    if r.returncode:
        sys.exit(r.returncode)
def cargo(lane, cwd):
    env = {**os.environ, "CARGO_INCREMENTAL": "0", "CARGO_TARGET_DIR": T + "/" + lane, "RUSTFLAGS": "-C save-temps"}
    display = 'CARGO_INCREMENTAL=0 CARGO_TARGET_DIR=%s/%s RUSTFLAGS="-C save-temps" cargo +1.95.0 build --release --offline --locked' % (T, lane)
    run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked"], cwd, env=env, display=display)
for lane in ("axum-cgu1", "f16-vtbin", "f16-vtbin-cgu1"):
    run(["rustc", "+1.95.0", "--version"] if lane == "axum-cgu1" else ["true"], P)
    cargo(lane, os.path.join(P, "harness", lane))
run(["python3", "census.py", "--generate"] + ["%s=%s/%s/release/deps" % (l, T, l) for l in ("axum-cgu1", "f16-vtbin", "f16-vtbin-cgu1")], P)
run(["python3", "census.py", "--verify"], P)
run(["python3", "typeid_check.py"], P)
run(["sha256sum", "bodies.bin", "census.json", "typeid.json"], P)
