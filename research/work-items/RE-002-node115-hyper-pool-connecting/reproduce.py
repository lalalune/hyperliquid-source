import os, subprocess, sys
T = os.environ["TMPDIR"] + "/hpc"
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
run(["rustc", "+1.95.0", "--version"], P)
cargo("f16-body-cgu2", os.path.join(P, "harness", "f16-body-cgu2"))
run(["python3", "census.py", "--generate", "f16-body-cgu2=%s/f16-body-cgu2/release/deps" % T], P)
run(["python3", "census.py", "--verify"], P)
run(["sha256sum", "bodies.bin", "census.json"], P)
