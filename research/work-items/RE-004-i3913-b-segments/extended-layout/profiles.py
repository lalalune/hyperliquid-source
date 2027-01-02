"""Compare debug archive symbols with release metadata and relocations."""
import subprocess

from metadata import arguments, fingerprint, one_symbol, out, probe, require, extract

for name, log in (("b", "dev"), ("alias", "alias-dev")):
    archive, = sorted((out / name / "debug/deps").glob("libnode115_fee_segments-*.rlib"))
    symbols = subprocess.check_output(["nm", str(archive)], text=True)
    pair = [one_symbol(symbols, "_ZN12node115_fees11volume_fold18accumulate_compact17h"),
            one_symbol(symbols, "_ZN20node115_fee_segments5batch17h")]
    values = []
    for crate in ("node115_fees", "node115_fee_segments"):
        debug = fingerprint(name, crate, "debug")
        release = fingerprint(name, crate)
        require(debug["path"] == release["path"] and debug["profile"] != release["profile"], "profile")
        for mode, run, fp in (("debug", log, debug), ("release", name, release)):
            meta, artifact = arguments(run, crate)
            print(name, crate, mode, fp["path"], fp["profile"], meta, artifact, flush=True)
            if mode == "debug":
                values.append(meta)
    print("debug", *pair, flush=True)
    require(probe(*values) == pair, "debug metadata did not predict both names")
    rows = extract(out / name)[1]
    other = [rows[i]["symbol"] for i in (0, 2)]
    print("release", *other)
    require(all(a != b for a, b in zip(pair, other)), "undistinguished profile")
