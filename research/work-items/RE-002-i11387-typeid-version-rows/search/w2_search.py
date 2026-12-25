"""Search the builds behind three more TypeId constants of node #115. Offline, about 15 s, standard library only.

Run from any directory. The proven units of ../verify.py are fixed; only what is listed here varies.
"""
import importlib.util
from pathlib import Path

spec = importlib.util.spec_from_file_location("typeid_version_rows", Path(__file__).resolve().parents[1] / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
W2 = {"thiserror-impl2", "thiserror2-cb", "thiserror2-run", "thiserror2", "http1", "jsonrpsee-types", "serde_path_to_error",
      "tokio-native-tls", "hyper-tls-fork"}
BASE = [line for line in v.lines() if line.split("\t")[0] not in W2]
found = v.target_ids.constants(*v.target_ids.load())
rows = []


def unit(uid, crate, version, features="", deps="", kind="lib", profile="rel", build=False):
    if build:
        rows.append("\t".join([uid + "-cb", crate, version, features, "host", "build", "obj", "cb", "build-script-build", ""]))
        rows.append("\t".join([uid + "-run", crate, version, features, "run", "run", "obj", "cb", "build-script-build", uid + "-cb"]))
        deps += f",{uid}-run"
    rows.append("\t".join([uid, crate, version, features, profile, "build", "bc" if profile == "rel" else "obj", kind,
                           crate.replace("-", "_"), deps]))
    return uid


thiserror = []
for version in (f"2.0.{i}" for i in range(24)):
    for syn in ("syn2", "syn3"):
        impl = unit(f"impl/{version}/{syn}", "thiserror-impl", version, "", f"proc-macro2,quote,{syn}", "proc", "host")
        thiserror += [unit(f"thiserror/{version}/{syn}/{f.replace(',', '+')}", "thiserror", version, f, impl, build=True)
                      for f in ("default,std", "std", "")]
http = [unit(f"http/{version}/{f.replace(',', '+')}/{d.replace(',', '+')}", "http", version, f, d)
        for version in ("1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.3.1", "1.4.0", "1.4.1", "1.4.2", "1.5.0", "1.6.0")
        for f in ("default,std", "std") for d in ("bytes,fnv,itoa", "bytes,itoa")]
groups = {
    "jsonrpsee_types::error::ErrorObject": [
        unit(f"{version} {h} {t}", "jsonrpsee-types", version, "", f"{h},serde,serde_json,{t}")
        for version in ("0.24.7", "0.24.11", "0.25.0", "0.25.1", "0.26.0", "0.26.1", "0.26.2") for h in http for t in thiserror],
    "serde_path_to_error::Error<serde_json::error::Error>": [
        unit(f"path {version} {d.replace(',', '+')}", "serde_path_to_error", version, "", "itoa," + d)
        for version in (f"0.1.{i}" for i in range(8, 21)) for d in ("serde", "serde_core", "serde,serde_core")],
    "hyper_tls::client::ForceHttpsButUriNotHttps": [
        unit(f"{version}@{path or 'crates.io'} {hyper} {tls}", "hyper-tls", version + (path and "@" + path), "",
             f"bytes,{hyper},native-tls,tokio,{tls}")
        for tls in [unit(f"tokio-native-tls/{x}", "tokio-native-tls", x, "", "native-tls,tokio") for x in ("0.3.0", "0.3.1")]
        for version in ("0.4.3", "0.5.0", "0.6.0") for hyper in ("hyper", "hyper-fork")
        for path in ("", "z_forks/hyper-tls", "z_forks/hyper-tls-fork")]}

values = v.evaluate(BASE + rows)
defs = {v.name(t): t for t in v.types()}
inner = defs["serde_json::error::Error"]
for name, units in groups.items():
    t = defs[name]
    args = [v.generic.fingerprint(inner["crate"], values[inner["unit"]], inner)] if "wraps" in t else [v.generic.ERASED] * t.get("lifetimes", 0)
    hits = [u for u in units if v.generic.type_id(t["crate"], values[u], t, args).hex() in found]
    print(f"{name}: {len(units)} builds, {len(hits)} found: {'; '.join(hits)}")
