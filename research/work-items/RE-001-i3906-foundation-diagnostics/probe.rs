//! Rust 1.95.0 diagnostic data probes. The argument types are witnesses only.
use core::fmt::Write;

macro_rules! template {
    ($name:ident, $fmt:literal, $first:ident $(, $a:ident)*) => {
        #[unsafe(no_mangle)]
        pub fn $name(out: &mut dyn Write, $first: u64) -> core::fmt::Result {
            write!(out, $fmt, $first $(, $a)*)
        }
    };
}
template!(fmt_430524, "date out of range: {}", v);
template!(fmt_43058f, "{}/api_secrets.json", v);
template!(fmt_4305a3, "latest_remote_index_{}", v);
template!(fmt_430653, "{}[id={}]", v, v);
template!(fmt_431560, "{}{} {}", v, v, v);
template!(fmt_4315a4, "{}_backup{}", v, v);
template!(fmt_4315af, "output error {}: {}", v, v);
template!(fmt_4315c3, "SingletonSet could not register {}::{}", v, v);
template!(fmt_4315ea, "{}/hyperliquid_data/n_restarts_to_page.json", v);
template!(fmt_4325eb, "zip_inner {}: {}", v, v);
template!(fmt_4326e3, "{}://{}", v, v);
template!(fmt_43366c, "renamed {} -> {}\n", v, v);
template!(fmt_43367f, "spawn error {}: {}", v, v);
template!(fmt_4336a3, "Id({}, {}, {})", v, v, v);
template!(
    fmt_4336f2,
    "unable to query enough endpoints for public ip n_endpoints={} ip_to_endpoints={}\n",
    v,
    v
);
template!(fmt_43376d, "invalid index: {} != {}", v, v);
template!(fmt_433785, "{}/active", v);
template!(fmt_4345ba, "curl -fsS{} {}", v, v);
template!(fmt_43464e, "tokio_spawn_forever_outer: {}", v);
template!(fmt_43565c, "{}, {}", v, v);
template!(fmt_435662, "unknown({})", v);
template!(fmt_43566f, "{} chain={} ips=[{} {}]", v, v, v, v);
template!(fmt_436682, "hour out of range: {}", v);
template!(fmt_4366c1, "://{}:3001/", v);
template!(fmt_4366ce, "{}/code/run-client", v);
template!(fmt_43777f, "Singleton already created: {}", v);
template!(fmt_43779d, "Ren.rs {} {}", v, v);
template!(
    fmt_43782e,
    "crashing because thread_spawn_forever ended with error, err={}",
    v
);
template!(fmt_43786d, "tokio_spawn_forever error {}", v);
template!(fmt_438859, "/tmp/{}", v);
template!(fmt_438878, "wait error {}: {}", v, v);
template!(fmt_4388a2, "{}/override_public_ip_address", v);
template!(fmt_4388c0, "using override public ip address: {}", v);
template!(fmt_4388e5, "{}.tolerance", v);
template!(fmt_43893c, "err_appender_{}", v);
template!(fmt_439955, "{}_{}", v, v);
template!(
    fmt_439974,
    "{} WARN >>> {} @@ {} @@ [n_failed_signatures: {}] @ [signature: {}]\n\n",
    v,
    v,
    v,
    v,
    v
);
template!(fmt_4399ba, "{}label={}: {}", v, v, v);
template!(
    fmt_4399c8,
    "{} ERROR >>> {} @@ {} @@ [n_logs_swallowed: {}]\n\n",
    v,
    v,
    v,
    v
);
template!(
    fmt_4399fa,
    "multiple equivalence sets detected for public ip n_endpoints={} ip_to_endpoints={}\n",
    v,
    v
);
template!(fmt_43aaa0, "{} ERROR >>> {} @@ {}\n\n", v, v, v);
template!(fmt_43aafa, "/tmp/curl.{}", v);
template!(fmt_43caba, "write_bytes_to_file {}, {}: {}", v, v, v);
template!(
    fmt_43cae9,
    "[error] {} @@ [self: {}] @ [popped_lock_id: {}] n_occurrences={}\n",
    v,
    v,
    v,
    v
);
template!(fmt_43d024, "{}.{}", v, v);
template!(fmt_43dbf0, "invalid date: {}", v);
template!(fmt_43ec65, "invalid ip address: {}\n", v);
template!(fmt_43fe7b, "copy_file: source file {} doesn't exist", v);
template!(fmt_43fecd, " --connect-timeout {}", v);
template!(fmt_440e4f, "Alerting if slack configured: {} {}", v, v);
template!(fmt_440ecb, " -o {}", v);
template!(fmt_440ed2, "tried to get build_dir of {}, a bug?", v);
template!(fmt_440f12, "{}::{}", v, v);
template!(fmt_440f9b, "{} crashing process name={}:\n{}", v, v, v);
template!(fmt_441f19, "BUG: {}", v);
template!(fmt_441f6a, "{}/last_known_public_ip.json", v);
template!(fmt_442df6, "file_n_lines empty wc output {}", v);
template!(
    fmt_442e16,
    "Shell::output() failed. cmd: \"{}\". output: \"{}\"",
    v,
    v
);
template!(fmt_442ec5, "unable to load last known public ip: {}", v);
template!(fmt_4449ac, "invalid voter: {}", v);
template!(fmt_4449be, "{}/data/log/{}/{}/{}", v, v, v, v);
template!(fmt_4449d2, "{}/data/log/{}/error/{}", v, v, v);
template!(fmt_444a49, "{}, {}: {}", v, v, v);
template!(fmt_445923, "{}_overflow{{}}", v);
template!(fmt_44594e, "Sampler: {}", v);
template!(fmt_446b0f, "mv {}", v);
template!(fmt_446bc2, "://{}/", v);
template!(
    fmt_446c22,
    "[error] {} @@ [lock_ordering_violations: {}] n_occurrences={}\n",
    v,
    v,
    v
);
template!(fmt_447b71, "bad lock_id_ref {}\n", v);
template!(fmt_447bc5, "```{}```", v);
template!(fmt_448a8e, "lazy mutex: {}\n", v);
template!(
    fmt_448ac7,
    "fod_age could not convert file mtime to SystemDuration {}: {}",
    v,
    v
);
template!(fmt_448b05, "[error] {} n_occurrences={}\n", v, v);
template!(fmt_448b64, "dropping alert: {}", v);
template!(fmt_448b77, "{}/data/{}", v, v);
template!(fmt_448b95, "--api-url {}", v);
template!(fmt_448ba2, "{} @@ [ip: {}]", v, v);
template!(fmt_448bb1, "{} zip-and-upload", v);
template!(fmt_448cf7, "Crasher: {}", v);
template!(fmt_44924b, "validator_latency/{}", v);
template!(fmt_449a91, "{}/aws_build/{}", v, v);
template!(fmt_449aa0, "zip_inner_retry {}, {}: {}", v, v, v);
template!(fmt_449b0f, "{}/", v);
template!(fmt_44a8ce, "failed to recover voters, first error: {}", v);
template!(
    fmt_44a8f8,
    " --header 'Content-Type: application/json' --data '@{}'",
    v
);
template!(fmt_44a931, "{}/data/log/{}/warn/{}", v, v, v);
template!(fmt_44b80f, "zip_inner: {}", v);
template!(fmt_44b88f, "[{} {}]", v, v);
template!(fmt_44c618, "lz4 -q -9 {} {} {}", v, v, v);
template!(
    fmt_44c67f,
    "async_sleep_retry retried {} for sleep times {} last err {}",
    v,
    v,
    v
);
template!(fmt_44c92b, "{} connection listener", v);
template!(fmt_44d458, "{} (not alerting because alerted recently)", v);
template!(fmt_44d4d1, "unable to query ip endpoint: {}\n", v);
template!(fmt_44e48f, "accumulator_buckets/{}", v);
template!(fmt_44f190, "Singleton never created: {}", v);
template!(fmt_44f20c, "warn_appender_{}", v);
template!(
    fmt_44f247,
    "crashing process because tokio_spawn_forever ended, name={} err={}",
    v,
    v
);
template!(fmt_44f615, "{}/hyperliquid_data/{}", v, v);

#[unsafe(no_mangle)]
pub fn rayon() -> &'static str {
    "unexpected rayon thread index"
}

#[unsafe(no_mangle)]
pub fn ordering() -> &'static str {
    "lock ordering violations"
}

#[unsafe(no_mangle)]
pub fn recursive() -> &'static str {
    "recursive lock"
}

// Only the names and nesting of these Debug models are compared.
// Payload types force emission of the formatters and carry no layout claim.
macro_rules! debug_names {
    ($ty:ident { $($field:ident),+ }) => {
        #[derive(Debug)]
        pub struct $ty { $(pub $field: u64),+ }
    };
}

debug_names!(CodeLocation { fln, line });
debug_names!(LockId {
    inner,
    deadlock_detection
});
debug_names!(LockLocation { id, call_location });
debug_names!(LockOrderWitness {
    a_lock_code_location,
    b_lock_code_location
});
debug_names!(LockOrderingViolation {
    reverse_edge,
    reverse_witness,
    lock_a,
    lock_b
});
debug_names!(ZipInnerArgs {
    silent,
    remove_orig
});
debug_names!(LogSettings {
    level,
    err_fln,
    stdout_fln,
    throttle,
    log_to_stdout,
    n_overflow_files,
    custom_dir
});

#[unsafe(no_mangle)]
pub fn debug_roots(
    out: &mut dyn Write,
    values: &(
        CodeLocation,
        LockId,
        LockLocation,
        LockOrderWitness,
        LockOrderingViolation,
        ZipInnerArgs,
        LogSettings,
    ),
) -> core::fmt::Result {
    write!(out, "{values:?}")
}
