//! Node #115 `base/src/fu.rs` file publication as used by the EVM restore.
//!
//! 0x15024a0 writes the bytes to a staged file below the configured base,
//! prepares the destination's parent and publishes the staged file with an
//! external `mv` built by 0x1502da0. Neither the file nor a directory is
//! synced and the node never calls `rename` itself. A failure after the
//! staged write leaves the staged file in place. 0x1505a50 publishes an
//! empty file only when the destination is not a regular file.
//! See research/work-items/RE-009-node115-restore-publication-staging.
use std::{
    fs::{self, DirBuilder},
    io,
    os::unix::fs::DirBuilderExt,
    path::Path,
    process::{Command, Stdio},
    time::{SystemTime, UNIX_EPOCH},
};

/// Relative staging directory from the template at 0x44b7f0.
pub const STAGING_DIR: &str = "fu_write_string_to_file_tmp";

/// 0x15020f0, also inlined in 0x15024a0, 0x1505a50 and 0x1502f90. The
/// parent is used only when it is UTF-8, otherwise the whole path. The
/// directory check precedes recursive creation with mode 0o777.
pub fn ensure_dirs(path: &Path) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|parent| parent.to_str().is_some())
        .unwrap_or(path);
    if super::metadata_probe::is_dir(dir, crate::owned_db_home::OwnedDbDir::initialize_build_mode) {
        return Ok(());
    }
    DirBuilder::new()
        .recursive(true)
        .mode(0o777)
        .create(dir)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("ensure_dirs {}: {error}", dir.display()),
            )
        })
}

/// 0x1502f90: `{base}/tmp/{relative}`. Only when that parent cannot be
/// prepared and the parent of `/tmp/` + the whole primary can, the latter
/// is returned. Both preparation errors are dropped.
pub fn staging_path(base: &str, relative: &str) -> String {
    let primary = format!("{base}/tmp/{relative}");
    if ensure_dirs(Path::new(&primary)).is_ok() {
        return primary;
    }
    let fallback = format!("/tmp/{primary}");
    if ensure_dirs(Path::new(&fallback)).is_ok() {
        fallback
    } else {
        primary
    }
}

/// Shape of the 0x1501360 name: the UTC date-time display, `_` and the
/// decimal word, with spaces replaced. The fraction follows the three
/// precisions of the native time display. See RE-012-generated-name-115.
pub fn generated_name(unix_seconds: i64, nanos: u32, word: u32) -> String {
    let days = unix_seconds.div_euclid(86_400);
    let second = unix_seconds.rem_euclid(86_400);
    // Civil date from days since 1970-01-01 (proleptic Gregorian).
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let mut name = if (0..=9_999).contains(&year) {
        format!("{year:04}-{month:02}-{day:02}")
    } else {
        format!("{year:+05}-{month:02}-{day:02}")
    };
    // The native date-time separator is a space, replaced afterwards.
    name.push_str(&format!(
        "_{:02}:{:02}:{:02}",
        second / 3_600,
        second / 60 % 60,
        second % 60
    ));
    if nanos == 0 {
    } else if nanos % 1_000_000 == 0 {
        name.push_str(&format!(".{:03}", nanos / 1_000_000));
    } else if nanos % 1_000 == 0 {
        name.push_str(&format!(".{:06}", nanos / 1_000));
    } else {
        name.push_str(&format!(".{nanos:09}"));
    }
    format!("{name}_{word}")
}

// 0x1501360 consumes one word before calling the UTC producer at
// 0x1629690. A failed clock conversion never reaches the formatter.
fn read_name(draw: impl FnOnce() -> u32, clock: impl FnOnce() -> SystemTime) -> String {
    let word = draw();
    let elapsed = clock()
        .duration_since(UNIX_EPOCH)
        .expect("system time before Unix epoch");
    // First second of 262143-01-01, beyond the packed date range.
    assert!(
        elapsed.as_secs() < 8_210_266_876_800,
        "UTC date out of range"
    );
    generated_name(elapsed.as_secs() as i64, elapsed.subsec_nanos(), word)
}

/// Draw one word before reading UTC. The node holds the thread-local
/// generator through formatting. Isolated builds without the generator
/// use a fresh standard library hasher key as a substitute.
///
/// # Panics
/// Panics when the clock precedes the Unix epoch or exceeds year 262142.
pub fn current_name() -> String {
    #[cfg(feature = "staging-rng")]
    let mut rng = rand::thread_rng();
    #[cfg(feature = "staging-rng")]
    let draw = || rand::RngCore::next_u32(&mut rng);
    #[cfg(not(feature = "staging-rng"))]
    let draw = || {
        use std::{collections::hash_map::RandomState, hash::BuildHasher};
        RandomState::new().hash_one(()) as u32
    };
    read_name(draw, SystemTime::now)
}

/// Run a command to completion with its output discarded, as the runner
/// 0x1535fd0 is asked to by the move's output tag 0. The node renders the
/// arguments for `/bin/sh -c`; this runs them directly with a null stdin.
/// The error text for a nonzero status is not the node's.
pub fn execute(mut command: Command) -> io::Result<()> {
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{} exited with {status}",
            command.get_program().to_string_lossy()
        )))
    }
}

/// The text the move 0x1502da0 hands to the runner. The renderer 0x15b0450
/// drops words that are empty or Unicode whitespace only (0x150caf0) and
/// passes the rest to `shlex::bytes::Quoter::join` with NUL disallowed. The
/// quoter 0x5c67050 is the shlex 1.3.0 `quote` (byte window
/// node115-vendored-crates-storage-restore-copy-5c67050), and the join
/// 0x150d100 uses one space (0x468cca). `None` when a word is not UTF-8 or
/// contains a NUL. #115 then fails with the quote error (0x14cca10), which
/// this crate does not reproduce.
pub fn rendered_text(command: &Command) -> Option<String> {
    let mut words = vec![command.get_program().to_str()?];
    for arg in command.get_args() {
        words.push(arg.to_str()?);
    }
    let words = words.into_iter().filter(|w| !w.trim().is_empty()).map(str::as_bytes);
    let joined = shlex::bytes::Quoter::new().join(words).ok()?;
    // Quoting only adds ASCII around ASCII, so UTF-8 words stay UTF-8.
    String::from_utf8(joined).ok()
}

/// The words of `text` when it is exactly what [`rendered_text`] produces
/// for them, so that callers can recognise a rendered command line.
pub fn rendered_words(text: &str) -> Option<Vec<String>> {
    let words = shlex::split(text)?;
    if words.iter().any(|w| w.trim().is_empty()) {
        return None;
    }
    (shlex::try_join(words.iter().map(String::as_str)).ok()? == text).then_some(words)
}

#[cfg(feature = "shared-arguments")]
use node115_base::runtime_utils::has_stderr_redirect;

#[cfg(not(feature = "shared-arguments"))]
fn has_stderr_redirect(text: &str) -> bool {
    text.contains("2>&1")
}

/// The shell text 0x1535fd0 builds for output tag 0 (the move's tag byte
/// at `rsp+0xf8`). Text containing `2>&1` (0x45a0f0, test 0x1531e30) is
/// used unchanged. Otherwise text that starts with `(` or ends with `)`
/// is refused with `invalid cmd: {}` (0x43cad9), and the rest is wrapped by
/// template 0x44e478. Rendered text starts with the program word and every
/// `)` sits inside a quoted chunk, so it never takes the `invalid cmd`
/// branch. It keeps `2>&1` only when a word contains it.
pub fn discard_wrapped(text: &str) -> Result<String, String> {
    if has_stderr_redirect(text) {
        return Ok(text.to_owned());
    }
    if text.starts_with('(') || text.ends_with(')') {
        return Err(format!("invalid cmd: {text}"));
    }
    Ok(format!("({text}) > /dev/null 2>&1"))
}

/// 0x1535fd0 for output tag 0, after `shell_rs_out` is prepared. #115
/// spawns `/bin/sh` (0x466adc) with `-c` (0x466ada) and the wrapped text,
/// using inherited stdio (`spawn_inner` 0x5c84a40 with default 0 and
/// needs-stdin 1). It waits (0x5c94a80) and treats any nonzero raw status
/// as failure (0x1536403). The errors are anyhow messages without a
/// source:
///
/// - `spawn error {}: {}` (0x43367f, built by 0x1536620);
/// - `wait error {}: {}` (0x438878, built by 0x15366a0);
/// - `Shell::wait_inner failed, cmd: {}` (0x4345c9, at 0x1536511).
///
/// Each names the wrapped text. When [`rendered_text`] returns `None`, this
/// falls back to [`execute`], which has the same effect for a successful
/// move but an unmapped error text.
pub fn run_discarding(command: Command) -> io::Result<()> {
    let Some(text) = rendered_text(&command) else {
        return execute(command);
    };
    let wrapped = discard_wrapped(&text).map_err(io::Error::other)?;
    spawn_and_wait(&wrapped)
}

/// Output tags of the runner 0x1535fd0 (byte at input `+0x18`, read at
/// 0x1535fe9). Tag 0 discards output (template 0x44e478). Tags 1 and 2 keep
/// it in the runner's `shell_rs_out` file until the command succeeds
/// (template 0x466ac0). Tag 2 also forces the base `build_mode` LazyLock
/// (Once 0x64f01d8, cell 0x64f01c0, initializer 0x1568de0) at
/// 0x1536208..0x15364f0, after the argument list is allocated and before
/// `Command::new("/bin/sh")`. The value is not read. The directory copy
/// 0x15028f0 passes tag 2 at 0x1502a75. The LZ4 preflight stores 2 at
/// 0x1506280 and replaces it with 0 when its flag byte (`rsp+0x5c`) is set
/// (0x15062a8..0x15062af) before calling the runner at 0x15062bf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputTag {
    Discard = 0,
    Capture = 1,
    CaptureForcingBuildMode = 2,
}

/// The shell text 0x1535fd0 builds for tags 1 and 2. The `2>&1` search and
/// the `invalid cmd` checks precede the tag test, exactly as for tag 0.
/// Otherwise template 0x466ac0 (`(` {0} `) > ` {1} ` 2>&1 && rm ` {1})
/// names the output path twice. The path goes through str Display
/// (0x1531e10), so it is not shell-quoted.
pub fn capture_wrapped(text: &str, output: &str) -> Result<String, String> {
    if has_stderr_redirect(text) {
        return Ok(text.to_owned());
    }
    if text.starts_with('(') || text.ends_with(')') {
        return Err(format!("invalid cmd: {text}"));
    }
    Ok(format!("({text}) > {output} 2>&1 && rm {output}"))
}

/// 0x1535fd0 for a prepared output path. `output` is the
/// `shell_rs_out/{name}` path the runner made with 0x1502f90 and checked
/// with 0x15020f0 (see [`Staging::run_tagged`]). For tag 2 `build_mode`
/// is called once the text is wrapped and before the shell is spawned.
/// Errors name the wrapped text, as in [`run_discarding`]. A failing
/// command skips the `rm`, so its output stays in `output`.
pub fn run_with_output(
    command: Command,
    output: &str,
    tag: OutputTag,
    build_mode: impl FnOnce(),
) -> io::Result<()> {
    let Some(text) = rendered_text(&command) else {
        return execute(command);
    };
    let wrapped = match tag {
        OutputTag::Discard => discard_wrapped(&text),
        OutputTag::Capture | OutputTag::CaptureForcingBuildMode => capture_wrapped(&text, output),
    }
    .map_err(io::Error::other)?;
    if tag == OutputTag::CaptureForcingBuildMode {
        build_mode();
    }
    spawn_and_wait(&wrapped)
}

fn spawn_and_wait(wrapped: &str) -> io::Result<()> {
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg(&wrapped)
        .spawn()
        .map_err(|error| io::Error::new(error.kind(), format!("spawn error {wrapped}: {error}")))?;
    let status = child
        .wait()
        .map_err(|error| io::Error::new(error.kind(), format!("wait error {wrapped}: {error}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!("Shell::wait_inner failed, cmd: {wrapped}")))
    }
}

/// The configured base (global 0x64f06c0 + 0x18) and the name source.
/// 0x16929b0 renders the slow EVM hub from the same base field as
/// `{base}/hyperliquid_data/evm_db_hub_slow`.
pub struct Staging<N = fn() -> String> {
    base: String,
    name: N,
}

impl Staging {
    pub fn new(base: impl Into<String>) -> Self {
        Self {
            base: base.into(),
            name: current_name,
        }
    }
}

impl<N: FnMut() -> String> Staging<N> {
    /// Replace the clock and word with a caller-supplied sequence.
    /// Each staged write draws one name, then the move runner draws another
    /// if the write, destination preparation and metadata check succeed.
    pub fn with_names<M: FnMut() -> String>(self, name: M) -> Staging<M> {
        Staging {
            base: self.base,
            name,
        }
    }

    pub fn base(&self) -> &str {
        &self.base
    }

    /// 0x15024a0. The publishing `mv` goes to `run`. A failed staged write
    /// returns before the destination parent is prepared and before any
    /// command. Later failures keep the staged file.
    pub fn write_bytes_to_file(
        &mut self,
        bytes: &[u8],
        path: &Path,
        run: &mut impl FnMut(Command) -> io::Result<()>,
    ) -> io::Result<()> {
        let staged = staging_path(&self.base, &format!("{STAGING_DIR}/{}", (self.name)()));
        // 0x5ca5110 opens for write, create and truncate with mode 0o666.
        if let Err(error) = fs::write(&staged, bytes) {
            return Err(io::Error::new(
                error.kind(),
                format!("write_bytes_to_file {staged}, {}: {error}", path.display()),
            ));
        }
        ensure_dirs(path)?;
        // 0x1502da0 needs metadata for the staged path and drops its error.
        if let Err(error) = fs::metadata(&staged) {
            return Err(io::Error::new(error.kind(), format!("mv {staged}")));
        }
        // Exactly three arguments, without an option terminator.
        let mut command = Command::new("mv");
        command.arg(&staged).arg(path);

        // 0x1535fd0 prepares shell_rs_out before testing the output tag.
        // Even a discard-only move rechecks the chosen parent at 0x1536072
        // because staging_path drops both directory creation errors.
        let output = staging_path(&self.base, &format!("shell_rs_out/{}", (self.name)()));
        ensure_dirs(Path::new(&output))?;
        run(command)
    }

    /// 0x1535fd0 as a whole: draw a name (0x64e0978 at 0x1535ff8), choose
    /// `{base}/tmp/shell_rs_out/{name}` or its `/tmp/` fallback (0x1502f90
    /// at 0x153604c), check its parent again (0x15020f0 at 0x1536072, whose
    /// `ensure_dirs` error is returned as is) and run `command` with `tag`.
    /// The output path is drawn and prepared for tag 0 as well.
    pub fn run_tagged(&mut self, command: Command, tag: OutputTag) -> io::Result<()> {
        let output = staging_path(&self.base, &format!("shell_rs_out/{}", (self.name)()));
        ensure_dirs(Path::new(&output))?;
        run_with_output(
            command,
            &output,
            tag,
            crate::owned_db_home::OwnedDbDir::initialize_build_mode,
        )
    }

    /// 0x1505a50. A regular file is left alone and yields `None`.
    pub fn touch(
        &mut self,
        path: &Path,
        run: &mut impl FnMut(Command) -> io::Result<()>,
    ) -> Option<io::Result<()>> {
        if super::metadata_probe::is_file(
            path,
            crate::owned_db_home::OwnedDbDir::initialize_build_mode,
        ) {
            return None;
        }
        Some(ensure_dirs(path).and_then(|()| self.write_bytes_to_file(&[], path, run)))
    }
}

#[cfg(test)]
mod name_tests {
    use super::*;
    use std::cell::Cell;
    use std::time::Duration;

    #[test]
    fn word_then_clock_once() {
        let drawn = Cell::new(false);
        let name = read_name(
            || {
                drawn.set(true);
                u32::MAX
            },
            || {
                assert!(drawn.get());
                UNIX_EPOCH + Duration::new(0, 1)
            },
        );
        assert_eq!(name, "1970-01-01_00:00:00.000000001_4294967295");
    }

    #[test]
    fn last_packed_clock_instant() {
        let clock = UNIX_EPOCH + Duration::new(8_210_266_876_799, 999_999_999);
        assert_eq!(
            read_name(|| 0, || clock),
            "+262142-12-31_23:59:59.999999999_0"
        );
    }

    #[test]
    #[should_panic(expected = "system time before Unix epoch")]
    fn one_nanosecond_before_epoch_is_rejected() {
        read_name(|| 3, || UNIX_EPOCH - Duration::from_nanos(1));
    }

    #[test]
    #[should_panic(expected = "UTC date out of range")]
    fn first_unrepresentable_clock_second_is_rejected() {
        read_name(|| 4, || UNIX_EPOCH + Duration::from_secs(8_210_266_876_800));
    }
}
