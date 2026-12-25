//! Interfaces of the callees that live in another crate of node #115. The effects are left out. MIT.
use std::fmt::{self, Display, Formatter, Write};
use std::hint::black_box;

#[path = "../../../../../../src/node115-base/src/cadence.rs"]
pub mod cadence;
#[path = "../../../../../../src/node115-base/src/sleep_retry.rs"]
pub mod sleep_retry;

#[derive(Clone, Copy, Debug)]
pub enum Chain {
    Mainnet,
    Testnet,
    Local,
}

impl Display for Chain {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

/// As in src/node115-base: at most 10,000 bytes of a displayed value.
pub struct LimitedDisplay<T>(pub T);

struct LimitedWriter<'a, 'b> {
    out: &'a mut Formatter<'b>,
    remaining: usize,
}

impl Write for LimitedWriter<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        if self.remaining == 0 {
            return Ok(());
        }
        let (prefix, left) = if let Some(left) = self.remaining.checked_sub(text.len()) {
            (text, left)
        } else {
            let mut end = self.remaining;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            (&text[..end], 0)
        };
        self.remaining = left;
        self.out.write_str(prefix)
    }
}

impl<T: Display> Display for LimitedDisplay<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut writer = LimitedWriter { out: f, remaining: 10_000 };
        write!(writer, "{}", self.0)?;
        if writer.remaining == 0 { writer.out.write_str("[...]") } else { Ok(()) }
    }
}

/// Stands for 0x1501360.
#[inline(never)]
pub fn unique_name() -> String {
    black_box(String::new as fn() -> String)()
}

pub mod fu {
    use super::black_box;

    /// Stands for 0x1502b80.
    #[inline(never)]
    pub fn remove_file_if_exists(path: &str) -> anyhow::Result<bool> {
        black_box((|_| Ok(false)) as fn(&str) -> anyhow::Result<bool>)(path)
    }

    /// Stands for 0x15b8b50.
    #[inline(never)]
    pub fn file_keccak(path: &str) -> anyhow::Result<[u8; 32]> {
        black_box((|_| Ok([0; 32])) as fn(&str) -> anyhow::Result<[u8; 32]>)(path)
    }

    pub struct RemoveOnDrop(pub String);

    impl Drop for RemoveOnDrop {
        fn drop(&mut self) {
            remove_file_if_exists(&self.0).ok();
        }
    }
}

pub mod shell {
    use super::{black_box, sleep_retry};

    /// Text and the opaque byte the node stores as 2. Nothing here runs it.
    pub struct Command {
        pub text: String,
        pub mode: u8,
    }

    impl Default for Command {
        #[inline]
        fn default() -> Self {
            Self { text: String::new(), mode: 2 }
        }
    }

    impl Command {
        #[inline(never)]
        pub fn wait(&self) -> anyhow::Result<()> {
            black_box((|_| Ok(())) as fn(&Command) -> anyhow::Result<()>)(self)
        }

        #[inline]
        fn wait_retry(&self) -> anyhow::Result<()> {
            sleep_retry::sleep_retry(move || self.wait(), "shell::wait_retry", Some(&[1.0, 3.0, 10.0]))
        }
    }

    /// The text is assigned to a finished command. Building the command from it saves one copy in the caller.
    #[inline]
    pub fn wait_retry(text: String) -> anyhow::Result<()> {
        let mut command = Command::default();
        command.text = text;
        command.wait_retry()
    }

    #[inline(never)]
    pub fn wait_prepared(text: String) -> anyhow::Result<()> {
        wait_retry(text)
    }
}

pub mod curl {
    use super::{Write, fu, shell, unique_name};

    pub trait Body {
        fn write(&self, path: &str) -> anyhow::Result<()>;
    }

    pub struct Request<'a, B> {
        pub connect_timeout: Option<u64>,
        pub url: &'a str,
        pub output: Option<&'a str>,
        pub body: Option<B>,
    }

    pub struct Prepared {
        pub text: String,
        _cleanup: Option<fu::RemoveOnDrop>,
    }

    impl<B: Body> Request<'_, B> {
        /// 0x1535930 and 0x15354f0, see src/node115-base/src/curl.rs.
        #[inline(never)]
        pub fn prepare(self) -> anyhow::Result<Prepared> {
            let Self { url, output, body, connect_timeout } = self;
            let mut options = String::from(" --max-time 300");
            if let Some(seconds) = connect_timeout {
                write!(&mut options, " --connect-timeout {seconds}")?;
            }
            let cleanup = if let Some(body) = body {
                let path = format!("/tmp/curl.{}", unique_name());
                body.write(&path)?;
                write!(&mut options, " --header 'Content-Type: application/json' --data '@{path}'")?;
                Some(fu::RemoveOnDrop(path))
            } else {
                None
            };
            if let Some(file) = output {
                write!(&mut options, " -o {file}")?;
            }
            let text = format!("curl -fsS{options} {url}");
            Ok(Prepared { text, _cleanup: cleanup })
        }
    }

    impl Prepared {
        /// 0x1535d50.
        #[inline(never)]
        pub fn wait(self) -> anyhow::Result<()> {
            shell::wait_retry(self.text)
        }
    }
}
