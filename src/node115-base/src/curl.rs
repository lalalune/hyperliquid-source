//! Offline reconstruction of the four node #115 curl option builders.
//! The text is diagnostic data. Inputs are inserted verbatim and may contain
//! shell syntax. Never pass the result to a command interpreter.
//! Suffix generation, body encoding/storage and removal are caller-supplied.

use anyhow::Result;
use std::fmt::Write;
use std::marker::PhantomData;

pub trait Temporary {
    fn suffix() -> String;
    fn remove(path: &str) -> Result<bool>;
}

pub trait Body {
    #[track_caller]
    fn write(&self, path: &str) -> Result<()>;
}

struct Cleanup<T: Temporary>(String, PhantomData<T>);

impl<T: Temporary> Drop for Cleanup<T> {
    fn drop(&mut self) {
        T::remove(&self.0).ok();
    }
}

pub struct Request<'a, B> {
    pub connect_timeout: Option<u64>,
    pub url: &'a str,
    pub output: Option<&'a str>,
    pub body: Option<B>,
}

/// Keeps the optional temporary body alive until the result is dropped.
#[must_use]
pub struct Prepared<T: Temporary> {
    pub text: String,
    _cleanup: Option<Cleanup<T>>,
}
impl<B: Body> Request<'_, B> {
    #[inline(never)]
    pub fn prepare<T: Temporary>(self) -> Result<Prepared<T>> {
        let Self {
            url,
            output,
            body,
            connect_timeout,
        } = self;
        let mut options = String::from(" --max-time 300");
        if let Some(seconds) = connect_timeout {
            write!(&mut options, " --connect-timeout {seconds}")?;
        }
        let cleanup = if let Some(body) = body {
            let path = format!("/tmp/curl.{}", T::suffix());
            body.write(&path)?;
            write!(
                &mut options,
                " --header 'Content-Type: application/json' --data '@{path}'"
            )?;
            Some(Cleanup(path, PhantomData))
        } else {
            None
        };
        if let Some(file) = output {
            write!(&mut options, " -o {file}")?;
        }
        let text = format!("curl -fsS{options} {url}");
        Ok(Prepared {
            text,
            _cleanup: cleanup,
        })
    }
}

/// Text and opaque one-byte mode passed to each wait attempt.
pub struct WaitSpec {
    pub text: String,
    pub mode: u8,
}

impl<T: Temporary> Prepared<T> {
    /// Keep the temporary body alive across the initial attempt and retries.
    /// The callback receives verbatim diagnostic text and must never evaluate
    /// it as a shell command.
    #[inline]
    pub fn wait_with(self, mut attempt: impl FnMut(&WaitSpec) -> Result<()>) -> Result<()> {
        let spec = WaitSpec {
            text: self.text,
            mode: 2,
        };
        let request = &spec;
        crate::sleep_retry::sleep_retry(
            move || attempt(request),
            "shell::wait_retry",
            Some(&[1.0, 3.0, 10.0]),
        )
    }

    /// One attempt without retry (node 115 0x1535f10): the reader takes the
    /// text and mode 2; the temporary body is removed after it returns.
    /// As with wait_with, the text must never be evaluated as a shell command.
    #[inline]
    pub fn output_once<R>(self, read: impl FnOnce(WaitSpec) -> R) -> R {
        read(WaitSpec {
            text: self.text,
            mode: 2,
        })
    }

    /// Give the reader a fresh owned text buffer on each attempt. The
    /// temporary body remains live until the reader succeeds or gives up.
    /// As with wait_with, the text must never be evaluated as a shell command.
    #[inline]
    pub fn output_with(
        self,
        name: &str,
        mut read: impl FnMut(WaitSpec) -> Result<String>,
    ) -> Result<String> {
        let prepared = &self;
        crate::sleep_retry::sleep_retry(
            move || {
                read(WaitSpec {
                    text: prepared.text.clone(),
                    mode: 2,
                })
            },
            name,
            Some(&[1.0, 3.0, 10.0]),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        static EVENTS: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    struct Memory;
    impl Temporary for Memory {
        fn suffix() -> String {
            EVENTS.with_borrow_mut(|v| v.push("suffix".into()));
            "sample".into()
        }

        fn remove(path: &str) -> Result<bool> {
            EVENTS.with_borrow_mut(|v| v.push(format!("drop {path}")));
            anyhow::bail!("ignored cleanup failure")
        }
    }

    struct Payload(bool);
    impl Body for Payload {
        fn write(&self, path: &str) -> Result<()> {
            EVENTS.with_borrow_mut(|v| v.push(format!("write {path}")));
            anyhow::ensure!(self.0, "rejected");
            Ok(())
        }
    }

    fn events() -> Vec<String> {
        EVENTS.with_borrow_mut(std::mem::take)
    }

    #[test]
    fn absent_body_and_timeout_are_independent() {
        for (connect_timeout, output, expected) in [
            (None, None, "curl -fsS --max-time 300 u"),
            (
                Some(0),
                Some(""),
                "curl -fsS --max-time 300 --connect-timeout 0 -o  u",
            ),
            (
                Some(5),
                None,
                "curl -fsS --max-time 300 --connect-timeout 5 u",
            ),
            (None, Some("a b"), "curl -fsS --max-time 300 -o a b u"),
        ] {
            let request = Request::<Payload> {
                url: "u",
                output,
                connect_timeout,
                body: None,
            };
            assert_eq!(request.prepare::<Memory>().unwrap().text, expected);
        }
        assert!(events().is_empty());
    }

    #[test]
    fn write_before_output_and_cleanup_after_use() {
        let request = Request {
            url: "a b",
            output: Some("x"),
            connect_timeout: Some(u64::MAX),
            body: Some(Payload(true)),
        };
        let built = request.prepare::<Memory>().unwrap();
        assert_eq!(
            built.text,
            concat!(
                "curl -fsS --max-time 300 --connect-timeout 18446744073709551615",
                " --header 'Content-Type: application/json' --data '@/tmp/curl.sample' -o x a b"
            )
        );
        assert_eq!(events(), ["suffix", "write /tmp/curl.sample"]);
        drop(built);
        assert_eq!(events(), ["drop /tmp/curl.sample"]);
    }

    #[test]
    fn failed_write_never_installs_cleanup() {
        let request = Request {
            url: "u",
            output: Some("x"),
            connect_timeout: None,
            body: Some(Payload(false)),
        };
        let error = request.prepare::<Memory>().err().unwrap();
        assert_eq!(error.to_string(), "rejected");
        assert_eq!(events(), ["suffix", "write /tmp/curl.sample"]);
    }

    #[test]
    fn wait_holds_guard_on_success_and_unwind() {
        for unwind in [false, true] {
            let built = Request {
                url: "u",
                output: None,
                body: Some(Payload(true)),
                connect_timeout: Some(5),
            }
            .prepare::<Memory>()
            .unwrap();
            assert_eq!(events(), ["suffix", "write /tmp/curl.sample"]);
            let result = std::panic::catch_unwind(|| {
                built.wait_with(|spec| {
                    assert_eq!(spec.mode, 2);
                    assert!(spec.text.ends_with("'@/tmp/curl.sample' u"));
                    assert!(events().is_empty());
                    if unwind {
                        std::panic::panic_any(73u8);
                    }
                    Ok(())
                })
            });
            if unwind {
                assert_eq!(result.unwrap_err().downcast_ref::<u8>(), Some(&73));
            } else {
                result.unwrap().unwrap();
            }
            assert_eq!(events(), ["drop /tmp/curl.sample"]);
        }
    }

    #[test]
    fn output_retries_with_a_fresh_copy_and_one_guard() {
        let built = Request {
            url: "u",
            output: None,
            body: Some(Payload(true)),
            connect_timeout: None,
        }
        .prepare::<Memory>()
        .unwrap();
        assert_eq!(events(), ["suffix", "write /tmp/curl.sample"]);
        let mut first: Option<String> = None;
        let text = built
            .output_with("index", |spec| {
                assert!(events().is_empty());
                assert_eq!(spec.mode, 2);
                if let Some(previous) = &first {
                    assert_eq!(&spec.text, previous);
                    assert_ne!(spec.text.as_ptr(), previous.as_ptr());
                    return Ok(String::from("17"));
                }
                first = Some(spec.text);
                anyhow::bail!("retry")
            })
            .unwrap();
        assert_eq!(text, "17");
        assert_eq!(events(), ["drop /tmp/curl.sample"]);
    }
}
