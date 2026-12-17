#![forbid(unsafe_code)]
use resume_error::ResumeError;
use std::fmt::{self, Formatter};

#[repr(transparent)]
pub struct ResumeDebug(pub ResumeError);

impl fmt::Debug for ResumeDebug {
    fn fmt(&self, out: &mut Formatter<'_>) -> fmt::Result {
        write!(out, "{}", &self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fmt::Write;

    struct Reject;
    impl Write for Reject {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            Err(fmt::Error)
        }
    }

    #[test]
    fn dex_messages() {
        for (tag, error) in [
            (0x156, ResumeError::InvalidDex),
            (0x178, ResumeError::Disabled),
        ] {
            let message = format!("{error}");
            let wrapped = ResumeDebug(error);
            assert_eq!(format!("{wrapped:?}"), message);
            assert_eq!(format!("{wrapped:#?}"), message);
            assert!(write!(Reject, "{wrapped:?}").is_err());
            assert_eq!(wrapped.0 as u16, tag);
            println!("{tag:#x} {message}");
        }
    }
}
