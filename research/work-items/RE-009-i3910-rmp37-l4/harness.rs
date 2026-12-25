#[path = "subject.rs"]
mod info_request;
use info_request::{FileSnapshot, InfoRequest, Rejection, read};
include!("test.rs");
