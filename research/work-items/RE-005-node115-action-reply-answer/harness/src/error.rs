//! The error record of an action, its text, and the public form of results that can hold it.
//! Sizes and the niche come from the node; names are descriptive.
use crate::reply::{Timed, TimedAnswer};
use chrono::{DateTime, Utc};
use std::hint::black_box;

/// 0x1a2 error codes: the next free value is the tag of a success.
#[allow(dead_code)]
#[repr(u16)]
pub enum Code {
    E000, E001, E002, E003, E004, E005, E006, E007, E008, E009, E00a, E00b, E00c, E00d, E00e, E00f,
    E010, E011, E012, E013, E014, E015, E016, E017, E018, E019, E01a, E01b, E01c, E01d, E01e, E01f,
    E020, E021, E022, E023, E024, E025, E026, E027, E028, E029, E02a, E02b, E02c, E02d, E02e, E02f,
    E030, E031, E032, E033, E034, E035, E036, E037, E038, E039, E03a, E03b, E03c, E03d, E03e, E03f,
    E040, E041, E042, E043, E044, E045, E046, E047, E048, E049, E04a, E04b, E04c, E04d, E04e, E04f,
    E050, E051, E052, E053, E054, E055, E056, E057, E058, E059, E05a, E05b, E05c, E05d, E05e, E05f,
    E060, E061, E062, E063, E064, E065, E066, E067, E068, E069, E06a, E06b, E06c, E06d, E06e, E06f,
    E070, E071, E072, E073, E074, E075, E076, E077, E078, E079, E07a, E07b, E07c, E07d, E07e, E07f,
    E080, E081, E082, E083, E084, E085, E086, E087, E088, E089, E08a, E08b, E08c, E08d, E08e, E08f,
    E090, E091, E092, E093, E094, E095, E096, E097, E098, E099, E09a, E09b, E09c, E09d, E09e, E09f,
    E0a0, E0a1, E0a2, E0a3, E0a4, E0a5, E0a6, E0a7, E0a8, E0a9, E0aa, E0ab, E0ac, E0ad, E0ae, E0af,
    E0b0, E0b1, E0b2, E0b3, E0b4, E0b5, E0b6, E0b7, E0b8, E0b9, E0ba, E0bb, E0bc, E0bd, E0be, E0bf,
    E0c0, E0c1, E0c2, E0c3, E0c4, E0c5, E0c6, E0c7, E0c8, E0c9, E0ca, E0cb, E0cc, E0cd, E0ce, E0cf,
    E0d0, E0d1, E0d2, E0d3, E0d4, E0d5, E0d6, E0d7, E0d8, E0d9, E0da, E0db, E0dc, E0dd, E0de, E0df,
    E0e0, E0e1, E0e2, E0e3, E0e4, E0e5, E0e6, E0e7, E0e8, E0e9, E0ea, E0eb, E0ec, E0ed, E0ee, E0ef,
    E0f0, E0f1, E0f2, E0f3, E0f4, E0f5, E0f6, E0f7, E0f8, E0f9, E0fa, E0fb, E0fc, E0fd, E0fe, E0ff,
    E100, E101, E102, E103, E104, E105, E106, E107, E108, E109, E10a, E10b, E10c, E10d, E10e, E10f,
    E110, E111, E112, E113, E114, E115, E116, E117, E118, E119, E11a, E11b, E11c, E11d, E11e, E11f,
    E120, E121, E122, E123, E124, E125, E126, E127, E128, E129, E12a, E12b, E12c, E12d, E12e, E12f,
    E130, E131, E132, E133, E134, E135, E136, E137, E138, E139, E13a, E13b, E13c, E13d, E13e, E13f,
    E140, E141, E142, E143, E144, E145, E146, E147, E148, E149, E14a, E14b, E14c, E14d, E14e, E14f,
    E150, E151, E152, E153, E154, E155, E156, E157, E158, E159, E15a, E15b, E15c, E15d, E15e, E15f,
    E160, E161, E162, E163, E164, E165, E166, E167, E168, E169, E16a, E16b, E16c, E16d, E16e, E16f,
    E170, E171, E172, E173, E174, E175, E176, E177, E178, E179, E17a, E17b, E17c, E17d, E17e, E17f,
    E180, E181, E182, E183, E184, E185, E186, E187, E188, E189, E18a, E18b, E18c, E18d, E18e, E18f,
    E190, E191, E192, E193, E194, E195, E196, E197, E198, E199, E19a, E19b, E19c, E19d, E19e, E19f,
    E1a0, E1a1,
}
/// 112-byte error, 16-aligned; the fields after the code are stand-ins.
#[allow(dead_code)]
#[repr(C, align(16))]
pub struct Error { pub code: Code, pub word: u64, pub rest: [u64; 12] }
impl Drop for Error {
    #[inline(never)]
    fn drop(&mut self) {
        if black_box(self.word) == 7 { panic!("error drop") }
        self.word = 0;
        black_box(self);
    }
}
/// Stand-in for the text of an error; `short` is the flag that the caller passes on.
#[inline(never)]
pub fn error_text(error: &Error, short: bool) -> String {
    if black_box(error.word) == 9 { panic!("text") }
    if black_box(short) { String::from("short") } else { format!("{} {}", error.rest[0], error.word) }
}

/// Stand-in for the payload of an accepted order.
pub enum Placed { Resting(u64), Filled([u64; 3]), Waiting }
pub enum Status { Resting(u64), Filled([u64; 3]), Waiting, Error(String) }

fn status(row: Result<Placed, Error>, short: bool) -> Status {
    match row {
        Ok(Placed::Resting(x)) => Status::Resting(x),
        Ok(Placed::Filled(x)) => Status::Filled(x),
        Ok(Placed::Waiting) => Status::Waiting,
        Err(e) => Status::Error(error_text(&e, short)),
    }
}
pub fn statuses(rows: Vec<Result<Placed, Error>>, short: bool) -> Vec<Status> { rows.into_iter().map(|row| status(row, short)).collect() }
pub fn failures(rows: Vec<Result<(), Error>>, short: bool) -> Vec<Option<String>> { rows.into_iter().map(|row| row.err().map(|e| error_text(&e, short))).collect() }
pub fn done(x: Result<(), Error>, short: bool) -> Result<(), String> {
    match x { Ok(()) => Ok(()), Err(e) => Err(error_text(&e, short)) }
}
pub fn amount(x: Result<u64, Error>, short: bool) -> Result<u64, String> {
    match x { Ok(v) => Ok(v), Err(e) => Err(error_text(&e, short)) }
}
/// Build device: a guard whose empty drop is known only when the units are linked, so that the
/// call it surrounds has a landing pad before that.
pub struct Quiet;
impl Drop for Quiet {
    #[inline]
    fn drop(&mut self) { action_reply_quiet() }
}
#[no_mangle]
fn action_reply_quiet() {}

#[inline]
fn unix_millis(time: DateTime<Utc>) -> u64 { time.timestamp_millis().max(0) as u64 }
/// The time becomes milliseconds since 1970, at least 0.
pub fn timed(x: Timed) -> TimedAnswer { TimedAnswer { pair: x.pair, time: unix_millis(x.time) } }
