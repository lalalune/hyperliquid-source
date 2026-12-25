// Compile the vendored parser in a nested module for private State access.
// No changes to the implementation under test or to vendor files.
use super::{rule, timezone};
mod framing {
    include!("parser.rs");

    pub(crate) fn expected(bytes: &[u8]) -> Option<(u8, usize, [&[u8]; 7], Option<&[u8]>)> {
        let mut cursor = Cursor::new(bytes);
        let first = State::new(&mut cursor, true).ok()?;
        let (s, tail) = match first.header.version {
            Version::V1 if cursor.is_empty() => (first, None),
            Version::V1 => return None,
            _ => (
                State::new(&mut cursor, false).ok()?,
                Some(cursor.remaining()),
            ),
        };
        let version = match s.header.version {
            Version::V1 => 0,
            Version::V2 => b'2',
            Version::V3 => b'3',
        };
        Some((
            version,
            s.time_size,
            [
                s.transition_times,
                s.transition_types,
                s.local_time_types,
                s.names,
                s.leap_seconds,
                s.std_walls,
                s.ut_locals,
            ],
            tail,
        ))
    }
}
pub(crate) use framing::expected;
