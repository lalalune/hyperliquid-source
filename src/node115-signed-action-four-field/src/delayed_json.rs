//! DelayedAction JSON sequence branch at node #115 VA 0x1f5b362.
//! The caller supplies the six child readers and handles recursion limits.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field {
    User,
    Action,
    Id,
    IsFrontend,
    ExpiresAfter,
    Broadcaster,
}

const ORDER: [Field; 6] = [
    Field::User,
    Field::Action,
    Field::Id,
    Field::IsFrontend,
    Field::ExpiresAfter,
    Field::Broadcaster,
];

/// Error discriminants passed to 0x1d75420 by the two delimiter helpers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Syntax {
    EofInList = 2,
    EofInValue = 5,
    ExpectedComma = 7,
    TrailingComma = 0x15,
    TrailingCharacters = 0x16,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Error<E> {
    Syntax(Syntax),
    InvalidLength(usize),
    Child(Field, E),
    /// Adapter guard for a reader reporting zero or more bytes than available.
    InvalidWidth(Field),
}

fn skip_space(input: &[u8]) -> &[u8] {
    let mut rest = input;
    while let [b' ' | b'\t' | b'\r' | b'\n', tail @ ..] = rest {
        rest = tail;
    }
    rest
}

/// Start immediately after the opening '['. Each child receives the remaining
/// input at its value and returns its consumed byte count. Return the suffix
/// after ']' on success. Even a null expiry requires a slot. Errors describe
/// the first failure and do not expose the native cleanup cursor.
pub fn read_sequence<'a, E>(
    mut input: &'a [u8],
    mut read: impl FnMut(Field, &'a [u8]) -> Result<usize, E>,
) -> Result<&'a [u8], Error<E>> {
    use Error::Syntax as Malformed;
    for (index, field) in ORDER.into_iter().enumerate() {
        input = skip_space(input);
        match input.first() {
            None => return Err(Malformed(Syntax::EofInList)),
            Some(b']') => return Err(Error::InvalidLength(index)),
            _ if index == 0 => {}
            Some(b',') => {
                input = skip_space(&input[1..]);
                match input.first() {
                    None => return Err(Malformed(Syntax::EofInValue)),
                    Some(b']') => return Err(Malformed(Syntax::TrailingComma)),
                    _ => {}
                }
            }
            _ => return Err(Malformed(Syntax::ExpectedComma)),
        }
        let width = read(field, input).map_err(|err| Error::Child(field, err))?;
        if width == 0 || width > input.len() {
            return Err(Error::InvalidWidth(field));
        }
        input = &input[width..];
    }

    // 0x1d77cf0 has a separate comma path after the final child.
    match skip_space(input) {
        [b']', tail @ ..] => Ok(tail),
        [] => Err(Malformed(Syntax::EofInList)),
        [b',', tail @ ..] if skip_space(tail).starts_with(b"]") => {
            Err(Malformed(Syntax::TrailingComma))
        }
        _ => Err(Malformed(Syntax::TrailingCharacters)),
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum MapError<E> {
    Duplicate(Field),
    Reader(E),
}

/// State after successful values in one DelayedAction JSON object.
#[derive(Default)]
pub struct MapFields {
    seen: [bool; 6],
}

impl MapFields {
    /// Supply a decoded key. The callback consumes the colon and value, skipping
    /// an unknown value for None. A duplicate fails before either is consumed.
    /// Stop visiting the object on the first error.
    pub fn visit<E>(
        &mut self,
        key: &[u8],
        read: impl FnOnce(Option<Field>) -> Result<(), E>,
    ) -> Result<(), MapError<E>> {
        let field = match key {
            b"user" => Field::User,
            b"action" => Field::Action,
            b"id" => Field::Id,
            b"is_frontend" => Field::IsFrontend,
            b"expires_after" => Field::ExpiresAfter,
            b"broadcaster" => Field::Broadcaster,
            _ => return read(None).map_err(MapError::Reader),
        };
        let seen = &mut self.seen[field as usize];
        if *seen {
            return Err(MapError::Duplicate(field));
        }
        read(Some(field)).map_err(MapError::Reader)?;
        *seen = true;
        Ok(())
    }

    /// Check required fields in decoder order. The caller defaults an
    /// omitted expiry to absent. An explicit null still counts as seen.
    pub fn finish(self) -> Result<(), Field> {
        for field in ORDER {
            if field != Field::ExpiresAfter && !self.seen[field as usize] {
                return Err(field);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod map_tests {
    use super::*;

    #[test]
    fn null_expiry_is_seen_before_another_value() {
        let mut fields = MapFields::default();
        fields
            .visit(b"expires_after", |field| {
                assert_eq!(field, Some(Field::ExpiresAfter));
                Ok::<_, ()>(())
            })
            .unwrap();
        assert_eq!(
            fields.visit(b"expires_after", |_| panic!("duplicate reader")),
            Err(MapError::<()>::Duplicate(Field::ExpiresAfter))
        );
    }

    #[test]
    fn skipped_values_can_fail_and_unknown_keys_can_repeat() {
        let mut fields = MapFields::default();
        for key in [b"Action", b"Action", b"action"] {
            let expected = (key == b"action").then_some(Field::Action);
            assert_eq!(
                fields.visit(key, |f| {
                    assert_eq!(f, expected);
                    Ok::<_, ()>(())
                }),
                Ok(())
            );
        }
        assert_eq!(
            fields.visit(b"id ", |_| Err("skip")),
            Err(MapError::Reader("skip"))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{read_sequence, Error, Field::*, Syntax::*};

    #[test]
    fn ordered_children_and_suffix() {
        let mut expected = [
            (User, "user"),
            (Action, "[1,2]"),
            (Id, "42"),
            (IsFrontend, "false"),
            (ExpiresAfter, "null"),
            (Broadcaster, "{}"),
        ]
        .into_iter();
        let tail = read_sequence(b" user, [1,2],42,false, null, {} ] next", |field, input| {
            let (want, value) = expected.next().unwrap();
            assert_eq!(field, want);
            assert!(input.starts_with(value.as_bytes()));
            Ok::<_, ()>(value.len())
        });
        assert_eq!(tail, Ok(&b" next"[..]));
        assert_eq!(expected.len(), 0);
    }

    #[test]
    fn required_slots_and_child_error_precedence() {
        for n in 0..6 {
            let prefix = vec!["0"; n].join(",");
            let input = format!("{prefix}]");
            assert_eq!(
                read_sequence(input.as_bytes(), |_, _| Ok::<_, ()>(1)),
                Err(Error::InvalidLength(n))
            );
            let mut calls = 0;
            let err = read_sequence(b"0,0,0,0,0,0,]", |field, _| {
                calls += 1;
                if calls == n + 1 {
                    Err(field)
                } else {
                    Ok(1)
                }
            });
            assert!(matches!(err, Err(Error::Child(a,b)) if a == b));
            assert_eq!(calls, n + 1);
        }
        for width in [0, 3, usize::MAX] {
            assert_eq!(
                read_sequence(b"0]", |_, _| Ok::<_, ()>(width)),
                Err(Error::InvalidWidth(User))
            );
        }
    }

    #[test]
    fn separate_end_helper() {
        for (input, code) in [
            ("0", EofInList),
            ("0, ", EofInValue),
            ("0 1", ExpectedComma),
            ("0, ]", TrailingComma),
            ("0,0,0,0,0,0,", TrailingCharacters),
            ("0,0,0,0,0,0, ]", TrailingComma),
            ("0,0,0,0,0,0,1]", TrailingCharacters),
        ] {
            assert_eq!(
                read_sequence(input.as_bytes(), |_, _| Ok::<_, ()>(1)),
                Err(Error::Syntax(code))
            );
        }
    }
}
