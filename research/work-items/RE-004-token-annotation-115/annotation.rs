//! RE-004, node #115. A projection of the fields used by 0x3c4a260.
use node115_base::time::Sample;
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

pub struct Annotation {
    time: Sample,
    category: String,
    description: String,
    name: Option<String>,
    keywords: Vec<String>,
}
#[repr(C)]
struct Token {
    prefix: [u8; 128],
    annotation: Option<Annotation>,
    suffix: [u8; 104],
}
#[repr(C)]
pub struct Meta {
    prefix: [u8; 24],
    tokens: Vec<Token>,
}

// Only the middle variant is returned here. The endpoints model the
// discriminant range so Result::Ok uses the observed niche at 418.
#[repr(u16)]
pub enum Error {
    RangeStart = 0,
    Rejected(&'static str) = 238,
    RangeEnd = 417,
}

#[unsafe(no_mangle)]
pub fn update(meta: &mut Meta, index: usize, incoming: Annotation) -> Result<(), Error> {
    let token = spot_meta::token_mut(&mut meta.tokens, index);
    if let Some(old) = &token.annotation {
        let now = incoming.time;
        if now < old.time + 86_400.0 {
            return Err(Error::Rejected(
                "can only change token annotation once per day",
            ));
        }
    }
    token.annotation = Some(incoming);
    Ok(())
}

fn main() {
    std::hint::black_box(update as fn(&mut Meta, usize, Annotation) -> Result<(), Error>);
}

#[path = "l1/src/spot_meta.rs"]
mod spot_meta;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{NaiveDateTime, TimeDelta};
    use std::mem::{offset_of, size_of};
    fn item(t: NaiveDateTime, value: &str) -> Annotation {
        Annotation {
            time: Sample(t),
            category: value.to_owned(),
            description: "details".into(),
            name: Some("display".into()),
            keywords: vec!["keyword".into()],
        }
    }
    fn meta() -> Meta {
        Meta {
            prefix: [0; 24],
            tokens: vec![Token {
                prefix: [1; 128],
                annotation: None,
                suffix: [2; 104],
            }],
        }
    }
    #[test]
    fn layout() {
        assert_eq!(offset_of!(Meta, tokens), 24);
        assert_eq!(size_of::<Token>(), 344);
        assert_eq!(offset_of!(Token, annotation), 128);
        assert_eq!(size_of::<Option<Annotation>>(), 112);
        assert_eq!(
            [
                offset_of!(Annotation, category),
                offset_of!(Annotation, description),
                offset_of!(Annotation, keywords),
                offset_of!(Annotation, name),
                offset_of!(Annotation, time)
            ],
            [0, 24, 48, 72, 96]
        );
    }
    #[test]
    fn boundary() {
        let mut m = meta();
        let start = "2024-02-28T23:59:59.123456789"
            .parse::<NaiveDateTime>()
            .unwrap();
        assert!(update(&mut m, 0, item(start, "original")).is_ok());
        let end = "2024-02-29T23:59:59.123456789"
            .parse::<NaiveDateTime>()
            .unwrap();
        for time in [
            start - TimeDelta::days(1),
            start,
            end - TimeDelta::nanoseconds(1),
        ] {
            assert!(matches!(
                update(&mut m, 0, item(time, "blocked")),
                Err(Error::Rejected(
                    "can only change token annotation once per day"
                ))
            ));
            let old = m.tokens[0].annotation.as_ref().unwrap();
            assert_eq!((old.time.0, old.category.as_str()), (start, "original"));
        }
        assert!(update(&mut m, 0, item(end, "new")).is_ok());
        let token = &m.tokens[0];
        assert_eq!(token.annotation.as_ref().unwrap().category, "new");
        assert_eq!(token.prefix, [1; 128]);
        assert_eq!(token.suffix, [2; 104]);
        assert!(update(&mut m, 0, item(end + TimeDelta::days(2), "later")).is_ok());
    }
    #[test]
    fn saturation() {
        let mut m = meta();
        let last = NaiveDateTime::MAX;
        assert!(update(&mut m, 0, item(last - TimeDelta::seconds(5), "old")).is_ok());
        assert!(update(&mut m, 0, item(last - TimeDelta::nanoseconds(1), "early")).is_err());
        assert!(update(&mut m, 0, item(last, "max")).is_ok());
        assert!(update(&mut m, 0, item(last, "again")).is_ok());
    }
    #[test]
    #[should_panic(expected = "Option::unwrap()")]
    fn past_end() {
        let _ = update(&mut meta(), 1, item(NaiveDateTime::MIN, "invalid"));
    }
}
