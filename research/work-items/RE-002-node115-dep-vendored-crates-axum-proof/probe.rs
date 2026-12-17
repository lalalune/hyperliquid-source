// Test doubles for the two unchanged MIT axum functions included below.
type Bytes = &'static str;
mod header {
    pub const ALLOW: usize = 0;
}
const CONTENT_LENGTH: usize = 1;
struct HeaderMap([Option<HeaderValue>; 2]);
impl HeaderMap {
    fn contains_key(&self, k: usize) -> bool {
        self.0[k].is_some()
    }
    fn insert(&mut self, k: usize, v: HeaderValue) {
        self.0[k] = Some(v);
    }
}
struct HeaderValue(std::borrow::Cow<'static, str>);
impl HeaderValue {
    const fn from_static(s: Bytes) -> Self {
        Self(std::borrow::Cow::Borrowed(s))
    }
    fn from_maybe_shared(s: Bytes) -> Result<Self, ()> {
        Ok(Self::from_static(s))
    }
    fn from_str(s: &str) -> Result<Self, ()> {
        Ok(Self(s.to_owned().into()))
    }
}
mod http_body {
    pub struct SizeHint(pub u64, pub Option<u64>);
    impl SizeHint {
        pub fn exact(&self) -> Option<u64> {
            self.1.filter(|&n| n == self.0)
        }
    }
}
mod itoa {
    pub struct Buffer(String);
    impl Buffer {
        pub fn new() -> Self {
            Self(String::new())
        }
        pub fn format(&mut self, n: u64) -> &str {
            self.0 = n.to_string();
            &self.0
        }
    }
}
include!("helpers.rs");

fn main() {
    for existing in [false, true] {
        for supplied in [false, true] {
            let mut h = HeaderMap([existing.then(|| HeaderValue::from_static("old")), None]);
            let mut value = supplied.then_some("GET");
            set_allow_header(&mut h, &mut value);
            assert!(value.is_none());
            println!("{}", h.0[0].as_ref().map_or("-", |v| v.0.as_ref()));
        }
        for (lo, hi) in [
            (0, None),
            (0, Some(1)),
            (0, Some(0)),
            (1, Some(1)),
            (10000, Some(10000)),
            (u64::MAX, Some(u64::MAX)),
        ] {
            let mut h = HeaderMap([None, existing.then(|| HeaderValue::from_static("old"))]);
            set_content_length(http_body::SizeHint(lo, hi), &mut h);
            println!("{}", h.0[1].as_ref().map_or("-", |v| v.0.as_ref()));
        }
    }
}
