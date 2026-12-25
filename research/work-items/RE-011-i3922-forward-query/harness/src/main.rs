// MIT. RE-011 #3922. Keep the actual UrlQuery serializer specialization.
use url::{form_urlencoded, UrlQuery};

fn main() {
    core::hint::black_box(form_urlencoded::Serializer::<UrlQuery<'static>>::append_pair as *const ());
}
