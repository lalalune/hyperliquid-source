#![forbid(unsafe_code)]
//! Four request wrappers: check the name, build the request, await the inner method.
use myinner::{check_name, ApiError, BoxFuture, Context, Handler, NameRequest, Page, PagedNameRequest, Row, State};
use std::hint::black_box;

pub struct Outer {
    inner: Handler,
}

macro_rules! forward {
    ($($wrapper:ident $method:ident $request:ident ($($field:ident: $kind:ty),*) => $reply:ty;)*) => {
        impl Outer { $(
            #[inline(never)]
            fn $wrapper<'a, Z: Send + Sync + 'a>(
                &'a self, name: String, marker: Z, context: Context $(, $field: $kind)*
            ) -> BoxFuture<'a, Result<$reply, ApiError>> {
                Box::pin(async move {
                    if let Some(reply) = None::<Result<$reply, ApiError>> {
                        return reply;
                    }
                    let inner = &self.inner;
                    let name = name;
                    let marker = marker;
                    $(let $field = $field;)*
                    let reply: Result<$reply, ApiError> = {
                        let name = check_name(name)?;
                        inner.$method($request { name $(, $field)* }, marker, context).await
                    };
                    reply
                })
            }
        )* }
    };
}
forward! {
    name_a by_name_a NameRequest() => Vec<Row<1>>;
    name_b by_name_b NameRequest() => Vec<Row<2>>;
    name_c by_name_c NameRequest() => Vec<Row<3>>;
    name_paged by_name_paged PagedNameRequest(page: u32) => Page;
}

pub fn run() {
    let outer = black_box(Outer { inner: Handler { state: Box::new(State { words: [0; 41] }) } });
    let context = black_box(Context(1, &7));
    drop(black_box(outer.name_a(black_box(String::new()), (), context)));
    drop(black_box(outer.name_b(black_box(String::new()), (), context)));
    drop(black_box(outer.name_c(black_box(String::new()), (), context)));
    drop(black_box(outer.name_paged(black_box(String::new()), (), context, black_box(3))));
}
