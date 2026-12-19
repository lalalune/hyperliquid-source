#[inline(never)] pub fn all() -> [&'static core::panic::Location<'static>; 1] { [





































                        c(),
] }
#[track_caller] fn c() -> &'static core::panic::Location<'static> { core::panic::Location::caller() }
