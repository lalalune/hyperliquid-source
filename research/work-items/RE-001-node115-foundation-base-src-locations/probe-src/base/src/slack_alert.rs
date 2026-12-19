#[inline(never)] pub fn all() -> [&'static core::panic::Location<'static>; 6] { [













                                                                      c(),








                                                                  c(),
















                                               c(),


               c(),






                     c(),













         c(),
] }
#[track_caller] fn c() -> &'static core::panic::Location<'static> { core::panic::Location::caller() }
