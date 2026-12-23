//main: bb(route as fn() -> _);
pub fn route() -> Router { Router::new().route("/health", get(|| async { "ok" })) }
