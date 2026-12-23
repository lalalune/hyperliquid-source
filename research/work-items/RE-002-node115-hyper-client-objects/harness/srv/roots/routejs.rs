//main: bb(routejs as fn(_) -> _);
pub fn routejs(s: S) -> Router { async fn h(State(s): State<S>, Json(v): Json<serde_json::Value>) -> Response { *s.lock().unwrap() += 1; Json(v).into_response() } Router::new().route("/info", post(h)).with_state(s) }
