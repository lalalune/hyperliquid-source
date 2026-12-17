async fn delay(seconds: f64) {
    wait(Duration::from_secs_f64(seconds)).await;
}

pub async fn observer(seconds: f64) {
    delay(seconds).await;
}

pub async fn companion() {
    delay(1.0).await;
}

pub fn erase(seconds: f64) -> Box<dyn std::future::Future<Output = ()>> {
    Box::new(observer(seconds))
}
pub fn other() -> Box<dyn std::future::Future<Output = ()>> {
    Box::new(companion())
}
