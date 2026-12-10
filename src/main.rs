#[tokio::main]
async fn main() {
    if let Err(err) = report_agent::app::execute().await {
        eprintln!("{err}");
        std::process::exit(1);
    }
}
