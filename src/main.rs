mod client;
mod plugin;

#[tokio::main]
async fn main() {
    sampati_sdk::serve_platform_plugin(&plugin::M365Plugin).await;
}
