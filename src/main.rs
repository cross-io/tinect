//! Entry point for the `tinect` command line; see [`tinect::cli`].

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tinect::cli::run().await
}
