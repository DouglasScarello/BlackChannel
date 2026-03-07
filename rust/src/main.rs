pub mod crypto;
pub mod protocol;
pub mod transport;
pub mod onion;
pub mod node;
pub mod cli;

#[cfg(test)]
mod tests;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    cli::commands::run().await
}
