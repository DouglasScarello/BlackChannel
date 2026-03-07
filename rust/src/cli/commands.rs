use clap::{Parser, Subcommand};
use anyhow::Result;
use crate::crypto::identity;

#[derive(Parser)]
#[command(author, version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Gera uma nova identidade profissional (Ed25519 + X25519) protegida por Argon2id
    Identity {
        /// Senha para criptografar as chaves privadas
        #[arg(short, long)]
        passphrase: String,
    },
    /// Inicia o nó no modo servidor (Listen)
    Start {
        /// Endereço para escutar (ex: 0.0.0.0:8080)
        #[arg(short, long, default_value = "0.0.0.0:8080")]
        addr: String,
        /// Senha para carregar a identidade
        #[arg(short, long)]
        passphrase: String,
    },
    /// Conecta a um nó remoto
    Connect {
        /// Endereço do nó remoto
        #[arg(short, long)]
        addr: String,
    },
}

pub async fn run() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Identity { passphrase } => {
            println!("🛡️ Gerando nova identidade BlackChannel Profissional...");
            let user_id = identity::generate_identity(&passphrase)?;
            println!("✅ Identidade gerada com sucesso!");
            println!("🆔 Seu Public User ID (Ed25519): {}", user_id);
            println!("🔒 Chaves protegidas com Argon2id (m=256MB).");
            println!("⚠️ Mantenha sua senha segura.");
        }
        Commands::Start { addr, passphrase } => {
            println!("🚀 Carregando identidade segura...");
            let id = identity::load_identity(&passphrase)?;
            println!("✅ Identidade carregada (ID: {}).", identity::derive_user_id(&id.ed_verifying_key));
            crate::transport::tcp_handler::listen(&addr).await?;
        }
        Commands::Connect { addr } => {
            println!("🔌 Conectando a {}...", addr);
            let _stream = crate::transport::tcp_handler::connect(&addr).await?;
            println!("✅ Conectado.");
            println!("⚠️ Handshake Noise XX com autenticação mútua pendente de integração no Loop TCP.");
        }
    }

    Ok(())
}
