use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use anyhow::Result;
use crate::onion::cell::{OnionCell, CELL_SIZE};
use crate::transport::rate_limit::TokenBucket;
use std::sync::{Arc, Mutex};

pub async fn listen(addr: &str) -> Result<()> {
    let listener = TcpListener::bind(addr).await?;
    println!("📡 Node listening on {}", addr);

    // Rate limiter: 10 tokens/sec, capacity 20
    let limiter = Arc::new(Mutex::new(TokenBucket::new(20.0, 10.0)));

    loop {
        let (socket, _) = listener.accept().await?;
        
        let mut limiter_lock = limiter.lock().unwrap();
        if !limiter_lock.take(1.0) {
            eprintln!("⚠️ Rate limit exceeded! Dropping connection.");
            continue;
        }
        drop(limiter_lock);

        tokio::spawn(async move {
            if let Err(e) = handle_connection(socket).await {
                eprintln!("❌ Connection error: {:?}", e);
            }
        });
    }
}

async fn handle_connection(mut socket: TcpStream) -> Result<()> {
    // Placeholder for handshake and session logic
    let mut buf = [0u8; CELL_SIZE];
    
    loop {
        let n = socket.read_exact(&mut buf).await?;
        if n == 0 { break; }
        
        let cell = OnionCell::from_bytes(&buf)?;
        println!("📦 Received cell ({} bytes)", cell.to_bytes().len());
        
        // Echo back for testing
        socket.write_all(&cell.to_bytes()).await?;
    }
    
    Ok(())
}

pub async fn connect(addr: &str) -> Result<TcpStream> {
    let stream = TcpStream::connect(addr).await?;
    Ok(stream)
}
