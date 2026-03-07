use tokio::sync::mpsc;
use tokio::time::{sleep, Duration, Instant};
use crate::onion::cell::OnionCell;
use crate::onion::padding::{WtfPadEngine, PaddingState};

/// Estrutura de enfileiramento seguro para a Mix-Network
pub struct MixNodeQueue {
    /// Canal para receber tráfego real para reencaminhamento
    rx_real: mpsc::Receiver<OnionCell>,
    pad_engine: WtfPadEngine,
}

impl MixNodeQueue {
    pub fn new(rx_real: mpsc::Receiver<OnionCell>, mu: f64, sigma: f64) -> Self {
        Self {
            rx_real,
            pad_engine: WtfPadEngine::new(mu, sigma),
        }
    }

    /// Loop principal multiplexado do Nó (O "Coração" do Mix-Node)
    pub async fn run_multiplexer(mut self) {
        let next_pad_timer = tokio::time::sleep(self.pad_engine.next_padding_delay());
        tokio::pin!(next_pad_timer);

        loop {
            tokio::select! {
                // Evento 1: Recebemos tráfego real para reencaminhar
                Some(real_cell) = self.rx_real.recv() => {
                    self.pad_engine.register_real_traffic();
                    
                    // Embaralhamento (Mix-Network Delay)
                    // NÃO BLOQUEAMOS A THREAD. Fazemos spawn de uma task isolada.
                    tokio::spawn(async move {
                        let shuffle_delay = Duration::from_millis(rand::random::<u64>() % 150);
                        sleep(shuffle_delay).await;
                        // Aqui seria o forward_to_next_hop(real_cell).await;
                        println!("🌀 Mix-Net: Cell forwarded for circuit {} after {:?} delay", real_cell.circuit_id, shuffle_delay);
                    });

                    // Reset ao temporizador de padding
                    next_pad_timer.as_mut().reset(Instant::now() + self.pad_engine.next_padding_delay());
                }

                // Evento 2: O temporizador de silêncio disparou (Gap detectado ou temporizador de padding)
                () = &mut next_pad_timer => {
                    self.pad_engine.check_burst_timeout();

                    if self.pad_engine.state == PaddingState::Gap {
                        println!("🛡️ Injetando RELAY_DROP (Adaptive Padding)...");
                        // Aqui seria o inject_padding_cell().await;
                    }
                    
                    // Agenda a próxima verificação/célula falsa
                    next_pad_timer.as_mut().reset(Instant::now() + self.pad_engine.next_padding_delay());
                }
            }
        }
    }
}
