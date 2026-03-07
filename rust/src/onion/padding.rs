use rand_distr::{LogNormal, Distribution};
use rand::thread_rng;
use std::time::Duration;

pub enum PaddingState {
    Burst,
    Gap,
}

pub struct WtfPadMachine {
    state: PaddingState,
    mu: f64,
    sigma: f64,
    last_event: std::time::Instant,
}

impl WtfPadMachine {
    pub fn new(mu: f64, sigma: f64) -> Self {
        Self {
            state: PaddingState::Gap,
            mu,
            sigma,
            last_event: std::time::Instant::now(),
        }
    }

    /// Sorteia o próximo atraso de padding baseado na distribuição Log-Normal.
    /// Isso emula o comportamento de "rajadas" naturais de tráfego humano.
    pub fn sample_padding_delay(&self) -> Duration {
        let mut rng = thread_rng();
        let log_normal = LogNormal::new(self.mu, self.sigma).unwrap();
        let delay_sec = log_normal.sample(&mut rng);
        Duration::from_secs_f64(delay_sec)
    }

    /// Atualiza o estado da máquina baseado em um evento de tráfego real.
    pub fn on_real_traffic(&mut self) {
        self.state = PaddingState::Burst;
        self.last_event = std::time::Instant::now();
    }

    /// Verifica se é hora de injetar uma célula de padding.
    pub fn should_pad(&mut self, next_pad_delay: Duration) -> bool {
        match self.state {
            PaddingState::Burst => {
                // Se passou muito tempo desde o último burst, entramos em estado GAP
                if self.last_event.elapsed() > Duration::from_millis(500) {
                    self.state = PaddingState::Gap;
                }
                false
            }
            PaddingState::Gap => {
                self.last_event.elapsed() >= next_pad_delay
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wtfpad_sampling() {
        let machine = WtfPadMachine::new(0.5, 0.7);
        for _ in 0..10 {
            let delay = machine.sample_padding_delay();
            println!("Proposto atraso de padding: {:?}", delay);
            assert!(delay.as_secs_f64() > 0.0);
        }
    }
}
