use tokio::time::{Duration, Instant};
use rand_distr::{LogNormal, Distribution};
use rand::thread_rng;

/// Estados de tráfego para enganar Analistas Passivos Globais (GPA)
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum PaddingState {
    /// Tráfego real em curso. O adversário vê pacotes naturais.
    Burst, 
    /// Silêncio na rede. Risco de correlação temporal. Ativar injeção!
    Gap,   
}

pub struct WtfPadEngine {
    pub state: PaddingState,
    mu: f64,    // Parâmetro de média da distribuição Log-Normal
    sigma: f64, // Variância (o quão "aleatório" parece o tráfego humano)
    last_tx: Instant,
}

impl WtfPadEngine {
    pub fn new(mu: f64, sigma: f64) -> Self {
        Self {
            state: PaddingState::Gap,
            mu,
            sigma,
            last_tx: Instant::now(),
        }
    }

    /// Calcula exatamente quando a próxima célula de "lixo" deve ser enviada
    pub fn next_padding_delay(&self) -> Duration {
        let mut rng = thread_rng();
        // Garantimos que mu e sigma sejam válidos para a distribuição
        let log_normal = LogNormal::new(self.mu, self.sigma).unwrap_or(LogNormal::new(0.0, 1.0).unwrap());
        let delay_secs = log_normal.sample(&mut rng);
        Duration::from_secs_f64(delay_secs.max(0.001)) // Mínimo de 1ms para evitar loops infinitos
    }

    /// Invocado sempre que uma célula de dados REAIS é enviada
    pub fn register_real_traffic(&mut self) {
        self.state = PaddingState::Burst;
        self.last_tx = Instant::now();
    }

    /// Verifica se o burst terminou (Timeout de 500ms como padrão)
    pub fn check_burst_timeout(&mut self) {
        if self.state == PaddingState::Burst && self.last_tx.elapsed() > Duration::from_millis(500) {
            self.state = PaddingState::Gap;
        }
    }
}

