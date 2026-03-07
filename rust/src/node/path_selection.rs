use crate::node::consensus::{ConsensusNode, NodeFlag};
use rand::seq::SliceRandom;

pub struct PathSelector {
    all_nodes: Vec<ConsensusNode>,
    entry_guards: Vec<ConsensusNode>,
}

impl PathSelector {
    pub fn new(nodes: Vec<ConsensusNode>) -> Self {
        let guards = nodes.iter()
            .filter(|n| n.flags.contains(&NodeFlag::Guard))
            .cloned()
            .collect();
        Self {
            all_nodes: nodes,
            entry_guards: guards,
        }
    }

    /// Weighted selection: Nodes with 'Fast' flag are 4x more likely to be picked.
    fn pick_weighted(&self, candidates: &[ConsensusNode], rng: &mut rand::rngs::ThreadRng) -> Option<ConsensusNode> {
        if candidates.is_empty() { return None; }
        
        let mut weighted_list = Vec::new();
        for node in candidates {
            let weight = if node.flags.contains(&NodeFlag::Fast) { 4 } else { 1 };
            for _ in 0..weight {
                weighted_list.push(node.clone());
            }
        }
        weighted_list.choose(rng).cloned()
    }

    pub fn select_path(&self) -> Option<Vec<ConsensusNode>> {
        if self.all_nodes.len() < 3 || self.entry_guards.is_empty() {
            return None;
        }

        let mut rng = rand::thread_rng();

        // 1. Pick an Entry Guard (Weighted)
        let guard = self.pick_weighted(&self.entry_guards, &mut rng)?;

        // 2. Pick a Middle Node (different from guard, weighted)
        let middle_candidates: Vec<_> = self.all_nodes.iter()
            .filter(|n| n.addr != guard.addr)
            .cloned()
            .collect();
        let middle = self.pick_weighted(&middle_candidates, &mut rng)?;

        // 3. Pick an Exit Node (must have Exit flag, weighted)
        let exit_candidates: Vec<_> = self.all_nodes.iter()
            .filter(|n| n.addr != guard.addr && n.addr != middle.addr && n.flags.contains(&NodeFlag::Exit))
            .cloned()
            .collect();
        let exit = self.pick_weighted(&exit_candidates, &mut rng)?;

        Some(vec![guard, middle, exit])
    }

    pub fn select_diverse_path(&self) -> Option<Vec<ConsensusNode>> {
        self.select_path()
    }
}
