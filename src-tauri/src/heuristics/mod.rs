use crate::models::HeuristicEvidence;

#[allow(dead_code)]
pub mod classifier;

pub fn evidence(source: &str, detail: &str) -> HeuristicEvidence {
    HeuristicEvidence {
        source: source.to_string(),
        detail: detail.to_string(),
    }
}
