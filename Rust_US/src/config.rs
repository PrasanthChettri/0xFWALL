use std::fs;
use std::path::Path;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct AppConfig {
    pub rules_path: String,
    pub log_path: String,
    pub interface: String,
}

impl AppConfig {
    /// Read and parse `config.yaml`. The error says why (I/O or YAML), like
    /// `Rules::load_from_file`.
    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let path = path.as_ref();
        let content = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        serde_yaml::from_str(&content).map_err(|e| format!("{}: {e}", path.display()))
    }
}
