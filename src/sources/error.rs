use thiserror::Error;

#[derive(Debug, Error)]
pub enum SourceError {
    #[error("unerlaubtes Ziel: {0}")]
    Denied(String),
    #[error("ungültiger Parameter {name}: {detail}")]
    InvalidParameter { name: String, detail: String },
    #[error("Ressource fehlt: {0}")]
    NotFound(String),
    #[error("Methode nicht erlaubt: {0}")]
    MethodNotAllowed(String),
    #[error("HTTP {status}: {detail}")]
    Http {
        status: u16,
        detail: String,
        retry_after: Option<u64>,
    },
    #[error("Zeitüberschreitung")]
    Timeout,
    #[error("unvollständige Seite")]
    Incomplete,
    #[error("Transport: {message}")]
    Transport {
        message: String,
        retry_after: Option<u64>,
    },
    #[error("Antwort ungültig: {0}")]
    Parse(String),
    #[error("Folgelink abgelehnt: {0}")]
    BadLink(String),
    #[error("Speicher: {0}")]
    Store(String),
}

impl SourceError {
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Timeout | Self::Transport { .. } => true,
            Self::Http { status, .. } => *status == 429 || *status >= 500,
            _ => false,
        }
    }

    pub fn retry_after_secs(&self) -> Option<u64> {
        match self {
            Self::Http { retry_after, .. } | Self::Transport { retry_after, .. } => *retry_after,
            _ => None,
        }
    }
}
