// Go-style error values with exact Display texts (tls/* error surfaces).
#![allow(dead_code)]

use crate::alert::{alert_string, Alert};

/// Mirrors the observable error strings of the original implementation.
/// Variants distinguish the wrapping shapes (`net.OpError` prefixes) because
/// the verdict logic in the CLI compares on the rendered string.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GoError {
    /// A bare alert: Error() == alert text ("tls: ...").
    Alert(Alert),
    /// net.OpError{Op: "local error", Err: alert}
    LocalAlert(Alert),
    /// net.OpError{Op: "remote error", Err: alert}
    RemoteAlert(Alert),
    /// io.EOF — Error() == "EOF"
    Eof,
    /// io.ErrUnexpectedEOF — Error() == "unexpected EOF"
    UnexpectedEof,
    /// os.ErrDeadlineExceeded-like timeout
    Timeout,
    /// A plain message; Display is the exact the original text.
    Msg(String),
    /// Dial errors carry the full Go-formatted text.
    Dial(String),
}

impl GoError {
    pub fn msg(s: impl Into<String>) -> GoError {
        GoError::Msg(s.into())
    }

    pub fn as_alert(&self) -> Option<Alert> {
        match self {
            GoError::Alert(a) | GoError::LocalAlert(a) | GoError::RemoteAlert(a) => Some(*a),
            _ => None,
        }
    }
}

impl std::fmt::Display for GoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GoError::Alert(a) => write!(f, "{}", alert_string(*a)),
            GoError::LocalAlert(a) => write!(f, "local error: {}", alert_string(*a)),
            GoError::RemoteAlert(a) => write!(f, "remote error: {}", alert_string(*a)),
            GoError::Eof => write!(f, "EOF"),
            GoError::UnexpectedEof => write!(f, "unexpected EOF"),
            GoError::Timeout => write!(f, "i/o timeout"),
            GoError::Msg(m) => write!(f, "{}", m),
            GoError::Dial(m) => write!(f, "{}", m),
        }
    }
}

pub type GoResult<T> = Result<T, GoError>;
