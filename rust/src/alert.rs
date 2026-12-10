#![allow(dead_code)]

pub type Alert = u8;

pub const ALERT_LEVEL_WARNING: u8 = 1;
pub const ALERT_LEVEL_ERROR: u8 = 2;

pub const ALERT_CLOSE_NOTIFY: Alert = 0;
pub const ALERT_UNEXPECTED_MESSAGE: Alert = 10;
pub const ALERT_BAD_RECORD_MAC: Alert = 20;
pub const ALERT_DECRYPTION_FAILED: Alert = 21;
pub const ALERT_RECORD_OVERFLOW: Alert = 22;
pub const ALERT_DECOMPRESSION_FAILURE: Alert = 30;
pub const ALERT_HANDSHAKE_FAILURE: Alert = 40;
pub const ALERT_BAD_CERTIFICATE: Alert = 42;
pub const ALERT_UNSUPPORTED_CERTIFICATE: Alert = 43;
pub const ALERT_CERTIFICATE_REVOKED: Alert = 44;
pub const ALERT_CERTIFICATE_EXPIRED: Alert = 45;
pub const ALERT_CERTIFICATE_UNKNOWN: Alert = 46;
pub const ALERT_ILLEGAL_PARAMETER: Alert = 47;
pub const ALERT_UNKNOWN_CA: Alert = 48;
pub const ALERT_ACCESS_DENIED: Alert = 49;
pub const ALERT_DECODE_ERROR: Alert = 50;
pub const ALERT_DECRYPT_ERROR: Alert = 51;
pub const ALERT_PROTOCOL_VERSION: Alert = 70;
pub const ALERT_INSUFFICIENT_SECURITY: Alert = 71;
pub const ALERT_INTERNAL_ERROR: Alert = 80;
pub const ALERT_INAPPROPRIATE_FALLBACK: Alert = 86;
pub const ALERT_USER_CANCELED: Alert = 90;
pub const ALERT_NO_RENEGOTIATION: Alert = 100;
pub const ALERT_MISSING_EXTENSION: Alert = 109;
pub const ALERT_UNSUPPORTED_EXTENSION: Alert = 110;
pub const ALERT_UNRECOGNIZED_NAME: Alert = 112;
pub const ALERT_NO_APPLICATION_PROTOCOL: Alert = 120;

pub fn alert_text(e: Alert) -> Option<&'static str> {
    Some(match e {
        ALERT_CLOSE_NOTIFY => "close notify",
        ALERT_UNEXPECTED_MESSAGE => "unexpected message",
        ALERT_BAD_RECORD_MAC => "bad record MAC",
        ALERT_DECRYPTION_FAILED => "decryption failed",
        ALERT_RECORD_OVERFLOW => "record overflow",
        ALERT_DECOMPRESSION_FAILURE => "decompression failure",
        ALERT_HANDSHAKE_FAILURE => "handshake failure",
        ALERT_BAD_CERTIFICATE => "bad certificate",
        ALERT_UNSUPPORTED_CERTIFICATE => "unsupported certificate",
        ALERT_CERTIFICATE_REVOKED => "revoked certificate",
        ALERT_CERTIFICATE_EXPIRED => "expired certificate",
        ALERT_CERTIFICATE_UNKNOWN => "unknown certificate",
        ALERT_ILLEGAL_PARAMETER => "illegal parameter",
        ALERT_UNKNOWN_CA => "unknown certificate authority",
        ALERT_ACCESS_DENIED => "access denied",
        ALERT_DECODE_ERROR => "error decoding message",
        ALERT_DECRYPT_ERROR => "error decrypting message",
        ALERT_PROTOCOL_VERSION => "protocol version not supported",
        ALERT_INSUFFICIENT_SECURITY => "insufficient security level",
        ALERT_INTERNAL_ERROR => "internal error",
        ALERT_INAPPROPRIATE_FALLBACK => "inappropriate fallback",
        ALERT_USER_CANCELED => "user canceled",
        ALERT_NO_RENEGOTIATION => "no renegotiation",
        ALERT_MISSING_EXTENSION => "missing extension",
        ALERT_UNSUPPORTED_EXTENSION => "unsupported extension",
        ALERT_UNRECOGNIZED_NAME => "unrecognized name",
        ALERT_NO_APPLICATION_PROTOCOL => "no application protocol",
        _ => return None,
    })
}

pub fn alert_string(e: Alert) -> String {
    match alert_text(e) {
        Some(s) => format!("tls: {}", s),
        None => format!("tls: alert({})", e),
    }
}
