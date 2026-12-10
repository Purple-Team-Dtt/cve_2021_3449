#![allow(dead_code)]
// Renegotiate* variant names are preserved from the original for side-by-side diffing.
#![allow(clippy::enum_variant_names)]

pub const VERSION_TLS10: u16 = 0x0301;
pub const VERSION_TLS11: u16 = 0x0302;
pub const VERSION_TLS12: u16 = 0x0303;

pub const MAX_PLAINTEXT: usize = 16384;
pub const RECORD_HEADER_LEN: usize = 5;
pub const MAX_HANDSHAKE: usize = 65536;
pub const MAX_USELESS_RECORDS: usize = 16;

// TLS record types.
pub type RecordType = u8;

pub const RECORD_TYPE_CHANGE_CIPHER_SPEC: RecordType = 20;
pub const RECORD_TYPE_ALERT: RecordType = 21;
pub const RECORD_TYPE_HANDSHAKE: RecordType = 22;
pub const RECORD_TYPE_APPLICATION_DATA: RecordType = 23;

// TLS handshake message types.
pub const TYPE_HELLO_REQUEST: u8 = 0;
pub const TYPE_CLIENT_HELLO: u8 = 1;
pub const TYPE_SERVER_HELLO: u8 = 2;
pub const TYPE_NEW_SESSION_TICKET: u8 = 4;
pub const TYPE_END_OF_EARLY_DATA: u8 = 5;
pub const TYPE_ENCRYPTED_EXTENSIONS: u8 = 8;
pub const TYPE_CERTIFICATE: u8 = 11;
pub const TYPE_SERVER_KEY_EXCHANGE: u8 = 12;
pub const TYPE_CERTIFICATE_REQUEST: u8 = 13;
pub const TYPE_SERVER_HELLO_DONE: u8 = 14;
pub const TYPE_CERTIFICATE_VERIFY: u8 = 15;
pub const TYPE_CLIENT_KEY_EXCHANGE: u8 = 16;
pub const TYPE_FINISHED: u8 = 20;
pub const TYPE_CERTIFICATE_STATUS: u8 = 22;
pub const TYPE_KEY_UPDATE: u8 = 24;

pub const COMPRESSION_NONE: u8 = 0;

// TLS extension numbers
pub const EXTENSION_SERVER_NAME: u16 = 0;
pub const EXTENSION_STATUS_REQUEST: u16 = 5;
pub const EXTENSION_SUPPORTED_CURVES: u16 = 10;
pub const EXTENSION_SUPPORTED_POINTS: u16 = 11;
pub const EXTENSION_SIGNATURE_ALGORITHMS: u16 = 13;
pub const EXTENSION_ALPN: u16 = 16;
pub const EXTENSION_SCT: u16 = 18;
pub const EXTENSION_SESSION_TICKET: u16 = 35;
pub const EXTENSION_PRE_SHARED_KEY: u16 = 41;
pub const EXTENSION_EARLY_DATA: u16 = 42;
pub const EXTENSION_SUPPORTED_VERSIONS: u16 = 43;
pub const EXTENSION_COOKIE: u16 = 44;
pub const EXTENSION_PSK_MODES: u16 = 45;
pub const EXTENSION_CERTIFICATE_AUTHORITIES: u16 = 47;
pub const EXTENSION_SIGNATURE_ALGORITHMS_CERT: u16 = 50;
pub const EXTENSION_KEY_SHARE: u16 = 51;
pub const EXTENSION_RENEGOTIATION_INFO: u16 = 0xff01;

// TLS signaling cipher suite values
pub const SCSV_RENEGOTIATION: u16 = 0x00ff;

pub type CurveID = u16;

pub const CURVE_P256: CurveID = 23;
pub const CURVE_P384: CurveID = 24;
pub const CURVE_P521: CurveID = 25;
pub const X25519: CurveID = 29;

pub const POINT_FORMAT_UNCOMPRESSED: u8 = 0;

pub const STATUS_TYPE_OCSP: u8 = 1;

// Certificate types (for certificateRequestMsg)
pub const CERT_TYPE_RSA_SIGN: u8 = 1;
pub const CERT_TYPE_ECDSA_SIGN: u8 = 64;

// Signature algorithms (internal signaling use).
pub const SIGNATURE_PKCS1V15: u8 = 225;
pub const SIGNATURE_RSA_PSS: u8 = 226;
pub const SIGNATURE_ECDSA: u8 = 227;
pub const SIGNATURE_ED25519: u8 = 228;

pub type SignatureScheme = u16;

pub const PKCS1_WITH_SHA256: SignatureScheme = 0x0401;
pub const PKCS1_WITH_SHA384: SignatureScheme = 0x0501;
pub const PKCS1_WITH_SHA512: SignatureScheme = 0x0601;
pub const PSS_WITH_SHA256: SignatureScheme = 0x0804;
pub const PSS_WITH_SHA384: SignatureScheme = 0x0805;
pub const PSS_WITH_SHA512: SignatureScheme = 0x0806;
pub const ECDSA_WITH_P256_AND_SHA256: SignatureScheme = 0x0403;
pub const ECDSA_WITH_P384_AND_SHA384: SignatureScheme = 0x0503;
pub const ECDSA_WITH_P521_AND_SHA512: SignatureScheme = 0x0603;
pub const ED25519: SignatureScheme = 0x0807;
pub const PKCS1_WITH_SHA1: SignatureScheme = 0x0201;
pub const ECDSA_WITH_SHA1: SignatureScheme = 0x0203;

pub fn supported_signature_algorithms() -> &'static [SignatureScheme] {
    &[
        PSS_WITH_SHA256,
        ECDSA_WITH_P256_AND_SHA256,
        ED25519,
        PSS_WITH_SHA384,
        PSS_WITH_SHA512,
        PKCS1_WITH_SHA256,
        PKCS1_WITH_SHA384,
        PKCS1_WITH_SHA512,
        ECDSA_WITH_P384_AND_SHA384,
        ECDSA_WITH_P521_AND_SHA512,
        PKCS1_WITH_SHA1,
        ECDSA_WITH_SHA1,
    ]
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RenegotiationSupport {
    #[default]
    RenegotiateNever,
    RenegotiateOnceAsClient,
    RenegotiateFreelyAsClient,
}

/// The subset of the original tls.Config that the PoC CLI actually exercises.
/// (Server-side fields, client certificates and session caches are never set
/// by the CLI and are omitted; behavior with them unset is preserved.)
#[derive(Clone, Default)]
pub struct Config {
    pub server_name: String,
    pub insecure_skip_verify: bool,
    pub min_version: u16,
    pub max_version: u16,
    pub curve_preferences: Vec<CurveID>,
    pub renegotiation: RenegotiationSupport,
}

pub fn supported_versions_list() -> &'static [u16] {
    &[VERSION_TLS12, VERSION_TLS11, VERSION_TLS10]
}

pub fn config_supported_versions(config: &Config) -> Vec<u16> {
    let mut versions = Vec::with_capacity(3);
    for &v in supported_versions_list() {
        if config.min_version != 0 && v < config.min_version {
            continue;
        }
        if config.max_version != 0 && v > config.max_version {
            continue;
        }
        versions.push(v);
    }
    versions
}

pub const DEFAULT_CURVE_PREFERENCES: &[CurveID] = &[X25519, CURVE_P256, CURVE_P384, CURVE_P521];

pub fn config_curve_preferences(config: &Config) -> &[CurveID] {
    if config.curve_preferences.is_empty() {
        DEFAULT_CURVE_PREFERENCES
    } else {
        &config.curve_preferences
    }
}

pub fn config_mutual_version(config: &Config, peer_versions: &[u16]) -> (u16, bool) {
    let supported = config_supported_versions(config);
    for &peer_version in peer_versions {
        for &v in &supported {
            if v == peer_version {
                return (v, true);
            }
        }
    }
    (0, false)
}

// verifiedChains is never populated because InsecureSkipVerify is always set
// by the CLI)
#[allow(dead_code)]
pub struct ClientSessionState {
    pub session_ticket: Vec<u8>,
    pub vers: u16,
    pub cipher_suite: u16,
    pub master_secret: Vec<u8>,
    pub server_certificates: Vec<CertificateDer>,
    pub received_at: std::time::SystemTime,
}

/// A parsed server certificate: raw DER plus the wire-level public key info
/// the handshake needs.
#[derive(Clone)]
pub struct CertificateDer {
    pub raw: Vec<u8>,
    pub public_key: PublicKeyInfo,
}

/// Ported from the original x509.PublicKey usage in this fork: the handshake needs the
/// key type (for verifyServerCertificate's supported-type check and signature
/// verification) and the key itself.
#[derive(Clone)]
pub enum PublicKeyInfo {
    Rsa(Vec<u8>),           // DER SubjectPublicKeyInfo
    Ecdsa(EcdsaPublicKey),  // curve + point
    Ed25519([u8; 32]),
    /// Parsed but rejected by verifyServerCertificate's type switch;
    /// carries the original %T name for the error text.
    Unsupported(String),
}

#[derive(Clone)]
pub struct EcdsaPublicKey {
    pub curve: CurveID,
    pub point: Vec<u8>, // uncompressed EC point
}

pub fn is_supported_signature_algorithm(
    sig_alg: SignatureScheme,
    supported: &[SignatureScheme],
) -> bool {
    supported.contains(&sig_alg)
}
