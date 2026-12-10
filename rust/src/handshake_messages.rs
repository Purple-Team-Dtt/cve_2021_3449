// server-side messages (unmarshal), with a byte-exact equivalent of the
// cryptobyte Builder/String operations used. TLS 1.3-only message structs
// (newSessionTicketMsgTLS13, certificateMsgTLS13, certificateRequestMsgTLS13)
// are not reachable from the client path and are omitted; see docs.
#![allow(dead_code)]
#![allow(clippy::unnecessary_cast)]
#![allow(clippy::collapsible_else_if)]
#![allow(clippy::collapsible_if)]

use crate::common::*;
use crate::errors::GoError;

// --- cryptobyte.String equivalent ---

pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    pub fn empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn skip(&mut self, n: usize) -> bool {
        if self.data.len() < n {
            return false;
        }
        self.data = &self.data[n..];
        true
    }

    pub fn read_u8(&mut self, out: &mut u8) -> bool {
        if self.data.is_empty() {
            return false;
        }
        *out = self.data[0];
        self.data = &self.data[1..];
        true
    }

    pub fn read_u16(&mut self, out: &mut u16) -> bool {
        if self.data.len() < 2 {
            return false;
        }
        *out = ((self.data[0] as u16) << 8) | self.data[1] as u16;
        self.data = &self.data[2..];
        true
    }

    pub fn read_u32(&mut self, out: &mut u32) -> bool {
        if self.data.len() < 4 {
            return false;
        }
        *out = u32::from_be_bytes([self.data[0], self.data[1], self.data[2], self.data[3]]);
        self.data = &self.data[4..];
        true
    }

    pub fn read_bytes(&mut self, out: &mut Vec<u8>, n: usize) -> bool {
        if self.data.len() < n {
            return false;
        }
        out.extend_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        true
    }

    /// cryptobyte String.ReadBytes(nil) semantics: take the remainder.
    pub fn take_rest(&mut self, out: &mut Vec<u8>) -> bool {
        out.extend_from_slice(self.data);
        self.data = &[];
        true
    }

    pub fn read_u8_length_prefixed(&mut self, out: &mut Vec<u8>) -> bool {
        let mut l = 0u8;
        if !self.read_u8(&mut l) {
            return false;
        }
        let mut child = Reader::new(self.data);
        if !child.read_bytes(out, l as usize) {
            return false;
        }
        self.data = child.data;
        true
    }

    pub fn read_u16_length_prefixed(&mut self, out: &mut Vec<u8>) -> bool {
        let mut l = 0u16;
        if !self.read_u16(&mut l) {
            return false;
        }
        let mut child = Reader::new(self.data);
        if !child.read_bytes(out, l as usize) {
            return false;
        }
        self.data = child.data;
        true
    }

    pub fn read_u24_length_prefixed(&mut self, out: &mut Vec<u8>) -> bool {
        let mut hi = 0u8;
        let mut lo = 0u16;
        if !self.read_u8(&mut hi) || !self.read_u16(&mut lo) {
            return false;
        }
        let l = ((hi as usize) << 16) | lo as usize;
        let mut child = Reader::new(self.data);
        if !child.read_bytes(out, l) {
            return false;
        }
        self.data = child.data;
        true
    }

    /// Sub-reader over the next uint16-length-prefixed span (cryptobyte's
    /// ReadUint16LengthPrefixed into a String).
    pub fn read_u16_prefixed_reader(&mut self) -> Option<Reader<'a>> {
        let mut l = 0u16;
        if !self.read_u16(&mut l) {
            return None;
        }
        if self.data.len() < l as usize {
            return None;
        }
        let child = Reader::new(&self.data[..l as usize]);
        self.data = &self.data[l as usize..];
        Some(child)
    }

    pub fn read_u8_prefixed_reader(&mut self) -> Option<Reader<'a>> {
        let mut l = 0u8;
        if !self.read_u8(&mut l) {
            return None;
        }
        if self.data.len() < l as usize {
            return None;
        }
        let child = Reader::new(&self.data[..l as usize]);
        self.data = &self.data[l as usize..];
        Some(child)
    }

    pub fn read_u24_prefixed_reader(&mut self) -> Option<Reader<'a>> {
        let mut hi = 0u8;
        let mut lo = 0u16;
        if !self.read_u8(&mut hi) || !self.read_u16(&mut lo) {
            return None;
        }
        let l = ((hi as usize) << 16) | lo as usize;
        if self.data.len() < l {
            return None;
        }
        let child = Reader::new(&self.data[..l]);
        self.data = &self.data[l..];
        Some(child)
    }
}

// --- length-prefixed byte helpers (cryptobyte Builder equivalent) ---

pub fn u8_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 1);
    out.push(body.len() as u8);
    out.extend_from_slice(body);
    out
}

pub fn u16_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

pub fn u24_prefixed(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 3);
    let l = body.len();
    out.push((l >> 16) as u8);
    out.push((l >> 8) as u8);
    out.push(l as u8);
    out.extend_from_slice(body);
    out
}

#[derive(Clone, Default)]
pub struct ClientHelloMsg {
    pub raw: Vec<u8>,
    pub vers: u16,
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub compression_methods: Vec<u8>,
    pub server_name: String,
    pub ocsp_stapling: bool,
    pub supported_curves: Vec<CurveID>,
    pub supported_points: Vec<u8>,
    pub ticket_supported: bool,
    pub session_ticket: Vec<u8>,
    pub supported_signature_algorithms: Vec<SignatureScheme>,
    pub supported_signature_algorithms_cert: Vec<SignatureScheme>,
    pub secure_renegotiation_supported: bool,
    pub secure_renegotiation: Vec<u8>,
    pub alpn_protocols: Vec<String>,
    pub scts: bool,
    pub supported_versions: Vec<u16>,
}

impl ClientHelloMsg {
    pub fn random(&self) -> &[u8] {
        &self.random
    }

    pub fn supported_signature_algorithms(&self) -> &[SignatureScheme] {
        &self.supported_signature_algorithms
    }

    pub fn go_type_name() -> &'static str {
        "*tls.clientHelloMsg"
    }

    pub fn marshal(&mut self) -> Vec<u8> {
        if !self.raw.is_empty() {
            return self.raw.clone();
        }

        let mut body = Vec::new();
        body.extend_from_slice(&self.vers.to_be_bytes());
        // addBytesWithLength(random, 32): the original panics on wrong length; the
        // constructor always sets 32.
        body.extend_from_slice(&self.random);
        body.extend_from_slice(&u8_prefixed(&self.session_id));
        let mut suites = Vec::new();
        for &suite in &self.cipher_suites {
            suites.extend_from_slice(&suite.to_be_bytes());
        }
        body.extend_from_slice(&u16_prefixed(&suites));
        body.extend_from_slice(&u8_prefixed(&self.compression_methods));

        // Extensions are built separately so they can be omitted when empty
        // (cryptobyte's bWithoutExtensions trick).
        let mut ext = Vec::new();
        if !self.server_name.is_empty() {
            // RFC 6066, Section 3
            let mut name_inner = Vec::new();
            name_inner.push(0); // name_type = host_name
            name_inner.extend_from_slice(&u16_prefixed(self.server_name.as_bytes()));
            let mut ext_data = u16_prefixed(&name_inner);
            ext.extend_from_slice(&EXTENSION_SERVER_NAME.to_be_bytes());
            ext.append(&mut u16_prefixed(&ext_data));
            let _ = &mut ext_data;
        }
        if self.ocsp_stapling {
            // RFC 4366, Section 3.6
            let mut ext_data = Vec::new();
            ext_data.push(1); // status_type = ocsp
            ext_data.extend_from_slice(&0u16.to_be_bytes()); // empty responder_id_list
            ext_data.extend_from_slice(&0u16.to_be_bytes()); // empty request_extensions
            ext.extend_from_slice(&EXTENSION_STATUS_REQUEST.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }
        if !self.supported_curves.is_empty() {
            // RFC 4492, sections 5.1.1 and RFC 8446, Section 4.2.7
            let mut curves = Vec::new();
            for &curve in &self.supported_curves {
                curves.extend_from_slice(&(curve as u16).to_be_bytes());
            }
            let ext_data = u16_prefixed(&curves);
            ext.extend_from_slice(&EXTENSION_SUPPORTED_CURVES.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }
        if !self.supported_points.is_empty() {
            // RFC 4492, Section 5.1.2
            let ext_data = u8_prefixed(&self.supported_points);
            ext.extend_from_slice(&EXTENSION_SUPPORTED_POINTS.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }
        if self.ticket_supported {
            // RFC 5077, Section 3.2
            ext.extend_from_slice(&EXTENSION_SESSION_TICKET.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&self.session_ticket));
        }
        if !self.supported_signature_algorithms.is_empty() {
            // RFC 5246, Section 7.4.1.4.1
            let mut sigs = Vec::new();
            for &sig in &self.supported_signature_algorithms {
                sigs.extend_from_slice(&sig.to_be_bytes());
            }
            let ext_data = u16_prefixed(&sigs);
            ext.extend_from_slice(&EXTENSION_SIGNATURE_ALGORITHMS.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }
        if !self.supported_signature_algorithms_cert.is_empty() {
            // RFC 8446, Section 4.2.3
            let mut sigs = Vec::new();
            for &sig in &self.supported_signature_algorithms_cert {
                sigs.extend_from_slice(&sig.to_be_bytes());
            }
            let ext_data = u16_prefixed(&sigs);
            ext.extend_from_slice(&EXTENSION_SIGNATURE_ALGORITHMS_CERT.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }
        if self.secure_renegotiation_supported {
            // RFC 5746, Section 3.2
            let ext_data = u8_prefixed(&self.secure_renegotiation);
            ext.extend_from_slice(&EXTENSION_RENEGOTIATION_INFO.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }
        if !self.alpn_protocols.is_empty() {
            // RFC 7301, Section 3.1
            let mut proto_list = Vec::new();
            for proto in &self.alpn_protocols {
                proto_list.extend_from_slice(&u8_prefixed(proto.as_bytes()));
            }
            let ext_data = u16_prefixed(&proto_list);
            ext.extend_from_slice(&EXTENSION_ALPN.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }
        if self.scts {
            // RFC 6962, Section 3.3.1
            ext.extend_from_slice(&EXTENSION_SCT.to_be_bytes());
            ext.extend_from_slice(&0u16.to_be_bytes()); // empty extension_data
        }
        if !self.supported_versions.is_empty() {
            // RFC 8446, Section 4.2.1
            let mut vers = Vec::new();
            for &v in &self.supported_versions {
                vers.extend_from_slice(&v.to_be_bytes());
            }
            let ext_data = u8_prefixed(&vers);
            ext.extend_from_slice(&EXTENSION_SUPPORTED_VERSIONS.to_be_bytes());
            ext.extend_from_slice(&u16_prefixed(&ext_data));
        }

        if !ext.is_empty() {
            body.extend_from_slice(&u16_prefixed(&ext));
        }

        self.raw = build_message(TYPE_CLIENT_HELLO, &body);
        self.raw.clone()
    }

    // (reachable only when a server sends a ClientHello message type)
    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.cipher_suites = Vec::new();
        self.secure_renegotiation_supported = false;
        self.server_name = String::new();
        self.ocsp_stapling = false;
        self.supported_curves = Vec::new();
        self.supported_points = Vec::new();
        self.ticket_supported = false;
        self.session_ticket = Vec::new();
        self.supported_signature_algorithms = Vec::new();
        self.supported_signature_algorithms_cert = Vec::new();
        self.secure_renegotiation = Vec::new();
        self.alpn_protocols = Vec::new();
        self.scts = false;
        self.supported_versions = Vec::new();
        self.session_id = Vec::new();
        self.compression_methods = Vec::new();

        let mut s = Reader::new(data);
        if !s.skip(4)
            || !s.read_u16(&mut self.vers)
            || !s.read_bytes(&mut self.random, 32)
            || !s.read_u8_length_prefixed(&mut self.session_id)
        {
            return false;
        }

        let mut cipher_suites = match s.read_u16_prefixed_reader() {
            Some(c) => c,
            None => return false,
        };
        while !cipher_suites.empty() {
            let mut suite = 0u16;
            if !cipher_suites.read_u16(&mut suite) {
                return false;
            }
            if suite == SCSV_RENEGOTIATION {
                self.secure_renegotiation_supported = true;
            }
            self.cipher_suites.push(suite);
        }

        if !s.read_u8_length_prefixed(&mut self.compression_methods) {
            return false;
        }

        if s.empty() {
            return true;
        }

        let mut extensions = match s.read_u16_prefixed_reader() {
            Some(e) => e,
            None => return false,
        };
        if !s.empty() {
            return false;
        }

        while !extensions.empty() {
            let mut extension = 0u16;
            let mut ext_data = match extensions
                .read_u16(&mut extension)
                .then(|| extensions.read_u16_prefixed_reader())
                .flatten()
            {
                Some(e) => e,
                None => return false,
            };

            match extension {
                EXTENSION_SERVER_NAME => {
                    let mut name_list = match ext_data.read_u16_prefixed_reader() {
                        Some(n) if !n.empty() => n,
                        _ => return false,
                    };
                    while !name_list.empty() {
                        let mut name_type = 0u8;
                        let mut server_name = Vec::new();
                        if !name_list.read_u8(&mut name_type)
                            || !name_list.read_u16_length_prefixed(&mut server_name)
                            || server_name.is_empty()
                        {
                            return false;
                        }
                        if name_type != 0 {
                            continue;
                        }
                        if !self.server_name.is_empty() {
                            return false;
                        }
                        self.server_name = String::from_utf8_lossy(&server_name).into_owned();
                        if self.server_name.ends_with('.') {
                            return false;
                        }
                    }
                }
                EXTENSION_STATUS_REQUEST => {
                    let mut status_type = 0u8;
                    let mut ignored = Vec::new();
                    if !ext_data.read_u8(&mut status_type)
                        || !ext_data.read_u16_length_prefixed(&mut ignored)
                        || !ext_data.read_u16_length_prefixed(&mut ignored)
                    {
                        return false;
                    }
                    self.ocsp_stapling = status_type == STATUS_TYPE_OCSP;
                }
                EXTENSION_SUPPORTED_CURVES => {
                    let mut curves = match ext_data.read_u16_prefixed_reader() {
                        Some(c) if !c.empty() => c,
                        _ => return false,
                    };
                    while !curves.empty() {
                        let mut curve = 0u16;
                        if !curves.read_u16(&mut curve) {
                            return false;
                        }
                        self.supported_curves.push(curve);
                    }
                }
                EXTENSION_SUPPORTED_POINTS => {
                    if !ext_data.read_u8_length_prefixed(&mut self.supported_points)
                        || self.supported_points.is_empty()
                    {
                        return false;
                    }
                }
                EXTENSION_SESSION_TICKET => {
                    self.ticket_supported = true;
                    ext_data.take_rest(&mut self.session_ticket);
                }
                EXTENSION_SIGNATURE_ALGORITHMS => {
                    let mut sigs = match ext_data.read_u16_prefixed_reader() {
                        Some(c) if !c.empty() => c,
                        _ => return false,
                    };
                    while !sigs.empty() {
                        let mut sig = 0u16;
                        if !sigs.read_u16(&mut sig) {
                            return false;
                        }
                        self.supported_signature_algorithms.push(sig);
                    }
                }
                EXTENSION_SIGNATURE_ALGORITHMS_CERT => {
                    let mut sigs = match ext_data.read_u16_prefixed_reader() {
                        Some(c) if !c.empty() => c,
                        _ => return false,
                    };
                    while !sigs.empty() {
                        let mut sig = 0u16;
                        if !sigs.read_u16(&mut sig) {
                            return false;
                        }
                        self.supported_signature_algorithms_cert.push(sig);
                    }
                }
                EXTENSION_RENEGOTIATION_INFO => {
                    if !ext_data.read_u8_length_prefixed(&mut self.secure_renegotiation) {
                        return false;
                    }
                    self.secure_renegotiation_supported = true;
                }
                EXTENSION_ALPN => {
                    let mut proto_list = match ext_data.read_u16_prefixed_reader() {
                        Some(p) if !p.empty() => p,
                        _ => return false,
                    };
                    while !proto_list.empty() {
                        let mut proto = Vec::new();
                        if !proto_list.read_u8_length_prefixed(&mut proto) || proto.is_empty() {
                            return false;
                        }
                        self.alpn_protocols
                            .push(String::from_utf8_lossy(&proto).into_owned());
                    }
                }
                EXTENSION_SCT => {
                    let mut sct_list = match ext_data.read_u16_prefixed_reader() {
                        Some(c) if !c.empty() => c,
                        _ => return false,
                    };
                    while !sct_list.empty() {
                        let mut sct = Vec::new();
                        if !sct_list.read_u16_length_prefixed(&mut sct) || sct.is_empty() {
                            return false;
                        }
                        self.scts = true;
                    }
                }
                EXTENSION_SUPPORTED_VERSIONS => {
                    let mut vers = match ext_data.read_u8_prefixed_reader() {
                        Some(c) if !c.empty() => c,
                        _ => return false,
                    };
                    while !vers.empty() {
                        let mut v = 0u16;
                        if !vers.read_u16(&mut v) {
                            return false;
                        }
                        self.supported_versions.push(v);
                    }
                }
                _ => continue, // Ignore unknown extensions.
            }

            if !ext_data.empty() {
                return false;
            }
        }

        true
    }
}

fn build_message(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 4);
    out.push(msg_type);
    let l = body.len();
    out.push((l >> 16) as u8);
    out.push((l >> 8) as u8);
    out.push(l as u8);
    out.extend_from_slice(body);
    out
}

#[derive(Clone, Default)]
pub struct ServerHelloMsg {
    pub raw: Vec<u8>,
    pub vers: u16,
    pub random: Vec<u8>,
    pub session_id: Vec<u8>,
    pub cipher_suite: u16,
    pub compression_method: u8,
    pub ocsp_stapling: bool,
    pub ticket_supported: bool,
    pub secure_renegotiation_supported: bool,
    pub secure_renegotiation: Vec<u8>,
    pub alpn_protocol: String,
    pub scts: Vec<Vec<u8>>,
    pub supported_version: u16,
    pub server_share_group: u16,
    pub server_share_data: Vec<u8>,
    pub selected_identity_present: bool,
    pub selected_identity: u16,
    pub supported_points: Vec<u8>,
    pub cookie: Vec<u8>,
    pub selected_group: u16,
}

impl ServerHelloMsg {
    pub fn random(&self) -> &[u8] {
        &self.random
    }

    pub fn go_type_name() -> &'static str {
        "*tls.serverHelloMsg"
    }

    /// the original marshal returns the cached raw bytes set by unmarshal.
    pub fn marshal(&self) -> Vec<u8> {
        self.raw.clone()
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.session_id = Vec::new();
        self.ocsp_stapling = false;
        self.ticket_supported = false;
        self.secure_renegotiation_supported = false;
        self.secure_renegotiation = Vec::new();
        self.alpn_protocol = String::new();
        self.scts = Vec::new();
        self.supported_version = 0;
        self.server_share_group = 0;
        self.server_share_data = Vec::new();
        self.selected_identity_present = false;
        self.selected_identity = 0;
        self.supported_points = Vec::new();
        self.cookie = Vec::new();
        self.selected_group = 0;

        let mut s = Reader::new(data);
        if !s.skip(4)
            || !s.read_u16(&mut self.vers)
            || !s.read_bytes(&mut self.random, 32)
            || !s.read_u8_length_prefixed(&mut self.session_id)
            || !s.read_u16(&mut self.cipher_suite)
            || !s.read_u8(&mut self.compression_method)
        {
            return false;
        }

        if s.empty() {
            return true;
        }

        let mut extensions = match s.read_u16_prefixed_reader() {
            Some(e) => e,
            None => return false,
        };
        if !s.empty() {
            return false;
        }

        while !extensions.empty() {
            let mut extension = 0u16;
            let mut ext_data = match extensions.read_u16(&mut extension).then(|| extensions.read_u16_prefixed_reader()).flatten() {
                Some(e) => e,
                None => return false,
            };

            match extension {
                EXTENSION_STATUS_REQUEST => self.ocsp_stapling = true,
                EXTENSION_SESSION_TICKET => self.ticket_supported = true,
                EXTENSION_RENEGOTIATION_INFO => {
                    if !ext_data.read_u8_length_prefixed(&mut self.secure_renegotiation) {
                        return false;
                    }
                    self.secure_renegotiation_supported = true;
                }
                EXTENSION_ALPN => {
                    let mut proto_list = match ext_data.read_u16_prefixed_reader() {
                        Some(p) if !p.empty() => p,
                        _ => return false,
                    };
                    let proto = match proto_list.read_u8_prefixed_reader() {
                        Some(p) if !p.empty() => p,
                        _ => return false,
                    };
                    if !proto_list.empty() {
                        return false;
                    }
                    self.alpn_protocol = String::from_utf8_lossy(proto.data).into_owned();
                }
                EXTENSION_SCT => {
                    let mut sct_list = match ext_data.read_u16_prefixed_reader() {
                        Some(p) if !p.empty() => p,
                        _ => return false,
                    };
                    while !sct_list.empty() {
                        let mut sct = Vec::new();
                        if !sct_list.read_u16_length_prefixed(&mut sct) || sct.is_empty() {
                            return false;
                        }
                        self.scts.push(sct);
                    }
                }
                EXTENSION_SUPPORTED_VERSIONS => {
                    if !ext_data.read_u16(&mut self.supported_version) {
                        return false;
                    }
                }
                EXTENSION_COOKIE => {
                    if !ext_data.read_u16_length_prefixed(&mut self.cookie) || self.cookie.is_empty() {
                        return false;
                    }
                }
                EXTENSION_KEY_SHARE => {
                    if ext_data.len() == 2 {
                        if !ext_data.read_u16(&mut self.selected_group) {
                            return false;
                        }
                    } else if !ext_data.read_u16(&mut self.server_share_group)
                        || !ext_data.read_u16_length_prefixed(&mut self.server_share_data)
                    {
                        return false;
                    }
                }
                EXTENSION_PRE_SHARED_KEY => {
                    self.selected_identity_present = true;
                    if !ext_data.read_u16(&mut self.selected_identity) {
                        return false;
                    }
                }
                EXTENSION_SUPPORTED_POINTS => {
                    if !ext_data.read_u8_length_prefixed(&mut self.supported_points)
                        || self.supported_points.is_empty()
                    {
                        return false;
                    }
                }
                _ => continue, // Ignore unknown extensions.
            }

            if !ext_data.empty() {
                return false;
            }
        }

        true
    }
}

#[derive(Clone, Default)]
pub struct CertificateMsg {
    pub raw: Vec<u8>,
    pub certificates: Vec<Vec<u8>>,
}

impl CertificateMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.certificateMsg"
    }

    pub fn marshal(&mut self) -> Vec<u8> {
        if !self.raw.is_empty() {
            return self.raw.clone();
        }
        let mut body = Vec::new();
        let mut list = Vec::new();
        for cert in &self.certificates {
            list.extend_from_slice(&u24_prefixed(cert));
        }
        body.extend_from_slice(&u24_prefixed(&list));
        self.raw = build_message(TYPE_CERTIFICATE, &body);
        self.raw.clone()
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.certificates = Vec::new();
        if data.len() < 7 {
            return false;
        }
        let certs_len = ((data[4] as u32) << 16) | ((data[5] as u32) << 8) | data[6] as u32;
        if (data.len() as u32) != certs_len + 7 {
            return false;
        }
        let mut certs_len = certs_len;
        let mut d = &data[7..];
        // the original first pass: validate.
        while certs_len > 0 {
            if d.len() < 4 {
                return false;
            }
            let cert_len = ((d[0] as u32) << 16) | ((d[1] as u32) << 8) | d[2] as u32;
            if (d.len() as u32) < 3 + cert_len {
                return false;
            }
            d = &d[(3 + cert_len) as usize..];
            certs_len -= 3 + cert_len;
        }

        // the original second pass: collect.
        let mut d = &data[7..];
        let num_certs = {
            let mut n = 0usize;
            let mut d = &data[7..];
            let mut cl = ((data[4] as u32) << 16) | ((data[5] as u32) << 8) | data[6] as u32;
            while cl > 0 {
                let cert_len = ((d[0] as u32) << 16) | ((d[1] as u32) << 8) | d[2] as u32;
                d = &d[(3 + cert_len) as usize..];
                cl -= 3 + cert_len;
                n += 1;
            }
            n
        };
        self.certificates = Vec::with_capacity(num_certs);
        for _ in 0..num_certs {
            let cert_len = ((d[0] as usize) << 16) | ((d[1] as usize) << 8) | d[2] as usize;
            self.certificates.push(d[3..3 + cert_len].to_vec());
            d = &d[3 + cert_len..];
        }
        true
    }
}

#[derive(Clone, Default)]
pub struct CertificateStatusMsg {
    pub raw: Vec<u8>,
    pub response: Vec<u8>,
}

impl CertificateStatusMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.certificateStatusMsg"
    }

    pub fn marshal(&self) -> Vec<u8> {
        let mut body = Vec::new();
        body.push(STATUS_TYPE_OCSP);
        body.extend_from_slice(&u24_prefixed(&self.response));
        build_message(TYPE_CERTIFICATE_STATUS, &body)
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.response = Vec::new();
        let mut s = Reader::new(data);
        let mut status_type = 0u8;
        s.skip(4)
            && s.read_u8(&mut status_type)
            && status_type == STATUS_TYPE_OCSP
            && s.read_u24_length_prefixed(&mut self.response)
            && !self.response.is_empty()
            && s.empty()
    }
}

#[derive(Clone, Default)]
pub struct ServerKeyExchangeMsg {
    pub raw: Vec<u8>,
    pub key: Vec<u8>,
}

impl ServerKeyExchangeMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.serverKeyExchangeMsg"
    }

    /// the original marshal returns the cached raw bytes set by unmarshal.
    pub fn marshal(&self) -> Vec<u8> {
        self.raw.clone()
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        if data.len() < 4 {
            return false;
        }
        self.key = data[4..].to_vec();
        true
    }
}

#[derive(Clone, Default)]
pub struct CertificateRequestMsg {
    pub raw: Vec<u8>,
    pub has_signature_algorithm: bool,
    pub certificate_types: Vec<u8>,
    pub supported_signature_algorithms: Vec<SignatureScheme>,
    pub certificate_authorities: Vec<Vec<u8>>,
}

impl CertificateRequestMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.certificateRequestMsg"
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.certificate_types = Vec::new();
        self.supported_signature_algorithms = Vec::new();
        self.certificate_authorities = Vec::new();

        if data.len() < 5 {
            return false;
        }
        let length = ((data[1] as u32) << 16) | ((data[2] as u32) << 8) | data[3] as u32;
        if (data.len() as u32) - 4 != length {
            return false;
        }
        let num_cert_types = data[4] as usize;
        let mut data = &data[5..];
        if num_cert_types == 0 || data.len() <= num_cert_types {
            return false;
        }
        self.certificate_types = data[..num_cert_types].to_vec();
        data = &data[num_cert_types..];

        if self.has_signature_algorithm {
            if data.len() < 2 {
                return false;
            }
            let sig_and_hash_len = ((data[0] as u16) << 8) | data[1] as u16;
            data = &data[2..];
            if sig_and_hash_len & 1 != 0 {
                return false;
            }
            if data.len() < sig_and_hash_len as usize {
                return false;
            }
            let num_sig_algos = sig_and_hash_len / 2;
            for _ in 0..num_sig_algos {
                self.supported_signature_algorithms
                    .push(((data[0] as u16) << 8) | data[1] as u16);
                data = &data[2..];
            }
        }

        if data.len() < 2 {
            return false;
        }
        let cas_length = ((data[0] as u16) << 8) | data[1] as u16;
        data = &data[2..];
        if data.len() < cas_length as usize {
            return false;
        }
        let mut cas = &data[..cas_length as usize];
        let data = &data[cas_length as usize..];
        self.certificate_authorities = Vec::new();
        while !cas.is_empty() {
            if cas.len() < 2 {
                return false;
            }
            let ca_len = ((cas[0] as u16) << 8) | cas[1] as u16;
            cas = &cas[2..];
            if cas.len() < ca_len as usize {
                return false;
            }
            self.certificate_authorities.push(cas[..ca_len as usize].to_vec());
            cas = &cas[ca_len as usize..];
        }
        data.is_empty()
    }
}

#[derive(Clone, Default)]
pub struct ServerHelloDoneMsg;

impl ServerHelloDoneMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.serverHelloDoneMsg"
    }

    pub fn marshal(&self) -> Vec<u8> {
        build_message(TYPE_SERVER_HELLO_DONE, &[])
    }

    pub fn unmarshal(&mut self, _data: &[u8]) -> bool {
        _data.len() == 4
    }
}

#[derive(Clone, Default)]
pub struct ClientKeyExchangeMsg {
    pub raw: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

impl ClientKeyExchangeMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.clientKeyExchangeMsg"
    }

    pub fn marshal(&mut self) -> Vec<u8> {
        if !self.raw.is_empty() {
            return self.raw.clone();
        }
        self.raw = build_message(TYPE_CLIENT_KEY_EXCHANGE, &self.ciphertext);
        self.raw.clone()
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        if data.len() < 4 {
            return false;
        }
        let l = ((data[1] as usize) << 16) | ((data[2] as usize) << 8) | data[3] as usize;
        if l != data.len() - 4 {
            return false;
        }
        self.ciphertext = data[4..].to_vec();
        true
    }
}

#[derive(Clone, Default)]
pub struct FinishedMsg {
    pub raw: Vec<u8>,
    pub verify_data: Vec<u8>,
}

impl FinishedMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.finishedMsg"
    }

    pub fn marshal(&mut self) -> Vec<u8> {
        if !self.raw.is_empty() {
            return self.raw.clone();
        }
        self.raw = build_message(TYPE_FINISHED, &self.verify_data);
        self.raw.clone()
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.verify_data = Vec::new();
        let mut s = Reader::new(data);
        if !s.skip(1) {
            return false;
        }
        if !s.read_u24_length_prefixed(&mut self.verify_data) {
            return false;
        }
        s.empty()
    }
}

#[derive(Clone, Default)]
pub struct NewSessionTicketMsg {
    pub raw: Vec<u8>,
    pub ticket: Vec<u8>,
}

impl NewSessionTicketMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.newSessionTicketMsg"
    }

    /// the original marshal returns the cached raw bytes set by unmarshal.
    pub fn marshal(&self) -> Vec<u8> {
        self.raw.clone()
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.ticket = Vec::new();
        if data.len() < 10 {
            return false;
        }
        let length = ((data[1] as u32) << 16) | ((data[2] as u32) << 8) | data[3] as u32;
        if (data.len() as u32) - 4 != length {
            return false;
        }
        let ticket_len = ((data[8] as usize) << 8) + data[9] as usize;
        if data.len() - 10 != ticket_len {
            return false;
        }
        self.ticket = data[10..].to_vec();
        true
    }
}

#[derive(Clone, Default)]
pub struct HelloRequestMsg;

impl HelloRequestMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.helloRequestMsg"
    }

    pub fn marshal(&self) -> Vec<u8> {
        build_message(TYPE_HELLO_REQUEST, &[])
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        data.len() == 4
    }
}

#[derive(Clone, Default)]
pub struct EncryptedExtensionsMsg {
    pub raw: Vec<u8>,
    pub alpn_protocol: String,
}

impl EncryptedExtensionsMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.encryptedExtensionsMsg"
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.alpn_protocol = String::new();
        let mut s = Reader::new(data);
        let mut extensions = match s.skip(4).then(|| s.read_u16_prefixed_reader()).flatten() {
            Some(e) => e,
            None => return false,
        };
        if !s.empty() {
            return false;
        }
        while !extensions.empty() {
            let mut extension = 0u16;
            let mut ext_data = match extensions.read_u16(&mut extension).then(|| extensions.read_u16_prefixed_reader()).flatten() {
                Some(e) => e,
                None => return false,
            };
            match extension {
                EXTENSION_ALPN => {
                    let mut proto_list = match ext_data.read_u16_prefixed_reader() {
                        Some(p) if !p.empty() => p,
                        _ => return false,
                    };
                    let proto = match proto_list.read_u8_prefixed_reader() {
                        Some(p) if !p.empty() => p,
                        _ => return false,
                    };
                    if !proto_list.empty() {
                        return false;
                    }
                    self.alpn_protocol = String::from_utf8_lossy(proto.data).into_owned();
                }
                _ => continue,
            }
            if !ext_data.empty() {
                return false;
            }
        }
        true
    }
}

#[derive(Clone, Default)]
pub struct EndOfEarlyDataMsg;

impl EndOfEarlyDataMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.endOfEarlyDataMsg"
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        data.len() == 4
    }
}

#[derive(Clone, Default)]
pub struct KeyUpdateMsg {
    pub raw: Vec<u8>,
    pub update_requested: bool,
}

impl KeyUpdateMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.keyUpdateMsg"
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        let mut s = Reader::new(data);
        let mut update_requested = 0u8;
        if !s.skip(4) || !s.read_u8(&mut update_requested) || !s.empty() {
            return false;
        }
        match update_requested {
            0 => self.update_requested = false,
            1 => self.update_requested = true,
            _ => return false,
        }
        true
    }
}

#[derive(Clone, Default)]
pub struct CertificateVerifyMsg {
    pub raw: Vec<u8>,
    pub has_signature_algorithm: bool,
    pub signature_algorithm: SignatureScheme,
    pub signature: Vec<u8>,
}

impl CertificateVerifyMsg {
    pub fn go_type_name() -> &'static str {
        "*tls.certificateVerifyMsg"
    }

    pub fn unmarshal(&mut self, data: &[u8]) -> bool {
        self.raw = data.to_vec();
        self.signature = Vec::new();
        let mut s = Reader::new(data);
        if !s.skip(4) {
            return false;
        }
        if self.has_signature_algorithm && !s.read_u16(&mut self.signature_algorithm) {
            return false;
        }
        s.read_u16_length_prefixed(&mut self.signature) && s.empty()
    }
}

/// a the original type name for unexpectedMessageError's %T formatting.
pub enum ServerHandshakeMsg {
    HelloRequest(HelloRequestMsg),
    ClientHello(ClientHelloMsg),
    ServerHello(ServerHelloMsg),
    NewSessionTicket(NewSessionTicketMsg),
    Certificate(CertificateMsg),
    CertificateRequest(CertificateRequestMsg),
    CertificateStatus(CertificateStatusMsg),
    ServerKeyExchange(ServerKeyExchangeMsg),
    ServerHelloDone(ServerHelloDoneMsg),
    ClientKeyExchange(ClientKeyExchangeMsg),
    CertificateVerify(CertificateVerifyMsg),
    Finished(FinishedMsg),
    EncryptedExtensions(EncryptedExtensionsMsg),
    EndOfEarlyData(EndOfEarlyDataMsg),
    KeyUpdate(KeyUpdateMsg),
}

impl ServerHandshakeMsg {
    pub fn go_type_name(&self) -> &'static str {
        match self {
            ServerHandshakeMsg::HelloRequest(_) => HelloRequestMsg::go_type_name(),
            ServerHandshakeMsg::ClientHello(_) => ClientHelloMsg::go_type_name(),
            ServerHandshakeMsg::ServerHello(_) => ServerHelloMsg::go_type_name(),
            ServerHandshakeMsg::NewSessionTicket(_) => NewSessionTicketMsg::go_type_name(),
            ServerHandshakeMsg::Certificate(_) => CertificateMsg::go_type_name(),
            ServerHandshakeMsg::CertificateRequest(_) => CertificateRequestMsg::go_type_name(),
            ServerHandshakeMsg::CertificateStatus(_) => CertificateStatusMsg::go_type_name(),
            ServerHandshakeMsg::ServerKeyExchange(_) => ServerKeyExchangeMsg::go_type_name(),
            ServerHandshakeMsg::ServerHelloDone(_) => ServerHelloDoneMsg::go_type_name(),
            ServerHandshakeMsg::ClientKeyExchange(_) => ClientKeyExchangeMsg::go_type_name(),
            ServerHandshakeMsg::CertificateVerify(_) => CertificateVerifyMsg::go_type_name(),
            ServerHandshakeMsg::Finished(_) => FinishedMsg::go_type_name(),
            ServerHandshakeMsg::EncryptedExtensions(_) => EncryptedExtensionsMsg::go_type_name(),
            ServerHandshakeMsg::EndOfEarlyData(_) => EndOfEarlyDataMsg::go_type_name(),
            ServerHandshakeMsg::KeyUpdate(_) => KeyUpdateMsg::go_type_name(),
        }
    }

    /// The exact bytes as the original marshal would produce them (raw for unmarshaled
    /// messages).
    pub fn marshal(&self) -> Vec<u8> {
        match self {
            ServerHandshakeMsg::HelloRequest(m) => m.marshal(),
            ServerHandshakeMsg::ServerHello(m) => m.marshal(),
            ServerHandshakeMsg::Certificate(m) => m.raw.clone(),
            ServerHandshakeMsg::CertificateStatus(m) => m.marshal(),
            ServerHandshakeMsg::ServerKeyExchange(m) => m.marshal(),
            ServerHandshakeMsg::ServerHelloDone(m) => m.marshal(),
            ServerHandshakeMsg::NewSessionTicket(m) => m.marshal(),
            _ => self.raw_bytes(),
        }
    }

    pub fn raw_bytes(&self) -> Vec<u8> {
        match self {
            ServerHandshakeMsg::HelloRequest(m) => m.marshal(),
            ServerHandshakeMsg::ClientHello(m) => m.raw.clone(),
            ServerHandshakeMsg::ServerHello(m) => m.raw.clone(),
            ServerHandshakeMsg::NewSessionTicket(m) => m.raw.clone(),
            ServerHandshakeMsg::Certificate(m) => m.raw.clone(),
            ServerHandshakeMsg::CertificateRequest(m) => m.raw.clone(),
            ServerHandshakeMsg::CertificateStatus(m) => m.raw.clone(),
            ServerHandshakeMsg::ServerKeyExchange(m) => m.raw.clone(),
            ServerHandshakeMsg::ServerHelloDone(_) => {
                vec![TYPE_SERVER_HELLO_DONE, 0, 0, 0]
            }
            ServerHandshakeMsg::ClientKeyExchange(m) => m.raw.clone(),
            ServerHandshakeMsg::CertificateVerify(m) => m.raw.clone(),
            ServerHandshakeMsg::Finished(m) => m.raw.clone(),
            ServerHandshakeMsg::EncryptedExtensions(m) => m.raw.clone(),
            ServerHandshakeMsg::EndOfEarlyData(_) => {
                vec![TYPE_END_OF_EARLY_DATA, 0, 0, 0]
            }
            ServerHandshakeMsg::KeyUpdate(m) => m.raw.clone(),
        }
    }

    pub fn unexpected_message_error(&self, wanted: &str) -> GoError {
        GoError::msg(format!(
            "tls: received unexpected handshake message of type {} when waiting for {}",
            self.go_type_name(),
            wanted
        ))
    }
}
