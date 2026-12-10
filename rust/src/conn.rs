// Mutex/atomic bookkeeping is dropped: the PoC is single-threaded and the
// locking has no observable effect. Application-data Read/Write are
// unreachable from the CLI; Read-side app data is stored but unused.
#![allow(dead_code)]
#![allow(clippy::manual_is_multiple_of)]
#![allow(clippy::field_reassign_with_default)]
#![allow(clippy::default_constructed_unit_structs)]
#![allow(clippy::needless_borrows_for_generic_args)]
#![allow(clippy::collapsible_match)]

use std::io::{Read, Write};
use std::net::TcpStream;

use crate::alert::*;
use cbc::cipher::StreamCipher;
use crate::cipher_suites::{Bulk, Mac};
use crate::common::*;
use crate::errors::{GoError, GoResult};
use crate::handshake_messages::ServerHandshakeMsg;

pub fn round_up(a: usize, b: usize) -> usize {
    a + (b - a % b) % b
}

/// Returns (to_remove, good) where good is 255 if padding was valid, 0 else.
pub fn extract_padding(payload: &[u8]) -> (usize, u8) {
    if payload.is_empty() {
        return (0, 0);
    }
    let mut padding_len = payload[payload.len() - 1];
    let t = (payload.len() - 1).wrapping_sub(padding_len as usize);
    // if len(payload) >= (paddingLen - 1) then the MSB of t is zero
    let mut good = (((!(t as i32)) >> 31) & 0xff) as u8;

    let mut to_check = 256usize;
    if to_check > payload.len() {
        to_check = payload.len();
    }
    for i in 0..to_check {
        let t = (padding_len as usize).wrapping_sub(i);
        // if i <= paddingLen then the MSB of t is zero
        let mask = (((!(t as i32)) >> 31) & 0xff) as u8;
        let b = payload[payload.len() - 1 - i];
        good &= !(mask & padding_len ^ mask & b);
    }

    good &= good << 4;
    good &= good << 2;
    good &= good << 1;
    good = ((good as i8) >> 7) as u8;
    padding_len &= good;
    (padding_len as usize + 1, good)
}

pub struct HalfConn {
    err: Option<GoError>,
    pub version: u16,
    pub cipher: Option<Bulk>,
    pub mac: Option<Mac>,
    pub seq: [u8; 8],
    next_cipher: Option<Bulk>,
    next_mac: Option<Mac>,
    /// IV from keysFromMasterSecret for CBC modes without an explicit IV.
    pub fixed_cbc_iv: Vec<u8>,
}

impl HalfConn {
    pub fn new() -> Self {
        HalfConn {
            err: None,
            version: 0,
            cipher: None,
            mac: None,
            seq: [0; 8],
            next_cipher: None,
            next_mac: None,
            fixed_cbc_iv: Vec::new(),
        }
    }

    pub fn error(&self) -> Option<GoError> {
        self.err.clone()
    }

    pub fn set_error(&mut self, err: GoError) -> GoError {
        self.err = Some(err.clone());
        err
    }

    pub fn prepare_cipher_spec(&mut self, version: u16, cipher: Bulk, mac: Option<Mac>, fixed_cbc_iv: Vec<u8>) {
        self.version = version;
        self.next_cipher = Some(cipher);
        self.next_mac = mac;
        self.fixed_cbc_iv = fixed_cbc_iv;
    }

    pub fn change_cipher_spec(&mut self) -> GoResult<()> {
        let next = match self.next_cipher.take() {
            Some(c) => c,
            None => return Err(GoError::Alert(ALERT_INTERNAL_ERROR)),
        };
        self.cipher = Some(next);
        self.mac = self.next_mac.take();
        self.seq = [0; 8];
        Ok(())
    }

    pub fn inc_seq(&mut self) {
        for i in (0..8).rev() {
            self.seq[i] = self.seq[i].wrapping_add(1);
            if self.seq[i] != 0 {
                return;
            }
        }
        panic!("TLS: sequence number wraparound");
    }

    pub fn explicit_nonce_len(&self) -> usize {
        match &self.cipher {
            None => 0,
            Some(Bulk::Aead(a)) => a.explicit_nonce_len(),
            Some(Bulk::Cbc { .. }) => {
                // TLS 1.1 introduced a per-record explicit IV.
                if self.version >= VERSION_TLS11 {
                    self.cipher.as_ref().unwrap().block_size()
                } else {
                    0
                }
            }
            Some(Bulk::Rc4(_)) => 0,
        }
    }

    pub fn decrypt(&mut self, record: &[u8]) -> Result<(Vec<u8>, RecordType), Alert> {
        let typ = record[0];
        let header = record[..RECORD_HEADER_LEN].to_vec();
        let mut payload = record[RECORD_HEADER_LEN..].to_vec();

        let mut padding_len = 0usize;
        let mut plaintext: Vec<u8>;

        match self.cipher.take() {
            None => {
                self.cipher = None;
                plaintext = payload;
            }
            Some(mut bulk) => {
                match &mut bulk {
                    Bulk::Rc4(rc4) => {
                        rc4.apply_keystream(&mut payload);
                        plaintext = payload;
                    }
                    Bulk::Aead(aead) => {
                        let explicit_nonce_len = aead.explicit_nonce_len();
                        if payload.len() < explicit_nonce_len {
                            self.cipher = Some(bulk);
                            return Err(ALERT_BAD_RECORD_MAC);
                        }
                        let mut nonce: Vec<u8> = payload[..explicit_nonce_len].to_vec();
                        if nonce.is_empty() {
                            nonce = self.seq.to_vec();
                        }
                        let ciphertext = payload[explicit_nonce_len..].to_vec();

                        let n = ciphertext.len() - 16;
                        let mut additional_data = [0u8; 13];
                        additional_data[..8].copy_from_slice(&self.seq);
                        additional_data[8..11].copy_from_slice(&header[..3]);
                        additional_data[11] = (n >> 8) as u8;
                        additional_data[12] = n as u8;

                        match aead.open(&nonce, &ciphertext, &additional_data) {
                            Some(p) => plaintext = p,
                            None => {
                                self.cipher = Some(bulk);
                                return Err(ALERT_BAD_RECORD_MAC);
                            }
                        }
                    }
                    Bulk::Cbc { .. } => {
                        let block_size = bulk.block_size();
                        let explicit_nonce_len = match &bulk {
                            Bulk::Cbc { .. } => {
                                if self.version >= VERSION_TLS11 {
                                    bulk.block_size()
                                } else {
                                    0
                                }
                            }
                            _ => 0,
                        };
                        let mac_size = self.mac.as_ref().map(|m| m.size()).unwrap_or(0);
                        let min_payload = explicit_nonce_len + round_up(mac_size + 1, block_size);
                        if payload.len() % block_size != 0 || payload.len() < min_payload {
                            self.cipher = Some(bulk);
                            return Err(ALERT_BAD_RECORD_MAC);
                        }
                        if explicit_nonce_len > 0 {
                            let iv = payload[..explicit_nonce_len].to_vec();
                            payload.drain(..explicit_nonce_len);
                            bulk.cbc_decrypt(&iv, &mut payload);
                        } else {
                            let iv = self.fixed_cbc_iv.clone();
                            bulk.cbc_decrypt(&iv, &mut payload);
                        }
                        let (to_remove, _good) = extract_padding(&payload);
                        padding_len = to_remove;
                        plaintext = payload;
                    }
                }
                self.cipher = Some(bulk);
            }
        }

        if let Some(mac) = &self.mac {
            let mac_size = mac.size();
            if plaintext.len() < mac_size {
                return Err(ALERT_BAD_RECORD_MAC);
            }
            let mut n = plaintext.len() - mac_size - padding_len;
            if (n as i64) < 0 {
                n = 0;
            }
            let remote_mac = &plaintext[n..n + mac_size];
            let local_mac = mac.mac(&self.seq, &header, &plaintext[..n], &plaintext[n + mac_size..]);
            if local_mac[..] != remote_mac[..] {
                return Err(ALERT_BAD_RECORD_MAC);
            }
            plaintext = plaintext[..n].to_vec();
        }

        self.inc_seq();
        Ok((plaintext, typ))
    }
}

pub struct Conn {
    pub conn: TcpStream,
    /// c.config — carried from tls.Dial for the renegotiation handshake.
    pub config: crate::common::Config,
    pub vers: u16,
    pub have_vers: bool,
    pub handshakes: usize,
    pub cipher_suite: u16,
    pub ocsp_response: Vec<u8>,
    pub peer_certificates: Vec<crate::common::CertificateDer>,
    pub secure_renegotiation: bool,
    pub client_finished: [u8; 12],
    pub server_finished: [u8; 12],
    pub client_protocol: String,
    pub client_protocol_fallback: bool,

    pub input: HalfConn,
    pub output: HalfConn,
    raw_input: Vec<u8>,
    hand: Vec<u8>,
    out_buf: Vec<u8>,
    pub buffering: bool,
    send_buf: Vec<u8>,
    retry_count: usize,
    handshake_status: bool,
    /// the original local/remote address strings for net.OpError formatting.
    pub local_addr: String,
    pub remote_addr: String,
    pending_app_data: Vec<u8>,
}

impl Conn {
    pub fn new(conn: TcpStream) -> Self {
        Conn::new_with_config(conn, crate::common::Config::default())
    }

    pub fn new_with_config(conn: TcpStream, config: crate::common::Config) -> Self {
        let local = conn
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        let remote = conn
            .peer_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| "unknown".to_string());
        Conn {
            conn,
            config,
            vers: 0,
            have_vers: false,
            handshakes: 0,
            cipher_suite: 0,
            ocsp_response: Vec::new(),
            peer_certificates: Vec::new(),
            secure_renegotiation: false,
            client_finished: [0; 12],
            server_finished: [0; 12],
            client_protocol: String::new(),
            client_protocol_fallback: true,
            input: HalfConn::new(),
            output: HalfConn::new(),
            raw_input: Vec::new(),
            hand: Vec::new(),
            out_buf: Vec::new(),
            buffering: false,
            send_buf: Vec::new(),
            retry_count: 0,
            handshake_status: false,
            local_addr: local,
            remote_addr: remote,
            pending_app_data: Vec::new(),
        }
    }

    pub fn handshake_complete(&self) -> bool {
        self.handshake_status
    }

    pub fn set_handshake_complete(&mut self) {
        self.handshake_status = true;
    }

    pub fn clear_handshake_complete(&mut self) {
        self.handshake_status = false;
    }

    fn read_from_until(&mut self, n: usize) -> GoResult<()> {
        if self.raw_input.len() >= n {
            return Ok(());
        }
        let mut needs = n - self.raw_input.len();
        let mut buf = [0u8; 4096];
        while needs > 0 {
            match self.conn.read(&mut buf) {
                Ok(0) => {
                    if self.raw_input.is_empty() {
                        return Err(GoError::Eof);
                    }
                    return Err(GoError::UnexpectedEof);
                }
                Ok(got) => {
                    let take = got.min(needs);
                    self.raw_input.extend_from_slice(&buf[..got]);
                    needs -= take;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(self.net_error(e)),
            }
        }
        Ok(())
    }

    /// the original *net.OpError rendering for socket errors during the handshake.
    fn net_error(&self, e: std::io::Error) -> GoError {
        match e.kind() {
            std::io::ErrorKind::ConnectionReset => GoError::Msg(format!(
                "read tcp {}->{}: read: connection reset by peer",
                self.local_addr, self.remote_addr
            )),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                GoError::Msg("read tcp: i/o timeout".to_string())
            }
            _ => GoError::Msg(format!(
                "read tcp {}->{}: {}",
                self.local_addr,
                self.remote_addr,
                e
            )),
        }
    }

    pub fn send_alert_locked(&mut self, err: Alert) -> GoError {
        let level = match err {
            ALERT_NO_RENEGOTIATION | ALERT_CLOSE_NOTIFY => ALERT_LEVEL_WARNING,
            _ => ALERT_LEVEL_ERROR,
        };
        let body = [level, err];
        let _ = self.write_record_locked(RECORD_TYPE_ALERT, &body);
        GoError::LocalAlert(err)
    }

    pub fn send_alert(&mut self, err: Alert) -> GoError {
        self.send_alert_locked(err)
    }

    fn write(&mut self, data: &[u8]) -> GoResult<usize> {
        if self.buffering {
            self.send_buf.extend_from_slice(data);
            return Ok(data.len());
        }
        match self.conn.write_all(data) {
            Ok(()) => Ok(data.len()),
            Err(e) => Err(self.net_error(e)),
        }
    }

    pub fn flush(&mut self) -> GoResult<usize> {
        if self.send_buf.is_empty() {
            return Ok(0);
        }
        let buf = std::mem::take(&mut self.send_buf);
        match self.conn.write_all(&buf) {
            Ok(()) => {
                self.buffering = false;
                Ok(buf.len())
            }
            Err(e) => Err(self.net_error(e)),
        }
    }

    // never written by this client, so the adaptive sizing never engages.
    fn max_payload_size_for_write(&self, typ: RecordType) -> usize {
        if typ != RECORD_TYPE_APPLICATION_DATA {
            return MAX_PLAINTEXT;
        }
        MAX_PLAINTEXT
    }

    pub fn write_record(&mut self, typ: RecordType, data: &[u8]) -> GoResult<usize> {
        self.write_record_locked(typ, data)
    }

    pub fn write_record_locked(&mut self, typ: RecordType, mut data: &[u8]) -> GoResult<usize> {
        let mut n = 0;
        while !data.is_empty() {
            let m = data.len().min(self.max_payload_size_for_write(typ));

            self.out_buf.clear();
            self.out_buf.push(typ);
            let mut vers = self.vers;
            if vers == 0 {
                // Some TLS servers fail if the record version is greater than
                // TLS 1.0 for the initial ClientHello.
                vers = VERSION_TLS10;
            }
            self.out_buf.extend_from_slice(&vers.to_be_bytes());
            self.out_buf.extend_from_slice(&(m as u16).to_be_bytes());

            self.encrypt_into(typ, m, &data[..m])?;
            let out = std::mem::take(&mut self.out_buf);
            self.write(&out)?;
            n += m;
            data = &data[m..];
        }

        if typ == RECORD_TYPE_CHANGE_CIPHER_SPEC {
            if let Err(e) = self.output.change_cipher_spec() {
                let alert = e.as_alert().unwrap_or(ALERT_INTERNAL_ERROR);
                return Err(self.send_alert_locked(alert));
            }
        }
        Ok(n)
    }

    // appends explicit nonce / MAC / ciphertext in the original exact layout.
    fn encrypt_into(&mut self, typ: RecordType, payload_len: usize, payload: &[u8]) -> GoResult<()> {
        let mut record = std::mem::take(&mut self.out_buf);
        if self.output.cipher.is_none() {
            record.extend_from_slice(payload);
            self.out_buf = record;
            return Ok(());
        }

        let enl = self.output.explicit_nonce_len();
        let mut explicit_nonce: Vec<u8> = Vec::new();
        if enl > 0 {
            let is_cbc = self.output.cipher.as_ref().map(|c| c.is_cbc()).unwrap_or(false);
            if !is_cbc && enl < 16 {
                // The AES-GCM construction uses the sequence number as the
                // explicit nonce (see the original comment).
                explicit_nonce = self.output.seq.to_vec();
            } else {
                // 3DES-CBC nonces must be unpredictable (RFC 5246, App. F.3).
                use rand::RngCore;
                let mut nb = vec![0u8; enl];
                rand::rngs::OsRng.fill_bytes(&mut nb);
                explicit_nonce = nb;
            }
            record.extend_from_slice(&explicit_nonce);
        }

        let mac_bytes: Vec<u8> = match &self.output.mac {
            Some(mac) => mac.mac(&self.output.seq, &record[..RECORD_HEADER_LEN], payload, &[]),
            None => Vec::new(),
        };

        let mut cipher = self.output.cipher.take().unwrap();
        match &mut cipher {
            Bulk::Rc4(rc4) => {
                // Two XORKeyStream calls on one keystream == one call over the
                // concatenation.
                let mut all = Vec::with_capacity(payload.len() + mac_bytes.len());
                all.extend_from_slice(payload);
                all.extend_from_slice(&mac_bytes);
                rc4.apply_keystream(&mut all);
                record.extend_from_slice(&all);
            }
            Bulk::Aead(aead) => {
                let mut nonce = explicit_nonce.clone();
                if nonce.is_empty() {
                    nonce = self.output.seq.to_vec();
                }
                let mut additional_data = [0u8; 13];
                additional_data[..8].copy_from_slice(&self.output.seq);
                // the original AAD header still carries the PLAINTEXT length here (the
                // wire length is updated only after Seal).
                let mut aad_header = [0u8; 5];
                aad_header[0] = typ;
                aad_header[1..3].copy_from_slice(&record[1..3]);
                aad_header[3] = (payload_len >> 8) as u8;
                aad_header[4] = payload_len as u8;
                additional_data[8..].copy_from_slice(&aad_header);
                let sealed = aead.seal(&nonce, payload, &additional_data);
                record.extend_from_slice(&sealed);
            }
            Bulk::Cbc { .. } => {
                let block_size = cipher.block_size();
                let plaintext_len = payload.len() + mac_bytes.len();
                let padding_len = block_size - plaintext_len % block_size;
                let mut dst = Vec::with_capacity(plaintext_len + padding_len);
                dst.extend_from_slice(payload);
                dst.extend_from_slice(&mac_bytes);
                dst.resize(plaintext_len + padding_len, (padding_len - 1) as u8);
                if !explicit_nonce.is_empty() {
                    let iv = explicit_nonce.clone();
                    cipher.cbc_encrypt(&iv, &mut dst);
                } else {
                    let iv = self.output.fixed_cbc_iv.clone();
                    cipher.cbc_encrypt(&iv, &mut dst);
                }
                record.extend_from_slice(&dst);
            }
        }
        self.output.cipher = Some(cipher);

        // Update length to include nonce, MAC and any block padding needed.
        let n = record.len() - RECORD_HEADER_LEN;
        record[3] = (n >> 8) as u8;
        record[4] = n as u8;
        self.output.inc_seq();
        self.out_buf = record;
        Ok(())
    }

    pub fn read_record_or_ccs(&mut self, expect_change_cipher_spec: bool) -> GoResult<()> {
        if let Some(err) = self.input.error() {
            return Err(err);
        }
        let handshake_complete = self.handshake_complete();

        self.read_from_until(RECORD_HEADER_LEN)?;
        let hdr = self.raw_input[..RECORD_HEADER_LEN].to_vec();
        let typ = hdr[0];

        if !handshake_complete && typ == 0x80 {
            self.send_alert(ALERT_PROTOCOL_VERSION);
            return Err(self.input.set_error(GoError::msg(
                "tls: unsupported SSLv2 handshake received",
            )));
        }

        let vers = ((hdr[1] as u16) << 8) | hdr[2] as u16;
        let n = ((hdr[3] as usize) << 8) | hdr[4] as usize;
        if self.have_vers && vers != self.vers {
            self.send_alert(ALERT_PROTOCOL_VERSION);
            return Err(self.input.set_error(GoError::msg(format!(
                "tls: received record with version {:x} when expecting version {:x}",
                vers, self.vers
            ))));
        }
        if !self.have_vers
            && ((typ != RECORD_TYPE_ALERT && typ != RECORD_TYPE_HANDSHAKE) || vers >= 0x1000)
        {
            return Err(self.input.set_error(GoError::msg(
                "tls: first record does not look like a TLS handshake",
            )));
        }
        self.read_from_until(RECORD_HEADER_LEN + n)?;

        let record: Vec<u8> = self.raw_input.drain(..RECORD_HEADER_LEN + n).collect();
        let (data, typ) = match self.input.decrypt(&record) {
            Ok(v) => v,
            Err(alert) => {
                let e = self.send_alert(alert);
                return Err(self.input.set_error(e));
            }
        };
        if data.len() > MAX_PLAINTEXT {
            let e = self.send_alert(ALERT_RECORD_OVERFLOW);
            return Err(self.input.set_error(e));
        }

        if self.input.cipher.is_none() && typ == RECORD_TYPE_APPLICATION_DATA {
            let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
            return Err(self.input.set_error(e));
        }

        if typ != RECORD_TYPE_ALERT
            && typ != RECORD_TYPE_CHANGE_CIPHER_SPEC
            && !data.is_empty()
        {
            self.retry_count = 0;
        }

        match typ {
            RECORD_TYPE_ALERT => {
                if data.len() != 2 {
                    let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                    return Err(self.input.set_error(e));
                }
                if data[1] == ALERT_CLOSE_NOTIFY {
                    return Err(self.input.set_error(GoError::Eof));
                }
                match data[0] {
                    ALERT_LEVEL_WARNING => {
                        return self.retry_read_record(expect_change_cipher_spec);
                    }
                    ALERT_LEVEL_ERROR => {
                        return Err(self.input.set_error(GoError::RemoteAlert(data[1])));
                    }
                    _ => {
                        let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                        return Err(self.input.set_error(e));
                    }
                }
            }
            RECORD_TYPE_CHANGE_CIPHER_SPEC => {
                if data.len() != 1 || data[0] != 1 {
                    let e = self.send_alert(ALERT_DECODE_ERROR);
                    return Err(self.input.set_error(e));
                }
                // Handshake messages are not allowed to fragment across the CCS.
                if !self.hand.is_empty() {
                    let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                    return Err(self.input.set_error(e));
                }
                if !expect_change_cipher_spec {
                    let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                    return Err(self.input.set_error(e));
                }
                if let Err(e) = self.input.change_cipher_spec() {
                    let alert = e.as_alert().unwrap_or(ALERT_INTERNAL_ERROR);
                    let e = self.send_alert(alert);
                    return Err(self.input.set_error(e));
                }
            }
            RECORD_TYPE_APPLICATION_DATA => {
                if !handshake_complete || expect_change_cipher_spec {
                    let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                    return Err(self.input.set_error(e));
                }
                if data.is_empty() {
                    return self.retry_read_record(expect_change_cipher_spec);
                }
                self.pending_app_data = data;
            }
            RECORD_TYPE_HANDSHAKE => {
                if data.is_empty() || expect_change_cipher_spec {
                    let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                    return Err(self.input.set_error(e));
                }
                self.hand.extend_from_slice(&data);
            }
            _ => {
                let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                return Err(self.input.set_error(e));
            }
        }

        Ok(())
    }

    fn retry_read_record(&mut self, expect_change_cipher_spec: bool) -> GoResult<()> {
        self.retry_count += 1;
        if self.retry_count > MAX_USELESS_RECORDS {
            self.send_alert(ALERT_UNEXPECTED_MESSAGE);
            return Err(self
                .input
                .set_error(GoError::msg("tls: too many ignored records")));
        }
        self.read_record_or_ccs(expect_change_cipher_spec)
    }

    pub fn read_record(&mut self) -> GoResult<()> {
        self.read_record_or_ccs(false)
    }

    pub fn read_change_cipher_spec(&mut self) -> GoResult<()> {
        self.read_record_or_ccs(true)
    }

    pub fn read_handshake(&mut self) -> GoResult<ServerHandshakeMsg> {
        while self.hand.len() < 4 {
            self.read_record()?;
        }
        let head = self.hand[..4].to_vec();
        let n = ((head[1] as usize) << 16) | ((head[2] as usize) << 8) | head[3] as usize;
        if n > MAX_HANDSHAKE {
            self.send_alert_locked(ALERT_INTERNAL_ERROR);
            return Err(self.input.set_error(GoError::msg(format!(
                "tls: handshake message of length {} bytes exceeds maximum of {} bytes",
                n, MAX_HANDSHAKE
            ))));
        }
        while self.hand.len() < 4 + n {
            self.read_record()?;
        }
        let data: Vec<u8> = self.hand.drain(..4 + n).collect();

        let vers = self.vers;
        let build = |m: ServerHandshakeMsg| m;
        match data[0] {
            TYPE_HELLO_REQUEST => {
                let mut m = crate::handshake_messages::HelloRequestMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::HelloRequest(m)))
            }
            TYPE_CLIENT_HELLO => {
                let mut m = crate::handshake_messages::ClientHelloMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::ClientHello(m)))
            }
            TYPE_SERVER_HELLO => {
                let mut m = crate::handshake_messages::ServerHelloMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::ServerHello(m)))
            }
            TYPE_NEW_SESSION_TICKET => {
                let mut m = crate::handshake_messages::NewSessionTicketMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::NewSessionTicket(m)))
            }
            TYPE_CERTIFICATE => {
                let mut m = crate::handshake_messages::CertificateMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::Certificate(m)))
            }
            TYPE_CERTIFICATE_REQUEST => {
                let mut m = crate::handshake_messages::CertificateRequestMsg::default();
                m.has_signature_algorithm = vers >= VERSION_TLS12;
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::CertificateRequest(m)))
            }
            TYPE_CERTIFICATE_STATUS => {
                let mut m = crate::handshake_messages::CertificateStatusMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::CertificateStatus(m)))
            }
            TYPE_SERVER_KEY_EXCHANGE => {
                let mut m = crate::handshake_messages::ServerKeyExchangeMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::ServerKeyExchange(m)))
            }
            TYPE_SERVER_HELLO_DONE => {
                let mut m = crate::handshake_messages::ServerHelloDoneMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::ServerHelloDone(m)))
            }
            TYPE_CLIENT_KEY_EXCHANGE => {
                let mut m = crate::handshake_messages::ClientKeyExchangeMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::ClientKeyExchange(m)))
            }
            TYPE_CERTIFICATE_VERIFY => {
                let mut m = crate::handshake_messages::CertificateVerifyMsg::default();
                m.has_signature_algorithm = vers >= VERSION_TLS12;
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::CertificateVerify(m)))
            }
            TYPE_FINISHED => {
                let mut m = crate::handshake_messages::FinishedMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::Finished(m)))
            }
            TYPE_ENCRYPTED_EXTENSIONS => {
                let mut m = crate::handshake_messages::EncryptedExtensionsMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::EncryptedExtensions(m)))
            }
            TYPE_END_OF_EARLY_DATA => {
                let mut m = crate::handshake_messages::EndOfEarlyDataMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::EndOfEarlyData(m)))
            }
            TYPE_KEY_UPDATE => {
                let mut m = crate::handshake_messages::KeyUpdateMsg::default();
                if !m.unmarshal(&data) {
                    return Err(self.unmarshal_alert());
                }
                Ok(build(ServerHandshakeMsg::KeyUpdate(m)))
            }
            _ => {
                let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
                Err(self.input.set_error(e))
            }
        }
    }

    fn unmarshal_alert(&mut self) -> GoError {
        let e = self.send_alert(ALERT_UNEXPECTED_MESSAGE);
        self.input.set_error(e)
    }
}
