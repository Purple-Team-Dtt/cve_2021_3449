#!/usr/bin/env python3
"""Scripted TLS 1.2 server for characterization/differential tests.

Implements enough server-side TLS 1.2 (RSA key exchange,
TLS_RSA_WITH_AES_128_GCM_SHA256) to complete a handshake with the PoC
client and then respond to its renegotiation attempt with a chosen
behavior class, so client verdicts can be captured as golden files.

Modes:
  alert      complete handshake #1, then answer the renegotiation
             ClientHello with an encrypted fatal handshake_failure alert
             (models a "not vulnerable" server)
  close      complete handshake #1, then close the TCP connection
  hang       complete handshake #1, then never answer (30s)
  tls13      TLS 1.3-only server (Python ssl handles it organically)
  plaintext  plain TCP server that immediately sends garbage bytes
             (not a TLS record)

Usage: scripted_tls_server.py <mode> <port>
Prints one line per stage to stdout; exits 0.
"""
import hashlib
import hmac
import socket
import ssl
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    load_pem_private_key,
)
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding

CERT = '/tmp/cert.pem'
KEY = '/tmp/key.pem'

CIPHER_RSA_AES128GCM = b'\x00\x9c'


def prf_sha256(secret, label, seed, length):
    out = b''
    a = label + seed
    while len(out) < length:
        a = hmac.new(secret, a, hashlib.sha256).digest()
        out += hmac.new(secret, a + label + seed, hashlib.sha256).digest()
    return out[:length]


def x25519(priv_scalar, peer_pub):
    # RFC 7748 Montgomery ladder (scalar and pub are raw 32-byte LE)
    p = (1 << 255) - 19
    a24 = 121665
    k = bytearray(priv_scalar)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, 'little')
    u = int.from_bytes(peer_pub, 'little') & ((1 << 255) - 1)
    u %= p
    x2, z2 = 1, 0
    x3, z3 = u, 1
    swap = 0
    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt
        a = (x2 + z2) % p
        aa = a * a % p
        b = (x2 - z2) % p
        bb = b * b % p
        e = (aa - bb) % p
        c = (x3 + z3) % p
        d = (x3 - z3) % p
        da = d * a % p
        cb = c * b % p
        x3 = (da + cb) ** 2 % p
        z3 = u * ((da - cb) ** 2 % p) % p
        x2 = aa * bb % p
        z2 = e * (aa + a24 * e) % p
    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, 'little')


def recv_record(rfile):
    hdr = rfile.read(5)
    if len(hdr) < 5:
        return None, None
    ctype = hdr[0]
    length = int.from_bytes(hdr[3:5], 'big')
    return ctype, rfile.read(length)


def send_record(wfile, ctype, body):
    wfile.write(bytes([ctype]) + b'\x03\x03' + len(body).to_bytes(2, 'big'))
    wfile.write(body)
    wfile.flush()


def load_cert_der():
    with open(CERT, 'rb') as f:
        pem = f.read()
    return x509.load_pem_x509_certificate(pem).public_bytes(Encoding.DER)


class Server:
    def __init__(self, port):
        self.s = socket.socket()
        self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.s.bind(('127.0.0.1', port))
        self.s.listen(1)
        print('READY', flush=True)
        # accept until we get a live client (stale sockets from earlier
        # crashed runs can sit in the queue and EOF immediately)
        while True:
            self.conn, _ = self.s.accept()
            self.conn.settimeout(5)
            try:
                probe = self.conn.recv(1, socket.MSG_PEEK)
            except socket.timeout:
                probe = b'x'  # slow client, keep it
            self.conn.settimeout(None)
            if probe:
                break
            self.conn.close()
        self.rfile = self.conn.makefile('rb')
        self.wfile = self.conn.makefile('wb')
        self.server_random = bytes(range(32))
        self.session_id = b'\x11' * 32
        self.cert_der = load_cert_der()
        self.client_hello_raw = b''
        self.client_random = b'\x00' * 32
        self.master = b''
        self.server_write_key = b''
        self.server_fixed_iv = b''
        self.server_seq = 0

    def handshake1(self):
        ctype, ch = recv_record(self.rfile)
        assert ctype == 22 and ch[0] == 1, f'expected ClientHello, got {ctype}/{ch[:1] if ch else ch}'
        self.client_hello_raw = b'\x01' + len(ch[4:]).to_bytes(3, 'big') + ch[4:]
        self.client_random = ch[6:38]

        sh = (b'\x03\x03' + self.server_random
              + len(self.session_id).to_bytes(1, 'big') + self.session_id
              + CIPHER_RSA_AES128GCM + b'\x00'  # compression: null
              + b'\x00\x00')                    # extensions length 0
        sh_msg = b'\x02' + len(sh).to_bytes(3, 'big') + sh
        cert_body = (len(self.cert_der).to_bytes(3, 'big')
                     + self.cert_der)
        cert_msg = (b'\x0b' + (len(cert_body) + 3).to_bytes(3, 'big')
                    + len(cert_body).to_bytes(3, 'big') + cert_body)
        shd_msg = b'\x0e\x00\x00\x00'
        send_record(self.wfile, 22, sh_msg + cert_msg + shd_msg)

        ctype, cke = recv_record(self.rfile)
        assert ctype == 22 and cke[0] == 16, f'expected ClientKeyExchange, got {ctype}/{cke[:1] if cke else cke}'
        enc_pms_len = int.from_bytes(cke[4:6], 'big')
        enc_pms = cke[6:6 + enc_pms_len]

        ctype, ccs = recv_record(self.rfile)
        assert ctype == 20, f'expected CCS, got {ctype}'

        with open(KEY, 'rb') as f:
            rsa_key = load_pem_private_key(f.read(), password=None)
        pms = rsa_key.decrypt(enc_pms, padding.PKCS1v15())
        assert len(pms) == 48

        self.master = prf_sha256(pms, b'master secret',
                                 self.client_random + self.server_random, 48)
        key_block = prf_sha256(self.master, b'key expansion',
                               self.server_random + self.client_random, 40)
        client_write_key = key_block[0:16]
        self.server_write_key = key_block[16:32]
        client_fixed_iv = key_block[32:36]
        self.server_fixed_iv = key_block[36:40]
        self.client_write_key = client_write_key
        self.client_fixed_iv = client_fixed_iv

        ctype, fin_rec = recv_record(self.rfile)
        assert ctype == 22, f'expected encrypted Finished, got {ctype}'
        # Go's prefixNonceAEAD: wire = 8-byte explicit nonce + ct,
        # GCM nonce = fixed_iv(4) || explicit(8).
        # Go's AAD record-length field is the PLAINTEXT length (set before
        # nonce/tag are appended), not the wire length.
        explicit, ct = fin_rec[:8], fin_rec[8:]
        plain_len = len(ct) - 16
        aad = b'\x00' * 8 + b'\x16\x03\x03' + plain_len.to_bytes(2, 'big')
        plain = AESGCM(client_write_key).decrypt(client_fixed_iv + explicit,
                                                 ct, aad)
        assert plain[0] == 20, 'expected Finished message'

        transcript = (self.client_hello_raw + sh_msg + cert_msg + shd_msg
                      + cke + plain)
        th = hashlib.sha256(transcript).digest()
        verify = prf_sha256(self.master, b'server finished', th, 12)
        send_record(self.wfile, 20, b'\x01')  # ChangeCipherSpec
        self.send_encrypted(22, b'\x14\x00\x00\x0c' + verify)
        print('handshake1 complete', flush=True)

    def handshake1_xc(self):
        """TLS 1.2 handshake with ECDHE-X25519 + ChaCha20-Poly1305
        (suite 0xcca8), RSA-PKCS1v15-SHA256 SKE signature."""
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import padding as apadding
        import struct

        ctype, ch = recv_record(self.rfile)
        assert ctype == 22 and ch[0] == 1, f'expected ClientHello, got {ctype}/{ch[:1] if ch else ch}'
        self.client_hello_raw = b'\x01' + len(ch[4:]).to_bytes(3, 'big') + ch[4:]
        self.client_random = ch[6:38]

        sh = (b'\x03\x03' + self.server_random
              + len(self.session_id).to_bytes(1, 'big') + self.session_id
              + b'\xcc\xa8' + b'\x00'
              + b'\x00\x00')
        sh_msg = b'\x02' + len(sh).to_bytes(3, 'big') + sh
        cert_body = (len(self.cert_der).to_bytes(3, 'big') + self.cert_der)
        cert_msg = (b'\x0b' + (len(cert_body) + 3).to_bytes(3, 'big')
                    + len(cert_body).to_bytes(3, 'big') + cert_body)

        # SKE: curve x25519(0x001d) + pub(32) + sigalg(0x0401) + RSA sig
        server_priv = list(range(1, 33))
        server_pub = x25519(bytes(server_priv), bytes([9] + [0] * 31))
        ske_params = (b'\x03' + b'\x00\x1d' + bytes([32]) + server_pub)
        sigalg = b'\x04\x01'
        with open(KEY, 'rb') as f:
            rsa_key = load_pem_private_key(f.read(), password=None)
        sig = rsa_key.sign(self.client_random + self.server_random + ske_params,
                           apadding.PKCS1v15(), hashes.SHA256())
        ske_body = ske_params + sigalg + struct.pack('>H', len(sig)) + sig
        ske_msg = b'\x0c' + len(ske_body).to_bytes(3, 'big') + ske_body
        shd_msg = b'\x0e\x00\x00\x00'
        send_record(self.wfile, 22, sh_msg + cert_msg + ske_msg + shd_msg)

        # CKE: 1-byte length + client pub (32)
        ctype, cke = recv_record(self.rfile)
        assert ctype == 22 and cke[0] == 16, f'expected CKE, got {ctype}/{cke[:1] if cke else cke}'
        client_pub = cke[5:37]
        pms = x25519(bytes(server_priv), client_pub)

        ctype, ccs = recv_record(self.rfile)
        assert ctype == 20, f'expected CCS, got {ctype}'

        master = prf_sha256(pms, b'master secret',
                            self.client_random + self.server_random, 48)
        key_block = prf_sha256(master, b'key expansion',
                               self.server_random + self.client_random, 88)
        client_write_key = key_block[0:32]
        server_write_key = key_block[32:64]
        client_iv = key_block[64:76]
        server_iv = key_block[76:88]

        # client Finished: seq 0, nonce = clientIV with [4..12] ^= seq
        ctype, fin_rec = recv_record(self.rfile)
        assert ctype == 22, f'expected encrypted Finished, got {ctype}'
        import os
        seq0 = (0).to_bytes(8, 'big')
        nonce0 = bytes(client_iv[0:4]) + bytes(a ^ b for a, b in zip(client_iv[4:12], seq0))
        # AAD record-length field = PLAINTEXT length (the Go quirk)
        aad0 = seq0 + b'\x16\x03\x03' + (len(fin_rec) - 16).to_bytes(2, 'big')
        try:
            plain = ChaCha20Poly1305(client_write_key).decrypt(nonce0, fin_rec, aad0)
        except Exception:
            print(f'xc decrypt failed: fin_rec len {len(fin_rec)} hex {fin_rec.hex()}')
            print(f'  nonce0 {nonce0.hex()} aad0 {aad0.hex()}')
            print(f'  cwkey {client_write_key.hex()} civ {client_iv.hex()}')
            print(f'  master {master.hex()}')
            raise
        assert plain[0] == 20, 'expected Finished'

        transcript = (self.client_hello_raw + sh_msg + cert_msg + ske_msg
                      + shd_msg + cke + plain)
        th = hashlib.sha256(transcript).digest()
        verify = prf_sha256(master, b'server finished', th, 12)
        print(f'xc server verify: {verify.hex()} (transcript len {len(transcript)})', flush=True)
        send_record(self.wfile, 20, b'\x01')  # ChangeCipherSpec
        self._send_chacha(server_write_key, server_iv, 0, 22,
                          b'\x14\x00\x00\x0c' + verify)
        # server seq advances to 1 for the next (alert) record
        self._xc_key = server_write_key
        self._xc_iv = server_iv
        self.server_seq_xc = 1
        self.send_encrypted = lambda ctype_, msg_: self._send_chacha(
            self._xc_key, self._xc_iv, self.server_seq_xc, ctype_, msg_)
        print('handshake1_xc complete', flush=True)

    def _send_chacha(self, key, iv, seq, ctype, msg):
        from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
        seqb = seq.to_bytes(8, 'big')
        import os
        if os.environ.get('TLS_DEBUG'):
            print(f'xc send: key {key.hex()} nonce {bytes(iv[0:4]).hex() + bytes(a ^ b for a, b in zip(iv[4:12], seqb)).hex()} aad {seqb.hex()}{bytes([ctype]).hex()}0303{len(msg).to_bytes(2, "big").hex()} msg {msg.hex()}', flush=True)
        nonce = bytes(iv[0:4]) + bytes(a ^ b for a, b in zip(iv[4:12], seqb))
        # AAD record-length field = PLAINTEXT length (the Go quirk)
        aad = seqb + bytes([ctype]) + b'\x03\x03' + len(msg).to_bytes(2, 'big')
        ct = ChaCha20Poly1305(key).encrypt(nonce, msg, aad)
        if os.environ.get('TLS_DEBUG'):
            print(f'xc ct: {ct.hex()}', flush=True)
        send_record(self.wfile, ctype, ct)

    def send_encrypted(self, ctype, msg):
        seq = self.server_seq.to_bytes(8, 'big')
        self.server_seq += 1
        nonce = self.server_fixed_iv + seq
        # AAD length = plaintext length (Go quirk); wire length includes
        # explicit nonce + tag
        aad = seq + bytes([ctype]) + b'\x03\x03' + len(msg).to_bytes(2, 'big')
        ct = AESGCM(self.server_write_key).encrypt(nonce, msg, aad)
        send_record(self.wfile, ctype, seq + ct)

    def run(self, mode, x25519_mode=False):
        if x25519_mode:
            self.handshake1_xc()
            # alert phase: verify the trigger hello (seq 1) and answer
            # with a fatal handshake_failure (seq 1)
            ctype, body = recv_record(self.rfile)
            assert ctype == 22, f'expected encrypted record, got {ctype}'
            self.send_encrypted(21, b'\x02\x28')
            time.sleep(0.5)
            self.conn.close()
            print('fatal alert sent', flush=True)
            return
        self.handshake1()
        if mode == 'close':
            self.conn.close()
            print('closed', flush=True)
            return
        if mode == 'hang':
            time.sleep(30)
            self.conn.close()
            return
        if mode == 'alert':
            ctype, body = recv_record(self.rfile)
            assert ctype == 22, f'expected encrypted record, got {ctype}'
            if not self.verify_trigger_hello(body):
                # the client did not send the CVE trigger: drop the connection
                # instead of answering (the golden diff will catch it)
                self.conn.close()
                print('malformed trigger hello; closed', flush=True)
                return
            self.send_encrypted(21, b'\x02\x28')  # fatal handshake_failure
            time.sleep(0.5)
            self.conn.close()
            print('fatal alert sent', flush=True)

    def verify_trigger_hello(self, body):
        """Decrypt the renegotiation ClientHello (client seq 1) and confirm
        it is the CVE-2021-3449 trigger: supported_signature_algorithms
        (ext 13) absent, supported_signature_algorithms_cert (ext 50)
        present, renegotiation_info (ext 0xff01) present."""
        explicit, ct = body[:8], body[8:]
        plain_len = len(ct) - 16
        seq = (1).to_bytes(8, 'big')
        aad = seq + b'\x16\x03\x03' + plain_len.to_bytes(2, 'big')
        try:
            plain = AESGCM(self.client_write_key).decrypt(
                self.client_fixed_iv + explicit, ct, aad)
        except Exception:
            print('trigger hello: decrypt failed', flush=True)
            return False
        if plain[0] != 1:
            print('trigger hello: not a ClientHello', flush=True)
            return False
        # walk the hello: type(1) len(3) vers(2) random(32) sidLen sid
        # ciphers ciphers comp comp extLen ext...
        i = 4 + 2 + 32
        sid_len = plain[i]
        i += 1 + sid_len
        cs_len = int.from_bytes(plain[i:i + 2], 'big')
        i += 2 + cs_len
        comp_len = plain[i]
        i += 1 + comp_len
        ext_len = int.from_bytes(plain[i:i + 2], 'big')
        i += 2
        end = i + ext_len
        sig_algs = sig_algs_cert = reneg = False
        while i + 4 <= end:
            ext_type = int.from_bytes(plain[i:i + 2], 'big')
            ext_len = int.from_bytes(plain[i + 2:i + 4], 'big')
            if ext_type == 13:
                sig_algs = True
            if ext_type == 50:
                sig_algs_cert = True
            if ext_type == 0xff01:
                reneg = True
            i += 4 + ext_len
        ok = (not sig_algs) and sig_algs_cert and reneg
        if not ok:
            print(f'trigger hello check: sig_algs={sig_algs} '
                  f'sig_algs_cert={sig_algs_cert} reneg={reneg}', flush=True)
        return ok


def main():
    mode, port = sys.argv[1], int(sys.argv[2])
    if mode == 'plaintext':
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', port))
        s.listen(1)
        print('READY', flush=True)
        conn, _ = s.accept()
        conn.sendall(b'\x16\x03\x03\xff\xff' + b'garbage' * 20)
        time.sleep(0.5)
        conn.close()
        print('plaintext garbage sent', flush=True)
        return
    if mode == 'tls13':
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(CERT, KEY)
        ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
        s = socket.socket()
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(('127.0.0.1', port))
        s.listen(1)
        print('READY', flush=True)
        conn, _ = s.accept()
        try:
            tls = ctx.wrap_socket(conn, server_side=True)
            tls.recv(10)
        except ssl.SSLError as e:
            print(f'tls13 server ssl error: {e}', flush=True)
        time.sleep(0.5)
        print('tls13 mode done', flush=True)
        return
    if mode == 'alert-xc':
        Server(port).run('alert', x25519_mode=True)
        return
    Server(port).run(mode)


if __name__ == '__main__':
    main()
