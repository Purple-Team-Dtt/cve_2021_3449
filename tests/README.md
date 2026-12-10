# Test assets

Language-neutral characterization/differential tests for the tool
(`rust/target/debug/riptl`).

## Golden suite

```sh
# record goldens (only when behavior intentionally changes):
bash tests/run_baseline.sh <binary> --record
# verify:
bash tests/run_baseline.sh <binary>
```

14 cases: flag-parse errors, dial errors, DNS failure, connection refused,
non-TLS garbage, TLS 1.3-only server, fatal-alert server, close-after-handshake,
hang-after-handshake, and a **live vulnerable OpenSSL 1.1.1j** (true positive).

Goldens live in `tests/golden/`. Normalizers (ephemeral ports, binary path in
usage text, the approved resolver-IP deviation) are in `run_baseline.sh`.

## Scripted TLS 1.2 server

`tests/servers/scripted_tls_server.py` implements server-side TLS 1.2 with
RSA key exchange + AES-128-GCM byte-compatibly with this fork (including two
Go quirks: the explicit nonce is the sequence number, and the GCM AAD carries
the **plaintext** record length). Modes: `alert`, `close`, `hang`, `tls13`,
`plaintext`. Requires: python3 with `cryptography`, plus a cert/key pair at
`/tmp/cert.pem` + `/tmp/key.pem` (the driver generates them once into
`tests/fixtures/`).

## Vulnerable OpenSSL 1.1.1j container (true-positive evidence)

One-time setup — OpenSSL 1.1.1j is compiled **inside** the container (the
host toolchain's glibc is too new for the focal base image):

```sh
curl -L https://github.com/openssl/openssl/releases/download/OpenSSL_1_1_1j/openssl-1.1.1j.tar.gz \
  -o openssl-1.1.1j.tar.gz.download   # openssl.org redirects here; checksum verified
openssl req -x509 -newkey rsa:2048 -keyout /tmp/k.pem -out /tmp/c.pem -days 365 -nodes -subj "/CN=dummycert"
cat /tmp/k.pem /tmp/c.pem > server.pem

docker run -d --name vuln-build ubuntu:focal sleep infinity
docker exec vuln-build bash -c "apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq build-essential perl gdb"
docker cp openssl-1.1.1j.tar.gz.download vuln-build:/root/openssl.tar.gz
docker cp server.pem vuln-build:/root/server.pem
docker exec vuln-build bash -c "cd /root && tar xzf openssl.tar.gz && mv openssl-1.1.1j openssl_dir && cd openssl_dir && ./config >/dev/null && make build_generated && make -j\$(nproc) apps/openssl libcrypto.so.1.1 libssl.so.1.1"
```

`run_baseline.sh` launches `s_server` under gdb inside that container
automatically (case `vulnerable-openssl-1-1-1j`); if the container is absent the
case is skipped. Expected client verdict:

```
sending initial ClientHello
connected
sending malicious ClientHello
malicious handshake failed, exploit might have worked: EOF
exit=0
```

and the server crashes with SIGSEGV in `tls12_shared_sigalgs` ←
`tls1_process_sigalgs` ← `tls1_set_server_sigalgs` ← `tls_post_process_client_hello`
(the CVE-2021-3449 NULL-pointer dereference).

## Mutation check

```sh
bash tests/mutation_check.sh
```

Injects three plausible porting bugs (PRF seed order, CVE trigger extension
choice, the GCM AAD length quirk) one at a time and asserts the golden suite
catches each. Current result: 3/3 caught.
