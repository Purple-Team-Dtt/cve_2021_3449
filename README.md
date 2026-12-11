# cve_2021_3449

[![CI](https://github.com/Purple-Team-Dtt/cve_2021_3449/actions/workflows/ci.yml/badge.svg)](https://github.com/Purple-Team-Dtt/cve_2021_3449/actions/workflows/ci.yml)

**riptl** — a Rust rework of a security-testing tool for
**CVE-2021-3449** (the TLS 1.2 "ClientHello renegotiation" denial-of-service
against OpenSSL servers before 1.1.1k).

The tool connects to a target as a TLS 1.2 client, completes an initial
handshake, and then starts a renegotiation per RFC 5746 while sending a
ClientHello that omits the `supported_signature_algorithms` extension but
includes `supported_signature_algorithms_cert` — a combination that crashes
vulnerable OpenSSL versions with a NULL-pointer dereference in
`tls12_shared_sigalgs` ← `tls_post_process_client_hello`.

The whole TLS 1.2 client stack is implemented in-tree (record layer, CBC/GCM/
ChaCha20 bulk ciphers, RSA and ECDHE key agreement, handshake state machine,
including two TLS-layer quirks of the reference behavior: the GCM AAD carries
the plaintext record length and the explicit nonce is the sequence number).
The ClientHello it emits is byte-identical to the reference implementation
except for the 32-byte random.

## Download

Prebuilt Linux x86_64 binaries are attached to every
[release](../../releases) (`riptl-<version>-linux-x86_64.tar.gz`).
Every commit is built by CI; the artifact from the latest run is also
available in the Actions tab.

## Build

```sh
cargo build --release
```

Requires a stable Rust toolchain. No `unsafe` is used.

## PowerShell version

`riptl.ps1` is a pure PowerShell implementation of the same tool — the
TLS 1.2 client stack runs on raw TCP. It works on **both** PowerShell 7
(pwsh) and the built-in **Windows PowerShell 5.1**: AES-GCM, RSA-PSS
verification and the GF(2^128) GHASH are implemented in-script
(`AesGcm` and PSS support are missing on .NET Framework), as are
X25519 / ChaCha20 / Poly1305 on `System.Numerics.BigInteger`. It passes
the same 14-case golden suite as the Rust binary, including the live
vulnerable-server case.

```powershell
.
iptl.ps1 -host <host:port> [-sni <servername>]
.
iptl.ps1 -SelfTest   # RFC/NIST vector self-tests (X25519, ChaCha20,
                        # Poly1305, AEAD, AES-GCM, P-256)
```

On Windows, if the script is blocked by the execution policy
(`PSSecurityException` / `UnauthorizedAccess`):

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\riptl.ps1 -host 64.225.77.122:443
```

If the policy is **forced by group policy** (Set-ExecutionPolicy reports it
"queda invalidado por una directiva de un ámbito más específico"), load the
script through the console instead — policies govern script *files*, not
interactive commands:

```powershell
Get-Content .\riptl.ps1 -Raw | Invoke-Expression
Invoke-RiptlCli -TargetHost '64.225.77.122:443'
```

## Usage

```
riptl -host <host:port> [-sni <servername>]
```

All output goes to stderr; exit code is 1 only when the initial connection or
handshake fails.

| Verdict | Meaning |
|---|---|
| `connected` → `sending malicious ClientHello` → `malicious handshake failed, exploit might have worked: ...` | the server dropped or aborted the renegotiation handshake — for a vulnerable OpenSSL 1.1.1j this is the crash reaction; check server logs |
| `server is not vulnerable, exploit failed` | the server answered the malformed hello with a bare `tls: handshake failure` |
| `malicious renegotiation successful, exploit failed` | the server accepted the renegotiation |
| `failed to connect: ...` | the initial TLS 1.2 handshake could not be completed |

## Testing

See [`tests/README.md`](tests/README.md). The golden suite (14 cases) verifies
CLI behavior end to end, including against a live vulnerable OpenSSL 1.1.1j
server running in Docker; `tests/mutation_check.sh` injects three plausible
regressions and asserts the suite catches each.

```sh
cargo test                                   # crypto differential vectors
bash tests/run_baseline.sh rust/target/debug/riptl
```

## Security notes

- This is a denial-of-service *testing* tool for authorized security
  assessments of systems you own or are permitted to test.
- `cargo audit` findings for dependency crates are documented and accepted for
  this use case; see the test README and the crate documentation.
