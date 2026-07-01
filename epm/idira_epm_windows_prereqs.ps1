<#
.SYNOPSIS
    Checks network prerequisites for IDIRA EPM (SaaS) agent connectivity,
    detects potential TLS inspection (MITM), and probes MQTT reachability
    with precise failure-phase detection (TCP / TLS / post-TLS).

.PARAMETER IdpEndpoint
    Optional. FQDN or URL of the IdP OIDC introspection endpoint (used for step-up MFA,
    if configured). Only tested if explicitly provided.

.EXAMPLE
    .\Test-EPM-Connectivity.ps1

.EXAMPLE
    .\Test-EPM-Connectivity.ps1 -IdpEndpoint "idp.customer.com"

.NOTES
    Run this on the machine/server that will host the EPM agent.
    Admin rights are not required for the network tests, but running as admin
    is recommended for a more reliable result (system proxy detection, etc.)

    IMPORTANT - READ BEFORE INTERPRETING MQTT RESULTS:
    This script cannot conclusively prove that a firewall is blocking MQTT
    payloads. If the TLS handshake completes with a legitimate certificate
    (no MITM detected), the firewall is NOT decrypting the traffic, and
    therefore CANNOT be inspecting it at the MQTT protocol level either -
    it only sees encrypted bytes. A missing CONNACK after a clean TLS
    handshake is far more likely caused by the test not using the agent's
    real client certificate (AWS IoT Core-style brokers require mutual TLS)
    than by firewall filtering. ALWAYS CONFIRM WITH THE CUSTOMER'S FIREWALL
    ADMINISTRATORS whether MQTT / the agents-eu.epm.cyberark.com destination
    is explicitly allowed, rather than relying on this script alone.

    IMPORTANT - PUBLIC CA LIST IS NOT EXHAUSTIVE:
    The $TrustedIssuerKeywords list used for TLS inspection (MITM) detection
    below covers only a handful of common public Certificate Authorities. It
    is a heuristic, not an authoritative trust store. A certificate issued by
    a legitimate public CA that is NOT in this list will be wrongly flagged
    as "suspected TLS inspection" (false positive). Always manually verify
    any flagged certificate before concluding a proxy is intercepting traffic.
#>

# Declare the script parameters block. -IdpEndpoint is optional (Mandatory=$false)
# so the IdP test only runs when the caller explicitly passes it.
param(
    [Parameter(Mandatory = $false)]
    [string]$IdpEndpoint
)

# ----------------------------
# Endpoints to test
# ----------------------------
# List of all mandatory EPM SaaS endpoints from the prerequisites doc.
# "Type" is used later to decide which extra checks apply (cert inspection, MQTT probe).
$Endpoints = @(
    @{ Host = "eu.epm.cyberark.com";                          Port = 443; Type = "HTTPS" }
    @{ Host = "eu219.epm.cyberark.com";                       Port = 443; Type = "HTTPS" }
    @{ Host = "epm-downloads-eu.s3.eu-central-1.amazonaws.com"; Port = 443; Type = "HTTPS" }
    @{ Host = "files-eu.epm.cyberark.com";                    Port = 443; Type = "HTTPS" }
    # MQTT-over-TLS on port 443. Still does a normal TLS handshake (cert
    # inspection applies), but see the big warning above re: interpreting results.
    @{ Host = "agents-eu.epm.cyberark.com";                   Port = 443; Type = "MQTT" }
)

# Only add the IdP endpoint to the test list if the caller actually passed one.
# This keeps the test optional as requested: no parameter = no IdP test at all.
if ($IdpEndpoint) {
    # Strip "https://" and any trailing path in case the user pasted a full URL
    # instead of a bare hostname (Test-NetConnection needs a hostname only).
    $cleanIdp = $IdpEndpoint -replace '^https?://', '' -replace '/.*$', ''
    $Endpoints += @{ Host = $cleanIdp; Port = 443; Type = "HTTPS (IdP - optional)" }
}

# /!\ IMPORTANT - CLOUDFLARE IP RANGES CHANGE OVER TIME /!\
# We deliberately do NOT hardcode the list of Cloudflare CIDR ranges here -
# any hardcoded list would need to be kept in sync with Cloudflare's changes,
# and a stale list baked into this script is worse than no list at all.
# The authoritative, always-current list is published at:
# https://www.cloudflare.com/ips/
# Full range coverage must be verified directly against that page and
# cross-checked against the firewall/proxy allowlist configuration - this
# script only performs a live reachability test (below) as a sanity check,
# not a substitute for that review.

# Keywords used to recognize a certificate issuer as a known/legitimate public CA.
# This list is a heuristic, not proof - if a corporate proxy re-signs with a
# publicly trusted but different CA, this check alone will not catch it.
$TrustedIssuerKeywords = @("Amazon", "DigiCert", "Cloudflare", "Let's Encrypt", "GlobalSign", "Sectigo", "Google Trust Services")

Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " EPM SaaS connectivity test + TLS inspection + MQTT reachability" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host ""

# Inform the operator explicitly whether the optional IdP test is active,
# so nobody wonders later why that line is missing from the results.
if ($IdpEndpoint) {
    Write-Host ("Optional IdP test enabled for: {0}" -f $IdpEndpoint) -ForegroundColor Magenta
    Write-Host ""
}

# Accumulator array: one row per endpoint, filled in progressively across the
# different test phases below, then printed as a single summary table at the end.
$Results = @()

function Test-TcpPort {
    # Basic Layer-4 reachability test: can we complete a TCP handshake at all.
    # This only proves the port is open, not that the expected protocol works.
    param($HostName, $Port)
    try {
        $tcp = Test-NetConnection -ComputerName $HostName -Port $Port -WarningAction SilentlyContinue
        return $tcp.TcpTestSucceeded
    } catch {
        return $false
    }
}

function Get-RemoteCertInfo {
    # Opens a TLS session and reads the certificate the server (or an intercepting
    # proxy) actually presents. This is the only reliable way from a script to see
    # if traffic is being re-signed by a corporate TLS inspection device.
    param($HostName, $Port = 443)

    $result = [PSCustomObject]@{
        Issuer           = $null
        Subject          = $null
        Thumbprint       = $null
        SuspectedTlsMITM = $null
        Error            = $null
    }

    try {
        # Open the raw TCP socket first; TLS is negotiated on top of it below.
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        $tcpClient.Connect($HostName, $Port)

        # The callback below (returns $true unconditionally) means "accept any
        # certificate, valid or not". This is intentional: we want to inspect
        # whatever cert is presented, including an invalid/self-signed one from
        # a proxy - normal validation would just throw and hide that information.
        $sslStream = New-Object System.Net.Security.SslStream(
            $tcpClient.GetStream(),
            $false,
            ({ $true })
        )
        # Perform the TLS handshake as a client, using SNI = the target hostname.
        $sslStream.AuthenticateAsClient($HostName)

        # Pull the certificate the server sent during the handshake and wrap it
        # in a .NET X509Certificate2 object so we can read Issuer/Subject/Thumbprint.
        $cert = $sslStream.RemoteCertificate
        $cert2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($cert)

        $result.Issuer     = $cert2.Issuer
        $result.Subject    = $cert2.Subject
        $result.Thumbprint = $cert2.Thumbprint

        # Heuristic check: does the issuer string contain any known public CA name?
        # If none match, it's likely an internal/corporate CA -> flag as suspected MITM.
        $isTrusted = $false
        foreach ($kw in $TrustedIssuerKeywords) {
            if ($result.Issuer -match [regex]::Escape($kw)) { $isTrusted = $true; break }
        }
        $result.SuspectedTlsMITM = -not $isTrusted

        $sslStream.Close()
        $tcpClient.Close()
    } catch {
        # Any failure here (handshake error, DNS, refused connection, etc.) is
        # captured as text rather than crashing the whole script.
        $result.Error = $_.Exception.Message
    }

    return $result
}

function Test-MqttOverTls {
    # Attempts a real MQTT 3.1.1 CONNECT/CONNACK exchange over TLS, but the main
    # value of this function is now WHERE it fails, not just whether it fails.
    # We track three distinct phases so the operator can tell a network-level
    # block apart from an application-level rejection:
    #   TCP       - the raw TCP handshake itself (SYN/SYN-ACK) never completed
    #   TLS       - TCP was fine, but the TLS handshake (ClientHello/ServerHello/
    #               certificate exchange) failed or was reset
    #   POST_TLS  - TLS completed successfully (so the channel is fully encrypted
    #               end-to-end), but nothing/no valid CONNACK came back after we
    #               sent the MQTT CONNECT packet
    # Only a TCP or TLS-phase failure is something a firewall could realistically
    # cause without decrypting traffic. A POST_TLS failure with a legitimate
    # certificate is NOT proof of firewall MQTT filtering - see the warning in
    # the script header.
    param($HostName, $Port = 443, $TimeoutMs = 5000)

    $result = [PSCustomObject]@{
        Phase           = "TCP"     # updated as each stage succeeds
        TlsOk           = $false
        ConnAckReceived = $false
        RawResponseHex  = $null
        Error           = $null
    }

    $tcpClient = $null
    try {
        $tcpClient = New-Object System.Net.Sockets.TcpClient
        # Explicit send/receive timeouts so a silently-dropping firewall
        # (no RST, just black-holing packets) doesn't hang the script forever.
        $tcpClient.SendTimeout = $TimeoutMs
        $tcpClient.ReceiveTimeout = $TimeoutMs
    } catch {
        $result.Error = "Failed to initialize TCP client: $($_.Exception.Message)"
        return $result
    }

    try {
        # --- Phase 1: raw TCP handshake ---
        $tcpClient.Connect($HostName, $Port)
        # If we reach this line, TCP succeeded; move the phase marker forward
        # so a failure below is correctly attributed to TLS, not TCP.
        $result.Phase = "TLS"
    } catch {
        $result.Error = "TCP handshake failed (never reached TLS) - consistent with a network-level block (firewall/ACL) before any encryption starts: $($_.Exception.Message)"
        return $result
    }

    try {
        # --- Phase 2: TLS handshake ---
        $sslStream = New-Object System.Net.Security.SslStream(
            $tcpClient.GetStream(),
            $false,
            ({ $true })  # accept any cert - we only care whether the handshake completes
        )
        $sslStream.AuthenticateAsClient($HostName)
        $sslStream.ReadTimeout = $TimeoutMs
        $sslStream.WriteTimeout = $TimeoutMs

        # TLS succeeded: from this point on, the connection is fully encrypted,
        # so a firewall without decryption capability can no longer distinguish
        # MQTT from any other TLS traffic on this port.
        $result.TlsOk = $true
        $result.Phase = "POST_TLS"
    } catch {
        $result.Error = "TLS handshake failed (TCP was OK) - consistent with SNI-based filtering or a proxy actively resetting the session before completion: $($_.Exception.Message)"
        return $result
    }

    try {
        # --- Phase 3: application-level MQTT CONNECT/CONNACK exchange ---
        # Build a minimal MQTT 3.1.1 CONNECT packet by hand (no MQTT library
        # needed). Structure reference: MQTT v3.1.1 spec, section 3.1.
        $protocolName = [byte[]](0x00,0x04,0x4D,0x51,0x54,0x54)  # 0x00 0x04 = length(4), "MQTT"
        $protocolLevel = [byte[]](0x04)                          # 0x04 = MQTT version 3.1.1
        $connectFlags  = [byte[]](0x02)                          # 0x02 = Clean Session flag set
        $keepAlive     = [byte[]](0x00,0x3C)                     # 60 seconds, big-endian 2 bytes

        # Client Identifier payload, length-prefixed. Any short string works for
        # a raw protocol probe - NOTE: this is an anonymous, non-mTLS connect,
        # so a broker requiring mutual TLS (e.g. AWS IoT Core) is expected to
        # silently drop it - that is an application-level rejection, not a
        # firewall block. See header warning.
        $clientIdString = "epmnettest"
        $clientIdBytes = [System.Text.Encoding]::ASCII.GetBytes($clientIdString)
        $clientIdLen = [byte[]](0x00, [byte]$clientIdBytes.Length)

        $variableHeaderAndPayload = $protocolName + $protocolLevel + $connectFlags + $keepAlive + $clientIdLen + $clientIdBytes

        # Fixed header: 0x10 = CONNECT packet type; second byte = Remaining Length.
        $fixedHeader = [byte[]](0x10, [byte]$variableHeaderAndPayload.Length)
        $mqttConnectPacket = $fixedHeader + $variableHeaderAndPayload

        $sslStream.Write($mqttConnectPacket, 0, $mqttConnectPacket.Length)
        $sslStream.Flush()

        # A real MQTT broker replies with a CONNACK packet whose first byte is
        # 0x20. Even a rejection return code still proves the packet reached
        # the broker and got a protocol-level answer.
        $buffer = New-Object byte[] 4
        $bytesRead = $sslStream.Read($buffer, 0, $buffer.Length)

        if ($bytesRead -gt 0) {
            $result.RawResponseHex = ($buffer[0..($bytesRead-1)] | ForEach-Object { $_.ToString("X2") }) -join " "
            if ($buffer[0] -eq 0x20) {
                $result.ConnAckReceived = $true
            }
        }

        $sslStream.Close()
        $tcpClient.Close()
    } catch {
        # We stay in Phase = POST_TLS here: TLS already succeeded, so this
        # failure happened after encryption was established.
        $result.Error = "No response after TLS handshake (timeout or reset) - most likely explained by missing mutual-TLS client certificate (application-level rejection), NOT necessarily a firewall block: $($_.Exception.Message)"
    }

    return $result
}

# ----------------------------
# 1. TCP/443 connectivity test
# ----------------------------
Write-Host "[1] TCP connectivity test on each endpoint" -ForegroundColor Yellow
foreach ($ep in $Endpoints) {
    Write-Host -NoNewline ("  - {0}:{1} ({2}) ... " -f $ep.Host, $ep.Port, $ep.Type)
    $ok = Test-TcpPort -HostName $ep.Host -Port $ep.Port
    if ($ok) {
        Write-Host "OK" -ForegroundColor Green
    } else {
        Write-Host "FAILED" -ForegroundColor Red
    }
    $Results += [PSCustomObject]@{
        Host            = $ep.Host
        Port            = $ep.Port
        Type            = $ep.Type
        TcpOk           = $ok
        CertIssuer      = $null
        MITMSuspect     = $null
        MqttPhase       = $null
        MqttConnAck     = $null
        Error           = $null
    }
}
Write-Host ""

# ----------------------------------------
# 2. TLS certificate inspection
# ----------------------------------------
# Run on every endpoint that answered on TCP, including the MQTT one - it also
# does a normal TLS handshake and can be inspected the same way as the HTTPS ones.
Write-Host "[2] TLS certificate inspection (MITM/proxy detection)" -ForegroundColor Yellow
foreach ($r in $Results | Where-Object { $_.TcpOk }) {
    Write-Host ("  - {0} :" -f $r.Host)
    $certInfo = Get-RemoteCertInfo -HostName $r.Host -Port $r.Port

    if ($certInfo.Error) {
        Write-Host ("      Error retrieving certificate: {0}" -f $certInfo.Error) -ForegroundColor Red
        $r.Error = $certInfo.Error
        continue
    }

    Write-Host ("      Issuer     : {0}" -f $certInfo.Issuer)
    Write-Host ("      Subject    : {0}" -f $certInfo.Subject)
    Write-Host ("      Thumbprint : {0}" -f $certInfo.Thumbprint)

    if ($certInfo.SuspectedTlsMITM) {
        Write-Host "      /!\ SUSPECTED TLS INSPECTION (issuer not recognized as a standard public CA)" -ForegroundColor Red
    } else {
        Write-Host "      Issuer consistent with a known public CA" -ForegroundColor Green
    }

    $r.CertIssuer  = $certInfo.Issuer
    $r.MITMSuspect = $certInfo.SuspectedTlsMITM
    Write-Host ""
}

# ----------------------------------------
# 3. MQTT protocol-level probe (phase-aware)
# ----------------------------------------
Write-Host "[3] MQTT protocol-level reachability probe (CONNECT/CONNACK)" -ForegroundColor Yellow
Write-Host "    /!\ SEE WARNING: a missing CONNACK after a successful, non-MITM TLS" -ForegroundColor Red
Write-Host "    handshake does NOT prove firewall blocking - it is more likely caused" -ForegroundColor Red
Write-Host "    by this test not using the agent's real mutual-TLS client certificate." -ForegroundColor Red
foreach ($r in $Results | Where-Object { $_.Type -eq "MQTT" -and $_.TcpOk }) {
    Write-Host ("  - {0} :" -f $r.Host)
    $mqttResult = Test-MqttOverTls -HostName $r.Host -Port $r.Port

    $r.MqttPhase = $mqttResult.Phase

    if ($mqttResult.Phase -eq "TLS" -and -not $mqttResult.TlsOk -and $mqttResult.Error -and $mqttResult.Error -like "TCP handshake failed*") {
        # Failure happened before TLS even started - genuinely consistent with a firewall/ACL block.
        Write-Host ("      [Phase: TCP] {0}" -f $mqttResult.Error) -ForegroundColor Red
        $r.MqttConnAck = $false
        $r.Error = $mqttResult.Error
    } elseif (-not $mqttResult.TlsOk) {
        # Failure during the TLS handshake itself - also consistent with active
        # network-level interference (SNI filtering, proxy reset).
        Write-Host ("      [Phase: TLS] {0}" -f $mqttResult.Error) -ForegroundColor Red
        $r.MqttConnAck = $false
        $r.Error = $mqttResult.Error
    } elseif ($mqttResult.ConnAckReceived) {
        Write-Host ("      [Phase: POST_TLS] CONNACK received (raw bytes: {0}) - MQTT traffic is allowed end-to-end" -f $mqttResult.RawResponseHex) -ForegroundColor Green
        $r.MqttConnAck = $true
    } else {
        # TLS completed with a real handshake - if the cert was also not flagged
        # as MITM, the firewall cannot have inspected the MQTT payload at all.
        Write-Host "      [Phase: POST_TLS] TLS handshake OK, no CONNACK received. This is NOT reliable evidence of firewall MQTT filtering" -ForegroundColor Yellow
        Write-Host ("      (most likely cause: missing mutual-TLS client certificate for this broker). Raw bytes: {0}" -f $mqttResult.RawResponseHex) -ForegroundColor Yellow
        $r.MqttConnAck = $false
        $r.Error = $mqttResult.Error
    }
    Write-Host ""
}

# ----------------------------------------
# 4. Cloudflare IP sample (indicative)
# ----------------------------------------
Write-Host "[4] Live connectivity test to a real Cloudflare-fronted hostname" -ForegroundColor Yellow
Write-Host "    Rationale: Cloudflare's ranges are anycast, so pinging one arbitrary IP" -ForegroundColor DarkGray
Write-Host "    per CIDR block is unreliable (see comments in script header). Instead," -ForegroundColor DarkGray
Write-Host "    we test a real, currently-live Cloudflare-fronted hostname to confirm" -ForegroundColor DarkGray
Write-Host "    general outbound HTTPS reachability toward Cloudflare's network." -ForegroundColor DarkGray
$cloudflareTestHost = "www.cloudflare.com"
Write-Host -NoNewline ("  - {0}:443 ... " -f $cloudflareTestHost)
$cfOk = Test-TcpPort -HostName $cloudflareTestHost -Port 443
if ($cfOk) { Write-Host "OK" -ForegroundColor Green } else { Write-Host "FAILED" -ForegroundColor Red }
Write-Host ""

Write-Host "    /!\ WARNING: this single test does NOT confirm every Cloudflare CIDR range" -ForegroundColor Red
Write-Host "    is individually allowed by the firewall - only that outbound HTTPS to" -ForegroundColor Red
Write-Host "    Cloudflare's network works in general. Full range coverage must be verified" -ForegroundColor Red
Write-Host "    directly against the firewall/proxy allowlist configuration, cross-checked" -ForegroundColor Red
Write-Host "    against the authoritative, always-current list: https://www.cloudflare.com/ips/" -ForegroundColor Red
Write-Host ""

# ----------------------------
# 5. System proxy detection
# ----------------------------
Write-Host "[5] Windows proxy configuration detected" -ForegroundColor Yellow
$proxySettings = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction SilentlyContinue
if ($proxySettings.ProxyEnable -eq 1) {
    Write-Host ("  Active proxy: {0}" -f $proxySettings.ProxyServer) -ForegroundColor Yellow
    Write-Host "  -> If this proxy performs TLS inspection, it is likely the cause of agent calls being rejected." -ForegroundColor Yellow
} else {
    Write-Host "  No system proxy configured (WinHTTP/IE)." -ForegroundColor Green
}
Write-Host ""

# ----------------------------
# 6. Final summary
# ----------------------------
Write-Host "=================================================================" -ForegroundColor Cyan
Write-Host " SUMMARY" -ForegroundColor Cyan
Write-Host "=================================================================" -ForegroundColor Cyan
$Results | Format-Table Host, Port, TcpOk, CertIssuer, MITMSuspect, MqttPhase, MqttConnAck, Error -AutoSize

$failedTcp = $Results | Where-Object { -not $_.TcpOk }
$mitmSuspects = $Results | Where-Object { $_.MITMSuspect -eq $true }
$mqttNetworkLevelFailure = $Results | Where-Object { $_.Type -eq "MQTT" -and $_.TcpOk -and ($_.MqttPhase -eq "TCP" -or $_.MqttPhase -eq "TLS") }
$mqttInconclusive = $Results | Where-Object { $_.Type -eq "MQTT" -and $_.TcpOk -and $_.MqttPhase -eq "POST_TLS" -and $_.MqttConnAck -eq $false }

if ($failedTcp) {
    Write-Host ""
    Write-Host "Unreachable endpoints - check firewall/proxy/allowlist:" -ForegroundColor Red
    $failedTcp | ForEach-Object { Write-Host ("  - {0}:{1}" -f $_.Host, $_.Port) -ForegroundColor Red }
}

if ($mitmSuspects) {
    Write-Host ""
    Write-Host "Endpoints with suspected TLS inspection - should be excluded from proxy decryption:" -ForegroundColor Red
    $mitmSuspects | ForEach-Object { Write-Host ("  - {0} (issuer: {1})" -f $_.Host, $_.CertIssuer) -ForegroundColor Red }
}

if ($mqttNetworkLevelFailure) {
    Write-Host ""
    Write-Host "MQTT endpoint failed before or during the TLS handshake - genuinely consistent with a network-level (firewall/ACL) block:" -ForegroundColor Red
    $mqttNetworkLevelFailure | ForEach-Object { Write-Host ("  - {0} (phase: {1})" -f $_.Host, $_.MqttPhase) -ForegroundColor Red }
}

if ($mqttInconclusive) {
    Write-Host ""
    Write-Host "/!\ MQTT endpoint completed TLS but returned no CONNACK - result is INCONCLUSIVE:" -ForegroundColor Yellow
    $mqttInconclusive | ForEach-Object { Write-Host ("  - {0}" -f $_.Host) -ForegroundColor Yellow }
    Write-Host "    This is most likely explained by the test not presenting the agent's mutual-TLS" -ForegroundColor Yellow
    Write-Host "    client certificate, not by firewall filtering (a firewall cannot inspect MQTT" -ForegroundColor Yellow
    Write-Host "    payload content without decrypting the TLS session, which was not detected here)." -ForegroundColor Yellow
    Write-Host ""
    Write-Host "    ==> ALWAYS CONFIRM DIRECTLY WITH THE CUSTOMER'S FIREWALL ADMINISTRATORS that" -ForegroundColor Red
    Write-Host "        the MQTT protocol / agents-eu.epm.cyberark.com destination is explicitly" -ForegroundColor Red
    Write-Host "        allowed. This script cannot substitute for that confirmation." -ForegroundColor Red
}

if (-not $failedTcp -and -not $mitmSuspects -and -not $mqttNetworkLevelFailure -and -not $mqttInconclusive) {
    Write-Host ""
    Write-Host "All network prerequisites are valid, no TLS inspection or MQTT-level issue detected." -ForegroundColor Green
}

if (-not $IdpEndpoint) {
    Write-Host ""
    Write-Host "Note: IdP OIDC introspection endpoint was not tested (optional, no -IdpEndpoint parameter provided)." -ForegroundColor DarkGray
}