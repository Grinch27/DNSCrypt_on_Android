# DNSCrypt on Android

Standalone Android ARM64 APK, independent of [Awara](https://github.com/Grinch27/awara).
**Status: experimental DNS-only VPN. Android device behavior, Private DNS interaction and leak prevention are not yet validated.**

## Build and install

- [GitHub Actions](https://github.com/Grinch27/DNSCrypt_on_Android/actions/workflows/build-apk.yml) builds a debug-signed APK on each `main` push and manual workflow dispatch.
- Download the `DNSCrypt_on_Android-arm64-debug` artifact from a successful run. GitHub Actions automatically downloads artifacts as a ZIP; it now contains **exactly one file**: `DNSCrypt_on_Android-arm64-debug.apk` (no reports, source files, or additional folders). Extract and install that APK.
- Sideload manually to an ARM64 Android 10+ test device. App never changes Android system DNS, installs a VPN, or requires Root.
- Debug signing keys may differ on later builds. This is **not** a stable release signature.

## Use

Open app; select **Connect DNS-only VPN · OpenDNS DoH** for `doh.opendns.com`, or **Connect DNS-only VPN · Quad9 DNSCrypt** for four no-filter ECS servers. Accept the Android system VPN authorization dialog at first start. The status bar then displays a VPN icon if Android establishes the interface.
Local endpoint: `127.0.0.1:15353` (UDP/TCP). Other apps must explicitly support a custom DNS server address **and port**; it is not system-wide DNS. Android's Private DNS setting accepts a DoT hostname, **not** this local UDP/TCP endpoint.
Use **Disconnect VPN** before selecting another mode; **Refresh state** reads the last state. The VPN interface advertises synthetic DNS `10.111.0.1` and routes **only `10.111.0.1/32`** into TUN. The phone's ordinary network traffic is not tunneled. UDP DNS queries are bridged to `127.0.0.1:15353`; TCP DNS/53 is not yet supported and deliberately fails closed (large truncated DNS answers may fail). Other applications need no manual custom DNS port when their queries use Android's default resolver.
Logs and config live in the private app directory. The first version intentionally uses locked TOML templates to avoid unsafe edits overriding the strict DNS policy.

## Security boundary and verification

- Builds from official dnscrypt-proxy `2.1.18` tagged commit `458d2af16a8ece668d9453a3293004bdd08158e7`; a small strict patch removes plaintext bootstrap and OS resolver fallback from `xtransport.resolve()`.
- OpenDNS static DoH stamp targets `146.112.41.2` with TLS name `doh.opendns.com`. The CI checks a real DoH query with `curl --resolve`, without a plaintext bootstrap request.
- Quad9 resolver list is downloaded by CI, Minisign-verified with its own key, bundled with signature, and reverified by the proxy when read. Refreshes fail closed.
- The Go executable is packaged as `libdnscryptproxy.so` inside `nativeLibraryDir`, but it remains an ELF **program**, not a JNI shared library. Android 10–17 execution is unconfirmed.
- CI fails if Go ELF `PT_LOAD` alignment is below 16KB or if APK packaging changes the ELF bytes.
- No Android device tests, actual listener/PID ownership tests, TCP tests, sleep/network transitions or packet capture have passed yet. A host CI success is **not proof** of zero DNS leakage.
- Android Private DNS (DoT), apps with built-in encrypted DNS (DoH/DoT), IPv6 private DNS, direct-IP traffic and apps bypassing Android's resolver may not be captured. For initial manual validation, turn Android Private DNS **Off** (not Automatic) before VPN test; this is not a bypass of the proxy's TLS requirement.
- Android allows only one VPN per user/profile. Another VPN may disconnect; Android's "Always-on VPN / Block connections without VPN" settings require separate compatibility verification.
- If dnscrypt-proxy fails while the TUN is active, the app keeps its DNS-specific VPN route and drops queries. OS VPN revocation/service death removes that protection, so zero system-wide DNS leakage is **not** currently established.
- Current TUN only supports IPv4 UDP port 53 destined to the synthetic DNS IP; TCP DNS support, IPv6 transport and MTU overflow need further work.

Toolchains: latest stable Go, Gradle and Android NDK selected at build time; AGP resolved from Google's stable Maven metadata; actual versions and APK SHA256 recorded in Actions artifacts. Upstream and third-party sources remain subject to their licenses.

No automated Play publishing or GitHub Release: this pipeline uploads an experimental Actions artifact only.

## Architecture

These diagrams describe the implemented paths, not verified Android device behavior. Blue denotes control, green DNS data, purple build inputs/artifacts, and amber failure or bypass boundaries.

### Runtime data path

```mermaid
flowchart TD
    subgraph Android[Android device]
        direction TB
        Apps([Apps using Android resolver])
        Tun["VpnService / TUN<br/>DNS 10.111.0.1/32 · MTU 1500"]
        Bridge["DnsVpnTunnel + DnsTunPackets<br/>IPv4 UDP/53 · 6 workers"]
        Proxy["dnscrypt-proxy ELF<br/>127.0.0.1:15353"]
        Drop([Drop unsupported packets / relay failures])
        Apps <-->|DNS query / reply| Tun
        Tun <-->|IPv4 UDP packets| Bridge
        Bridge <-->|UDP DNS · protected socket| Proxy
        Bridge -.-> Drop
    end
    Proxy <-->|OpenDNS mode · DoH| Open([OpenDNS])
    Proxy <-->|Quad9 mode · DNSCrypt| Quad([Quad9])
    Direct([Ordinary IPv4 / IPv6 traffic]) -->|Outside DNS route| Network([Underlying network])
    classDef dns fill:#dcece6,stroke:#639687,color:#193c34
    classDef external fill:#e8e4f0,stroke:#9384ad,color:#3c3052
    classDef boundary fill:#f3e7d2,stroke:#b59a65,color:#59431d
    style Android fill:transparent,stroke:#82909b,stroke-width:1px
    class Apps,Tun,Bridge,Proxy dns
    class Open,Quad,Network external
    class Drop,Direct boundary
    linkStyle 0,1,2,4,5 stroke:#639687,stroke-width:2px
    linkStyle 3,6 stroke:#b59a65,stroke-width:1.5px
```

The DNS route covers only the synthetic IPv4 address. TCP/53, fragmented/unsupported packets and oversized replies are not forwarded by the TUN bridge; Private DNS, app-managed encrypted DNS and VPN revocation remain separate verification boundaries. The localhost probe is not an end-to-end TUN test.

### Service lifecycle

```mermaid
flowchart TD
    UI([MainActivity]) -->|Mode + VPN consent| FGS["DNSCryptService<br/>Foreground service"]
    FGS --> Establish{"Establish DNS-only TUN"}
    Establish -->|Success| Config["DNSCryptConfig.prepare<br/>TOML + signed Quad9 assets"]
    Establish -->|Failure| Error([ERROR / stop service])
    Config --> Check["nativeLibraryDir ELF<br/>-config ... -check"]
    Check -->|Exit 0| Launch["ProcessBuilder<br/>Start dnscrypt-proxy"]
    Launch --> Probe{"Local UDP DNS probe"}
    Probe -->|Valid DNS reply| Ready([READY · local probe only])
    Probe -->|Failed| Degraded([DEGRADED · retain DNS route])
    Check -.->|Error after TUN established| Degraded
    Ready -.->|Child exit / TUN error| Degraded
    FGS -->|STOP / revoke / destroy| Cleanup["Close TUN<br/>Request child termination"]
    classDef control fill:#dce7f2,stroke:#7895b5,color:#253d55
    classDef data fill:#dcece6,stroke:#639687,color:#193c34
    classDef boundary fill:#f3e7d2,stroke:#b59a65,color:#59431d
    class UI,FGS,Establish,Config,Check,Launch,Cleanup control
    class Probe,Ready data
    class Error,Degraded boundary
    linkStyle 3,8,9,10 stroke:#b59a65,stroke-width:1.5px
```

`START_NOT_STICKY` is used; no automatic restart guarantee is implemented. The UI reads the last reported state. Config preparation or child launch errors after TUN establishment also report DEGRADED; cleanup is requested on service destruction. Retaining the DNS route on a proxy failure is not a guarantee against system DNS fallback after VPN revocation or service death.

### Build and delivery

```mermaid
flowchart TD
    Trigger([main push / workflow_dispatch]) --> Runner["Resolve runner-image<br/>Shared composite Action"]
    Runner --> Build["Build job<br/>Java 17 · Go · Gradle · NDK"]
    Build --> Source["dnscrypt-proxy 2.1.18<br/>Verify SHA + strict_patch.py"]
    Build --> Quad9["Quad9 signed resolver list<br/>Minisign verification"]
    Build --> Doh["OpenDNS DoH<br/>Direct-IP TLS query check"]
    Source --> Elf["ARM64 Android ELF<br/>16 KB PT_LOAD alignment"]
    Elf --> Apk["Gradle assembleDebug<br/>ELF + assets + Android app"]
    Quad9 --> Apk
    Doh -->|Required check| Apk
    Apk --> Verify["Static VPN policy + unit tests<br/>Embedded ELF byte equality"]
    Verify --> Artifact([DNSCrypt_on_Android-arm64-debug.apk])
    classDef control fill:#dce7f2,stroke:#7895b5,color:#253d55
    classDef artifact fill:#e8e4f0,stroke:#9384ad,color:#3c3052
    classDef check fill:#dcece6,stroke:#639687,color:#193c34
    class Trigger,Runner,Build control
    class Source,Quad9,Elf,Apk,Artifact artifact
    class Doh,Verify check
    linkStyle 2,3,5,6,7,10 stroke:#9384ad,stroke-width:2px
```

The build diagram shows dependencies, not parallel job execution: the build job runs its steps sequentially. The workflow uploads one debug APK (30-day retention), not a GitHub Release. Host CI checks cannot establish Android execution or DNS leak prevention. The current runner-resolution path has not been verified by a successful run at the source baseline.

Source evidence (fixed revision): [UI and VPN authorization](https://github.com/Grinch27/DNSCrypt_on_Android/blob/48f1e09edc6172b0d32ebf4f1c5ecf0aa1d3f106/app/src/main/java/com/grinch27/dnscrypt/MainActivity.kt#L21-L86), [service and lifecycle](https://github.com/Grinch27/DNSCrypt_on_Android/blob/48f1e09edc6172b0d32ebf4f1c5ecf0aa1d3f106/app/src/main/java/com/grinch27/dnscrypt/DNSCryptService.kt#L58-L225), [configuration](https://github.com/Grinch27/DNSCrypt_on_Android/blob/48f1e09edc6172b0d32ebf4f1c5ecf0aa1d3f106/app/src/main/java/com/grinch27/dnscrypt/DNSCryptConfig.kt#L15-L66), [UDP relay](https://github.com/Grinch27/DNSCrypt_on_Android/blob/48f1e09edc6172b0d32ebf4f1c5ecf0aa1d3f106/app/src/main/java/com/grinch27/dnscrypt/DnsVpnTunnel.kt#L22-L87), [packet framing](https://github.com/Grinch27/DNSCrypt_on_Android/blob/48f1e09edc6172b0d32ebf4f1c5ecf0aa1d3f106/app/src/main/java/com/grinch27/dnscrypt/DnsTunPackets.kt#L26-L87), [APK packaging](https://github.com/Grinch27/DNSCrypt_on_Android/blob/48f1e09edc6172b0d32ebf4f1c5ecf0aa1d3f106/app/build.gradle.kts#L6-L41), [build workflow](https://github.com/Grinch27/DNSCrypt_on_Android/blob/48f1e09edc6172b0d32ebf4f1c5ecf0aa1d3f106/.github/workflows/build-apk.yml#L4-L170).
