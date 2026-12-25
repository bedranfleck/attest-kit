# Supporting Custom ROMs (GrapheneOS) & Non-GMS Android Devices

Google Play Integrity excludes de-Googled Android devices (GrapheneOS, AOSP enterprise/POS hardware, Huawei). AttestKit's `android_key_attestation` provider verifies real StrongBox/TEE hardware keys directly against Google's embedded Hardware & RKP root CAs — **without Google Play Services**.

## How Verified Boot Allowlisting Works

Inside the hardware-enforced (`teeEnforced`) `RootOfTrust` ASN.1 structure of an Android Key Attestation certificate:
- Stock OEM devices with locked bootloaders report `deviceLocked = true` and `verifiedBootState = Verified (0)`.
- Hardened custom OSes with locked bootloaders (such as **GrapheneOS**) report `deviceLocked = true`, `verifiedBootState = SelfSigned (1)`, and `verifiedBootKey = <32-byte SHA-256 of the OS release signing key>`.
- Unlocked bootloaders report `deviceLocked = false` and `verifiedBootState = Unverified (2)` → always flagged `SUSPICIOUS` / `BOOTLOADER_UNLOCKED`.

By allowlisting official `verifiedBootKey` digests on your server, you can grant `VERIFIED` (or `DEGRADED`) to genuine, locked GrapheneOS devices while continuing to block rooted/unlocked phones and tampered APKs (verified via `attestationApplicationId` tag 709).

## Server Configuration

### Via CLI / Environment Variable
```bash
attestkit serve \
  --android-packages com.example.wallet \
  --android-signing-digests <lowercase-hex-sha256-of-release-apk-cert> \
  --allowed-boot-keys "grapheneos_pixel9=<hex_verified_boot_key>,grapheneos_pixel8=<hex_verified_boot_key>"
```

### Via Go Library (`pkg/provider/androidkey`)
```go
akVerifier, err := androidkey.NewVerifier(androidkey.Config{
    // RootPool defaults automatically to Google's embedded RSA-4096 + ECDSA P-384 Key Attestation CA1 roots.
    AllowedPackages: []androidkey.AllowedPackage{
        {
            PackageName:        "com.example.wallet",
            MinVersionCode:     100,
            SigningCertDigests: []string{"<lowercase-hex-sha256>"},
        },
    },
    AllowedVerifiedBootKeys: map[string]string{
        "<verified_boot_key_hex_from_grapheneos_docs>": "grapheneos",
    },
    AllowlistedCustomROMTier: verdict.TierVerified, // or verdict.TierDegraded
})
```

## Android Client Configuration (`AndroidProviderRouter`)

GrapheneOS users often run **Sandboxed Google Play**, which causes naive `isGooglePlayServicesAvailable()` checks to pick Play Integrity and downgrade them! Use `AndroidProviderStrategy.PREFER_KEY_ATTESTATION` when you want hardware attestation first:

```kotlin
val router = AndroidProviderRouter(
    strategy = AndroidProviderStrategy.PREFER_KEY_ATTESTATION,
    playIntegrity = PlayIntegrityProvider(context, cloudProjectNumber = 123456L),
    keyAttestation = AndroidKeyAttestationProvider(context),
)
```

You can inspect any device's exact `verified_boot_key` and `attestation_version` locally using:
```bash
attestkit inspect --type android-cert --file leaf_cert.der
```
