# Privacy, App Store Review & Play Data Safety Guide

AttestKit is engineered to pass Apple App Store and Google Play review cleanly without prohibited device fingerprinting.

## What AttestKit Does NOT Collect
- No IDFA / GAID / advertising identifiers
- No `ANDROID_ID`, IMEI, serial number, MAC address, or installed-app enumeration
- No persistent cross-app tracking identifiers

## Apple App Store (`PrivacyInfo.xcprivacy` & Nutrition Labels)

1. **Bundled Privacy Manifest:** `AttestKitCore` bundles [PrivacyInfo.xcprivacy](../sdks/ios/Sources/AttestKitCore/Resources/PrivacyInfo.xcprivacy) automatically in the SwiftPM target:
   - `NSPrivacyTracking`: `false`
   - `NSPrivacyAccessedAPICategoryUserDefaults`: `CA92.1` (used strictly for the local install sentinel that detects app reinstalls where Keychain survives but Secure Enclave App Attest keys do not).
2. **App Privacy Nutrition Label:**
   - If your backend stores `key_id` **without** linking it to a user account, no Linked Data disclosure is added by AttestKit.
   - If your backend joins `key_id` to `user_id` for anti-fraud analytics, declare **Device ID → App Functionality & Fraud Prevention (Linked to User, Not Used for Tracking)**.
3. **TestFlight AAGUID Gotcha:**
   - Local Xcode debug builds produce the **sandbox** App Attest AAGUID (`appattestdevelop`).
   - **TestFlight builds produce the production App Attest AAGUID (`appattest\0\0\0\0\0\0\0`)**! Ensure your staging backend expects `production` verdicts for TestFlight builds.

## Google Play Console (Data Safety & Auto Backup)

1. **Play Data Safety Declaration:**
   - Under **Device or other IDs**, declare ephemeral cryptographic keys / Play Integrity tokens as **Collected for Fraud Prevention, Security, and Compliance**, **Encrypted in transit**, and **Not shared with third parties for advertising**.
2. **Automatic Backup Exclusion:**
   - `:key-attestation` ships merged manifest rules ([attestkit_backup_rules.xml](../sdks/android/key-attestation/src/main/res/xml/attestkit_backup_rules.xml) and [attestkit_data_extraction_rules.xml](../sdks/android/key-attestation/src/main/res/xml/attestkit_data_extraction_rules.xml)) excluding `dev.attestkit.prefs.xml` from Android Auto Backup and device-to-device transfers so restoring a phone never copies orphaned hardware key metadata.
   - If your app defines custom `android:dataExtractionRules` or `android:fullBackupContent`, add `<exclude domain="sharedpref" path="dev.attestkit.prefs.xml" />` to your app's XML files as well.
