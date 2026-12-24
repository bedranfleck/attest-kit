// swift-tools-version: 5.10
import PackageDescription

let package = Package(
    name: "AttestKit",
    platforms: [
        .iOS(.v16),
        .macOS(.v14),
    ],
    products: [
        .library(
            name: "AttestKitCore",
            targets: ["AttestKitCore"]
        ),
        .library(
            name: "AttestKitURLSession",
            targets: ["AttestKitURLSession"]
        ),
        // Compile-time isolated mock provider: link ONLY in debug/test targets.
        .library(
            name: "AttestKitTesting",
            targets: ["AttestKitTesting"]
        ),
    ],
    targets: [
        .target(
            name: "AttestKitCore",
            resources: [
                .copy("Resources/PrivacyInfo.xcprivacy"),
            ]
        ),
        .target(
            name: "AttestKitURLSession",
            dependencies: ["AttestKitCore"]
        ),
        .target(
            name: "AttestKitTesting",
            dependencies: ["AttestKitCore"]
        ),
        .testTarget(
            name: "AttestKitTests",
            dependencies: [
                "AttestKitCore",
                "AttestKitURLSession",
                "AttestKitTesting",
            ]
        ),
    ]
)
