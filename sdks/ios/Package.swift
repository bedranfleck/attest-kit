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
    dependencies: [
        // Used exclusively on Linux CI via `.when(platforms: [.linux])`.
        // Apple platforms (iOS/macOS) compile directly against system CryptoKit.
        .package(url: "https://github.com/apple/swift-crypto.git", from: "3.10.0"),
    ],
    targets: [
        .target(
            name: "AttestKitCore",
            dependencies: [
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            ],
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
            dependencies: [
                "AttestKitCore",
                .product(name: "Crypto", package: "swift-crypto", condition: .when(platforms: [.linux])),
            ]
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
