// swift-tools-version:6.2
import PackageDescription

let package = Package(
    name: "CryptoAgility",
    // Only the platforms CI builds: macOS (swift build / swift test) and iOS (xcodebuild).
    // 26 is the floor because CryptoKit's ML-KEM, X-Wing and ML-DSA APIs first ship there.
    platforms: [.iOS(.v26), .macOS(.v26)],
    products: [
        .library(name: "CryptoAgility", targets: ["CryptoAgility"]),
        .library(name: "CryptoAgilityUI", targets: ["CryptoAgilityUI"]),
    ],
    targets: [
        .target(name: "CryptoAgility"),
        .target(name: "CryptoAgilityUI", dependencies: ["CryptoAgility"]),
        .testTarget(name: "CryptoAgilityTests", dependencies: ["CryptoAgility"]),
        .testTarget(name: "CryptoAgilityUITests", dependencies: ["CryptoAgilityUI", "CryptoAgility"]),
    ]
)
