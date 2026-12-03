# CryptoAgility

**Kill a cipher suite on every device, and move stored data off it, without shipping an App Store release.**

A Swift package for iOS 26+ that treats "which cryptography does this app use?" as server-controlled, signed, downgrade-resistant policy instead of a constant compiled into the binary. It ships a hybrid post-quantum suite (X-Wing: ML-KEM-768 + X25519, via CryptoKit) and a classical one, and shows the whole lifecycle: negotiate, deprecate, kill, re-wrap data at rest, retire the old key.

**Demo app:** [crypto-agile-pq-key-exchange-demo-app](https://github.com/rajatslakhina/crypto-agile-pq-key-exchange-demo-app) consumes this package as a remote, version-pinned dependency and runs the whole lifecycle on the iOS Simulator. Below: the current app moves to X-Wing; once manifest #3 kills classical, the legacy app refuses to send, and a legacy app that missed #3 is rejected by the server.

<p align="center"><img src="https://raw.githubusercontent.com/rajatslakhina/crypto-agile-pq-key-exchange-demo-app/main/Demo/Screenshots/negotiation.png" width="300" alt="Demo app negotiation screen: a matrix of apps across manifests 1 to 3"></p>

## Why this matters now

On 30 November 2026 Anthropic published four theoretical papers on lattice cryptography, found with unreleased Claude models. One describes a quantum algorithm against the problems behind ML-KEM and ML-DSA, the NIST post-quantum standards. Reviewers call it "galactic": at real key sizes it is far slower than existing attacks, and Anthropic says it has no practical consequence for today's systems ([Fortune](https://fortune.com/2026/12/01/elon-musk-rsa-encryption-rumor-anthropic-claude-post-quantum-lattice-cryptography/), [Tenable FAQ](https://www.tenable.com/blog/anthropics-lattice-cryptography-papers-what-they-mean-for-post-quantum-security)). On 2 December the NSA nonetheless advised national-security systems to [accelerate the move to post-quantum cryptography](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/).

The cryptographers [Fortune interviewed](https://fortune.com/2026/12/02/days-after-anthropics-cryptography-breakthrough-the-nsa-urges-national-security-systems-to-speed-up-quantum-safe-upgrades/) gave two pieces of practical advice: use **hybrid** schemes, so security doesn't rest on one mathematical assumption, and make systems **easy to update**, so the cryptography can change quickly. For a mobile app the second one is the hard part. A server can switch algorithms in an afternoon. An app's algorithm ships inside a binary that some users won't update for months.

This package is the client-side architecture for both pieces of advice. The decision about *which* suite to use moves out of the binary into a signed manifest. The binary keeps only the guardrails a compromised server must not be able to remove.

## How it fits together

```mermaid
flowchart LR
    M["SignedManifest<br/>Ed25519 + ML-DSA-65"] --> E["PolicyEngine<br/>rollback check, ratchets"]
    E --> P["EffectivePolicy<br/>(pure value)"]
    P --> S["EnvelopeSealer / EnvelopeOpener<br/>messages in transit"]
    P --> R["RecordProtector / RewrapMigrator<br/>data at rest"]
    REG["SuiteRegistry<br/>what this binary can run"] --> P
```

| Type | Responsibility |
|---|---|
| `CipherSuite`, `XWingHybridSuite`, `X25519ClassicalSuite`, `SuiteRegistry` | One versioned way to seal to a public key (HPKE, RFC 9180). The registry is the set this binary can execute. |
| `SuiteManifest`, `SignedManifest`, `ManifestTrustAnchor`, `ManifestSigner` | The server's policy: ranked suites with `active` / `deprecated(sunset:)` / `killed` status, a minimum security class, a sequence number and an expiry. Signed twice. |
| `PolicyEngine` (actor) | Verifies and applies manifests, persists state, enforces the rollback check and the two ratchets. |
| `EffectivePolicy` | What the device may use right now, as a pure value. Default deny. |
| `KeyBundle`, `Keyring`, `Envelope`, `EnvelopeSealer`, `EnvelopeOpener` | Negotiation and sealing for messages, with the negotiation transcript bound into HPKE. |
| `ProtectedRecord`, `RecordProtector`, `RecordStore`, `RewrapMigrator` (actor) | Data at rest as a two-level key hierarchy, migrated in bounded, resumable background windows. |
| `CryptoAgilityUI` | The demo's lab screens (`AgilityLabView`) and the scripted scenario that drives them (`LabScenario`). Optional; the core module has no UI dependency. |

## What it guarantees, and the test that proves each

| Guarantee | Test |
|---|---|
| A manifest is applied only if **both** its Ed25519 and its ML-DSA-65 signature verify against the same pinned anchor. One genuine signature plus one forged one is rejected, in both directions. | `testManifestWithOnlyOneGenuineSignatureIsRejectedEitherWay` |
| Signatures are domain-separated: a signature over the bare payload, without the context string, doesn't verify. | `testSignaturesOverTheBarePayloadWithoutTheContextDoNotVerify` |
| Sequence numbers never go backwards, across relaunches too, and a second manifest with the current sequence is rejected. | `testLowerSequenceIsRejectedAsRollback`, `testStateSurvivesRelaunchIncludingRollbackProtectionAndTombstones`, `testByteIdenticalReplayIsANoOpButADifferentManifestWithTheSameSequenceIsRejected` |
| Ratchets and rollback protection survive a later build that drops the old signing anchor: the stored manifest stops being used, but its tombstones, floor and highest sequence are kept. (`highestSequence` exists in state written by v1.3.0 or later; an app upgrading from ≤ v1.2 should launch once with the old anchor still pinned before retiring it.) A store that fails to load fails initialisation instead of being overwritten. | `testRatchetsAndRollbackProtectionSurviveDroppingTheOldAnchor`, `testStoredManifestFromAnUnpinnedIdentityIsNotUsedButItsRatchetsStillApply`, `testAStoreThatFailsToLoadFailsInitialisationInsteadOfBeingOverwritten` |
| **Kills are permanent** while the device's stored ratchets are intact (see Limits: removing ratchets). A validly signed manifest that revives a killed suite is applied for everything else; the revival is ignored and reported. (For migration and key retirement a kill counts only while the current manifest still lists it; see the data-at-rest design note.) | `testKillIsPermanentEvenAgainstAValidlySignedRevival` |
| **The floor only rises** while the device's stored ratchets are intact (see Limits: removing ratchets), and the compiled-in floor beats any manifest. | `testFloorOnlyRises`, `testCompiledFloorOverridesAPermissiveManifest` |
| A manifest that lists the same suite twice is rejected as malformed, so the ranking and the ratchets can never read the same signed bytes differently. | `testManifestListingASuiteTwiceIsRejectedAsMalformed` |
| A stale (expired) manifest only tightens policy: deprecated suites stop working and active ones keep working, so an offline app keeps working as long as the manifest lists at least one active suite it can run. | `testStaleManifestDropsDeprecatedSuitesButKeepsActiveOnes`, `testExpiredBaselineIsTrustedButEvaluatesAsStale` |
| Concurrent `accept` calls can't persist an older manifest over a newer one. | `testConcurrentAcceptsNeverPersistAnOlderManifestOverANewerOne` |
| A man-in-the-middle who strips the hybrid key from the recipient's bundle is detected, even if they also forge the digest field. | `testStrippingTheHybridKeyFromTheBundleInTransitIsDetected`, `testStrippingAndForgingTheDigestFieldStillFailsBecauseTheDigestIsInTheKeySchedule` |
| Editing the sender's supported list, manifest sequence or suite label in transit makes decryption fail. | `testEditingTheSendersSupportedListInTransitFailsDecryption`, `testEditingTheManifestSequenceInTransitFailsDecryption`, `testRelabellingTheSuiteFailsDecryption` |
| A sender that leaves the bundle digest out of the transcript is rejected (the deliberately broken sender). | `testASenderThatOmitsTheBundleDigestFromTheTranscriptIsRejected` |
| Under the same manifest, a sender that declares support for a stronger mutual suite but picks a weaker one is rejected. (This catches a buggy or edited sender, not an impostor; see Limits.) | `testSenderChoosingAWeakerSuiteUnderTheSameManifestIsRejected` |
| The recipient enforces its own policy: a killed suite is rejected even when the cryptography is valid. | `testRecipientRejectsASuiteItsPolicyKilledEvenIfTheCryptoIsValid` |
| The hybrid suite really is X-Wing: 1216-byte public keys and 1120-byte encapsulations (ML-KEM-768 plus X25519), against 32 and 32 for the classical suite. | `testHybridSuiteCarriesMLKEM768SizedKeysAndEncapsulations` |
| Migration never rewrites content ciphertext. Structurally, `RecordStore` has no method that could; behaviourally, the bytes are compared after migration. | `testFullMigrationMovesEveryWrapAndNeverRewritesContent` |
| Every re-wrap is verified before it is written. A target suite that emits garbage (the deliberately broken suite) causes zero writes, and every record stays readable. | `testBrokenTargetSuiteIsCaughtByVerificationAndNothingIsWritten` |
| A window killed between its two writes is finished by the next one; a corrupt or stale pending wrap is discarded and redone. | `testWindowKilledBetweenStageAndCommitIsRecoveredByTheNextWindow`, `testPendingWrapThatOpensToADifferentKeyIsDiscardedAndRedone`, `testPendingWrapForAStaleTargetIsDiscarded` |
| Only one migration window runs at a time; a second call while one is suspended mid-window returns `.alreadyRunning`. | `testSecondWindowWhileOneIsSuspendedReturnsAlreadyRunning` |
| Cancellation (a `BGProcessingTask` expiring) stops the window; a later window finishes the job. | `testCancellationStopsTheWindowAndALaterWindowFinishes` |
| An old key is reported safe to destroy only once its suite is permanently unusable (killed by the current signed manifest, or below the floor) and no record references it. `retirableSuites(_:)` uses the signed floor (the compiled floor or the current manifest's `minimumClass`), which can fall if a later manifest lowers it; a suite below the policy floor still stays unusable on the device, because that floor only rises unless stored state is tampered with (see Limits: removing ratchets). The compiled part is the build's choice, so don't lower it in a later build once keys below it have been destroyed. A deprecated, unlisted or stale-dropped suite is never reported, because a later manifest may permit it again. A check that overlaps a re-wrap window on the same migrator reports nothing, so a record a window moves during the check can never be missed (windows are never refused because of a check). | `testSuiteBecomesRetirableOnlyOnceNoRecordReferencesIt`, `testOnlyKilledOrBelowFloorSuitesAreRetirable`, `testPlantedStoredFloorNeverMarksAKeySafeToDestroy`, `testRetirementCheckDuringARunningWindowReportsNothing`, `testWindowStartedDuringARetirementCheckMakesItReportNothing`, `testWindowThatFinishesDuringARetirementCheckStillMakesItReportNothing` |
| Stored data moves down only off a killed suite: a signed re-rank of classical above X-Wing, or a deprecation of X-Wing, leaves X-Wing records where they are (the deliberately broken inputs). A record moves up or sideways whenever the target is at least as strong. | `testReRankPreferringAWeakerSuiteNeverDowngradesStoredData`, `testDeprecatingTheStrongerSuiteDoesNotDowngradeStoredData`, `testValidPendingWrapThatWouldDowngradeIsDiscardedNotCommitted`, `testRecordsMoveDownOnlyWhenTheirSuiteIsKilled`, `testPlantedTombstoneNeverMovesDataDownOrRetiresAKey`, `testDeletedTombstoneForASignedKillStillCountsAsKilled` |
| Manifests from a newer server don't freeze older apps: an unknown status makes that suite unusable without killing it, and an unknown floor class reads as the strictest class this build knows (permanently; see Limits). The wire format is unchanged from earlier releases. | `testUnknownStatusFromAFutureServerMakesTheSuiteUnusableButNotKilled`, `testUnknownClassFromAFutureServerRaisesTheFloorToTheStrictestKnownClass`, `testStatusWireFormatMatchesEarlierReleasesExactly` |

## Design decisions and the alternatives I rejected

**Hybrid by default, not post-quantum only.** X-Wing combines ML-KEM-768 with X25519, so an attacker has to break both. A pure ML-KEM suite would put the whole app on the one assumption the November 2026 lattice papers poked at. Classical-only suites stay registered for interoperability and existing data, and the demo shows them being killed.

**Two signatures on the manifest, both required.** The manifest decides which cryptography every device uses, so it is the highest-value target in the system. It is signed with Ed25519 *and* ML-DSA-65, and a device needs both to verify. Accepting either one would make the manifest only as strong as the weaker scheme.

**Verify the exact bytes, then parse those bytes.** The signature covers the transported payload. There is no re-encoding step, so there is no canonicalisation bug to exploit. The signing pipeline should sign only payloads produced by `ManifestCodec.encode`, so the server and every client parse the same JSON the same way.

**Two one-way ratchets: kills are permanent, the floor only rises.** Once a device has seen a suite killed or the floor raised, no later manifest can undo it, even one signed with the real keys, while the device's stored ratchets are intact (see Limits: removing ratchets). The cost is real: reversing a kill means minting a new suite id or shipping a binary. I accepted that because by the time you kill a suite, devices have re-wrapped data and may have destroyed keys. And because it caps the damage a stolen signing key can do on devices that have already seen the kill: that key can no longer bring the suite back.

**A stale manifest tightens policy instead of blocking everything.** Expiry exists to defeat freeze attacks (holding a device on an old manifest). Blocking all crypto on expiry would turn a network outage into a hard failure, so instead deprecated suites stop working and active suites carry on. An app keeps working offline as long as its manifest lists at least one active suite it can run; one whose usable suites are all deprecated stops at expiry.

**Bind the negotiation into the HPKE key schedule.** The suite, the sender's manifest sequence, the sender's supported list and the recipient's bundle digest all go into HPKE's `info`. If an attacker changes any of them, decryption fails; no separate MAC or signature over the offer is needed. On top of that, when both sides evaluated the same manifest, the recipient recomputes which suite the sender *should* have picked, given the supported list the sender declared, and rejects anything weaker. I rejected running that check across different manifests: a sender on an older manifest can legitimately rank suites differently. In that case the message is accepted only if the recipient's own policy permits the suite, and it comes back with an advisory.

**Re-wrap the 32-byte key, not the data.** Each record's content is encrypted once with a random AES-256-GCM key, and only that key is sealed with a suite. Changing suites costs one KEM operation per record, however large the record is. Rejected: re-encrypting content, which is slow, battery-hungry and risks corrupting data in a background task.

**Data at rest moves down only off a killed suite.** New data always follows the manifest's ranking. Existing records move to the target (the highest-ranked suite the device holds a key for, normally the preferred one) whenever it is at least as strong as their own suite, and move *down* only if their own suite is killed. A suite that is merely deprecated, unlisted, stale-dropped or in an unknown status is not a reason to downgrade: those records stay put and stay readable, because that key is never reported as safe to destroy. So a signed re-rank or deprecation (a pipeline bug, or a stolen key) can't quietly downgrade stored data. That includes a re-wrap staged under an earlier policy and interrupted before commit: it is committed only if it is still a move this window would make (up or sideways, or down off a killed suite), otherwise discarded. A kill the signed current manifest asserts can move data down, by design: a killed suite is treated as broken. For migration and key retirement a kill (or floor) counts only while the current manifest still asserts it: after a revival attempt, a dropped entry, or a fallback to an older baseline after anchor retirement, the suite stays unusable, but its records are no longer moved *down* off it (they still move up) and its key is reported as retirable only if it is below the signed floor. `PolicyEngine.migrationInputs()` supplies those kills and ignores unsigned stored tombstones, which would otherwise let anyone with Keychain access force a downgrade (see Limits). `MigrationReport.notPermitted` counts records left on a suite the policy no longer permits, so an app can see data that stayed put. Rejected alternative: moving off anything not permitted, which let a single deprecation downgrade every stored record.

**Two writes per record, verified first.** Unwrap, re-wrap, check the new wrap opens to the same key, stage it, commit it. A window that dies between stage and commit leaves a verified pending wrap that the next window commits. A store write that fails is recorded against that record and the window moves on.

**Ratchet state outlives the manifest that set it.** The tombstones, the floor and the highest sequence seen are stored next to the current manifest and merged on every launch even if that manifest no longer verifies, for example after a build retires its signing anchor. *Adding* to them can't loosen policy, so keeping them is safe in that direction; the verified manifest's own kills and floor are re-applied on every launch. Only the choice of *which manifest to use* depends on verification. The cost is that whoever can write them can still remove suites; see the Limits for how an app detects that.

**A synchronous policy store.** `PolicyEngine` never suspends while making a decision, so the actor serialises every `accept`. With an async store, two accepts could interleave across `await` and persist an older manifest over a newer one. Keychain calls are synchronous anyway.

**Single-flight migration.** A second `runWindow` while one is running returns `.alreadyRunning` instead of queueing, so `BGProcessingTask` launches that overlap can't double-process records. The guard is per `RewrapMigrator` instance, so the app creates one long-lived migrator per store and shares it.

## Limits (read these before using it)

- **Not audited.** CryptoKit provides every primitive (HPKE, X-Wing, ML-DSA, Ed25519, AES-GCM). This package is policy and protocol glue around them, and it hasn't had an independent cryptographic review.
- **"No App Store release" applies to suites already in the binary.** A manifest can rank, deprecate and kill suites the binary registers; it can't add new code. Today CryptoKit exposes one hybrid HPKE KEM (X-Wing), so if X-Wing itself had to be killed, its replacement would need an app update. The architecture makes that update one new `CipherSuite` type plus a manifest change.
- **No forward secrecy, no sender authentication.** Envelopes are single-shot HPKE base mode to a recipient's static key. Anyone can seal to a recipient, and a stolen recipient private key opens every past message sealed to it. Use this to choose suites for something like a key-establishment or ratcheting protocol, not as a messaging protocol by itself.
- **The downgrade check stops tampering, not substitution.** HPKE base mode doesn't authenticate the sender, so the header fields are bound to whoever sealed the envelope, not proven to come from a particular peer. A man-in-the-middle who drops a message can seal a fresh one that claims any manifest sequence, including the recipient's own, and a classical-only supported list. If it claims the recipient's sequence, it is accepted with **no advisory**, because it is indistinguishable from a genuine classical-only sender. Otherwise it carries `manifestMismatch`. The downgrade check only catches an honest sender's envelope being edited, or a sender that declares a stronger mutual suite and then picks a weaker one. What closes the door is killing classical (manifest #3 in the demo); sender authentication belongs to the protocol you layer on top.
- **No replay protection for envelopes.** Track message ids at the application layer.
- **Bundle authenticity is your identity layer's job.** The library detects a bundle altered in transit (the digest is bound into every envelope), but it can't tell you a bundle belongs to who it claims.
- **The device clock is trusted** for manifest expiry and deprecation sunsets. Winding the clock back can stretch a deprecated suite's life. It can't revive a killed suite or lower the floor. A clock set back by more than `allowedClockSkew`, or forward past a manifest's expiry, makes every newly issued manifest fail as `manifestNotYetValid` or `manifestExpired`. That freezes the device on its current policy, and blocks future kills, until the clock is corrected; no flag reports it.
- **Rollback protection is only as durable as `PolicyStateStore`.** The package ships an in-memory store. In an app, use the Keychain. If the state is *wiped*, the device falls back to the compiled baseline (tombstones from the baseline survive; later ones don't). If it is *unreadable*, `PolicyEngine.init` throws rather than overwrite it, and the app must decide what to do. Stored ratchets aren't signed. Anyone who can write the app's Keychain items can delete them, or inflate `highestSequence` so that every later manifest is rejected as a rollback: a freeze that blocks future kills. They can also add tombstones, which no signed manifest can undo. Tombstoning only the hybrid suite while the manifest still permits classical silently moves every new seal and record wrap to classical. Passing raw `engine.tombstones` to the migrator would also re-wrap stored X-Wing records down and report the X-Wing key as safe to destroy, and no flag fires when the planted suite is one the current policy already excludes; that is why `migrationInputs()` passes only kills the signed current manifest asserts, and `retirableSuites(_:)` retires only below the signed floor (so servers should keep listing killed suites as killed). Tombstoning classical, or raising the stored floor, silently drops interop with classical-only peers. Tombstoning everything leaves nothing usable. Stored state alone can't make the device looser than its current signed manifest, but deleting tombstones or lowering the stored floor removes the memory of past kills and floors: if the current manifest (or a later one) is a revival or floor-lowering the device had ignored, it then takes effect, and no flag fires. Three flags let an app detect tampering and decide whether to reset the store:
  - `PolicyEngine.hasUnverifiedHighWater` detects the freeze (equivalently, a `manifestRollback` whose `current` exceeds `currentManifest.sequence`).
  - `PolicyEngine.ratchetsOverrideManifest` detects stored ratchets changing which suites are permitted at all: the silent downgrade, a dropped weaker suite, or an inflated floor.
  - `PolicyEngine.hasUnusablePolicy` detects "nothing usable, although the current manifest permits something".
  
  **The flags are signals, not verdicts.** All three can also be true legitimately: after a build retires the anchor that signed the last manifest (the compiled baseline is then older than the stored ratchets), or when a signed manifest tries to revive a kill or lower the floor. Resetting the store would discard genuine ratchets too and could revive killed suites. So never reset automatically: fetch the latest manifest first, and reset only after out-of-band confirmation.

  Three kinds of tampering can't be detected. Deleting stored state falls back to the compiled baseline. Replacing it with an older but genuinely signed state (with that state's own ratchets) rolls the device back to that manifest until its next fetch. Removing individual ratchets while keeping the current manifest lets a loosening that manifest (or a later one) attempted take effect (`testDeletingRatchetsLetsAnIgnoredRevivalTakeEffectUndetected`).
- **A stolen signing key can still do damage.** It can re-rank or deprecate suites, which moves *new* seals and records to a weaker permitted suite until the next honest manifest. It can also kill the hybrid suite: that is permanent, and stored records under it are then re-wrapped down to the best remaining suite (classical, with `compiledFloor: .classical`). The compiled floor is the only guard against both, so ship `.hybridPostQuantum` once every peer supports it. A re-rank or deprecation alone can't downgrade stored records, and the key can't revive a kill or lower the floor on a device that has already seen them.
- **Forward compatibility is conservative.** A status this build doesn't know makes that suite unusable (not killed); a `minimumClass` it doesn't know is treated as the strictest class it knows, and because the floor is a ratchet that is permanent on the device, even after it updates to a build that knows the class. So a server must only introduce classes stronger than `hybrid-pq`, and must never send an unknown class to clients it still needs on classical. New suite ids are simply skipped until a build registers them. A newer server can therefore always reach old clients with kills, but a genuinely new security class only takes effect in builds that know it.
- **Keys aren't persisted or zeroised.** `SuitePrivateKey` is plain `Data` in memory. Store it in the Keychain, ideally wrapped by a Secure Enclave key.
- **Each migration window reads every record** to report an exact `remaining` count. That's fine for thousands of records. For millions, add a "needs migration" index to your store.

## Using it

```swift
.package(url: "https://github.com/rajatslakhina/crypto-agile-pq-key-exchange-kit.git", from: "1.10.0")
```

```swift
import CryptoAgility

// Compiled into the app: the signing identity and a baseline manifest.
let engine = try PolicyEngine(
    trustAnchors: [try ManifestTrustAnchor(ed25519PublicKey: ed25519Key, mldsa65PublicKey: mldsaKey)],
    baseline: bundledManifest,
    compiledFloor: .classical,
    store: keychainBackedStore            // your PolicyStateStore
)

// When the server publishes a new manifest:
_ = try await engine.accept(downloadedManifest)
let policy = await engine.effectivePolicy()

// Sending:
let envelope = try EnvelopeSealer().seal(message, to: recipientBundle, policy: policy)
// Receiving:
let opened = try EnvelopeOpener().open(envelope, with: myKeyring, policy: policy)

// Data at rest: create ONE migrator for the app's lifetime (its single-flight guard is per instance)…
let migrator = RewrapMigrator(store: myRecordStore, protector: RecordProtector(keyring: deviceKeyring))
// …and in your BGProcessingTask launch handler (`task` is the BGProcessingTask):
let window = Task {
    // One isolated read, taken when the window starts: the current policy plus only the
    // kills the signed manifest asserts (unsigned stored tombstones never move data down).
    let inputs = await engine.migrationInputs()
    return try await migrator.runWindow(policy: inputs.policy, killed: inputs.killed, budget: 200)
}
task.expirationHandler = { window.cancel() }
// ...await `window.value`, then call task.setTaskCompleted(success:).
```

## Verification

- `swift build -Xswiftc -warnings-as-errors` and `swift test -Xswiftc -warnings-as-errors` on a clean tree: **125 tests, 0 failures** (110 in `CryptoAgilityTests`, 15 in `CryptoAgilityUITests`). Run locally with Xcode 27.2 / Swift 6.4.2 on macOS 27.2.1.
- `xcodebuild -scheme CryptoAgility-Package -destination 'generic/platform=iOS Simulator' build` succeeds, locally and in CI.
- CI: [GitHub Actions](https://github.com/rajatslakhina/crypto-agile-pq-key-exchange-kit/actions) runs two jobs on `macos-26` for every push to `main` and every pull request: `swift build` + `swift test` with warnings as errors (the full 125 tests), and an `xcodebuild` build for the iOS Simulator. The workflow uses the runner image's default Xcode, and each run's log records which one.

## License

MIT
