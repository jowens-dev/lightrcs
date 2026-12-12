package io.lightrcs.mls

import java.math.BigInteger
import java.security.SecureRandom
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Persisted bundle returned by [BouncyCastleMlsEngine.generateKeyPackagesWithSecrets] so
 * `RcsRuntime` can wrap [privateMaterialBlob] via `KeyMaterialStore` and store it in Room
 * `mls_key_packages` across process restarts / LMK kills.
 */
data class GeneratedKeyPackageRecord(
    val refHashHex: String,
    val publicPackageBytes: ByteArray,
    val privateMaterialBlob: ByteArray,
    val expiresAtMs: Long,
) {
    /** Overwrites [privateMaterialBlob] in memory once wrapped for at-rest storage. */
    fun zeroizePrivateMaterial() {
        privateMaterialBlob.fill(0)
    }

    override fun equals(other: Any?): Boolean =
        other is GeneratedKeyPackageRecord &&
            refHashHex == other.refHashHex &&
            publicPackageBytes.contentEquals(other.publicPackageBytes) &&
            privateMaterialBlob.contentEquals(other.privateMaterialBlob) &&
            expiresAtMs == other.expiresAtMs

    override fun hashCode(): Int {
        var result = refHashHex.hashCode()
        result = 31 * result + publicPackageBytes.contentHashCode()
        result = 31 * result + privateMaterialBlob.contentHashCode()
        result = 31 * result + expiresAtMs.hashCode()
        return result
    }
}

/**
 * Phase 1 LAB-ONLY pure-Kotlin RFC 9420 MLS engine implementing [MlsEngine] for
 * Cipher Suite `0x0001` (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`) and `BasicCredential`.
 *
 * Built exclusively on `org.bouncycastle.crypto.*` lightweight primitives (never registers a JCA
 * `BouncyCastleProvider`). Production GSMA UP 3.0 `RCC.16` (suite `0x0002` P-256 + X.509v3 PKI)
 * swaps in an audited native Rust implementation behind the identical [MlsEngine] interface.
 */
class BouncyCastleMlsEngine(
    private val secureRandom: SecureRandom = SecureRandom(),
    private val clockSeconds: () -> Long = { System.currentTimeMillis() / 1000L },
) : MlsEngine {

    override val tier: MlsEngineTier = MlsEngineTier.LAB_EXPERIMENTAL_JVM
    override val cipherSuiteId: Int = MlsCrypto.CIPHER_SUITE_ID

    private val mutex = Mutex()

    private var identity: IdentityState? = null
    private val pendingKeyPackages = mutableMapOf<String, PendingKeyPackageSecrets>()
    private val groups = mutableMapOf<String, GroupRecord>()
    private val stagedExternalJoins = mutableMapOf<String, PendingCommitState>()
    private val externalPsks = mutableMapOf<String, ByteArray>()
    private val resumptionPsks = mutableMapOf<String, ByteArray>()

    // -------------------------------------------------------------------------
    // MlsEngine interface implementation
    // -------------------------------------------------------------------------

    override suspend fun initIdentity(
        sipUri: String,
        x509ChainDer: List<ByteArray>,
    ): ByteArray = mutex.withLock {
        require(sipUri.isNotBlank()) { "sipUri must not be blank" }
        identity?.zeroize()
        val sigKeyPair = MlsCrypto.generateSignatureKeyPair(secureRandom)
        val copiedChain = x509ChainDer.map { it.copyOf() }
        identity = IdentityState(
            sipUri = sipUri,
            signatureKeyPair = sigKeyPair,
            x509ChainDer = copiedChain,
        )
        sigKeyPair.publicKey.copyOf()
    }

    override suspend fun generateKeyPackages(count: Int): List<ByteArray> {
        val records = generateKeyPackagesWithSecrets(count)
        return records.map { rec ->
            rec.zeroizePrivateMaterial()
            rec.publicPackageBytes
        }
    }

    /**
     * Generates [count] signed RFC 9420 `KeyPackage` messages, stores their one-time private keys
     * in memory, and returns each package along with its serialized [GeneratedKeyPackageRecord.privateMaterialBlob]
     * (`initPrivKey || leafEncPrivKey || refHash`) and [GeneratedKeyPackageRecord.expiresAtMs] for
     * wrapped persistence in Room `mls_key_packages`.
     */
    suspend fun generateKeyPackagesWithSecrets(count: Int): List<GeneratedKeyPackageRecord> = mutex.withLock {
        val id = requireIdentity()
        require(count in 1..MAX_KEY_PACKAGE_BATCH) {
            "KeyPackage count must be in 1..$MAX_KEY_PACKAGE_BATCH, got $count"
        }
        val now = clockSeconds()
        val notAfterSec = now + DEFAULT_KEY_PACKAGE_TTL_SECONDS
        val lifetime = Lifetime(
            notBefore = (now - LIFETIME_SKEW_SECONDS).coerceAtLeast(0L),
            notAfter = notAfterSec,
        )
        val expiresAtMs = notAfterSec * 1000L
        val records = ArrayList<GeneratedKeyPackageRecord>(count)
        repeat(count) {
            val initKeyPair = MlsCrypto.generateHpkeKeyPair(secureRandom)
            val leafEncKeyPair = MlsCrypto.generateHpkeKeyPair(secureRandom)
            val leafNode = buildSignedLeafNode(
                encryptionPublicKey = leafEncKeyPair.publicKey,
                signatureKeyPair = id.signatureKeyPair,
                credential = Credential.Basic(id.sipUri.encodeToByteArray()),
                source = LeafNodeSource.KeyPackage(lifetime),
                groupId = null,
                leafIndex = null,
            )
            val keyPackage = buildSignedKeyPackage(
                initPublicKey = initKeyPair.publicKey,
                leafNode = leafNode,
                signatureKeyPair = id.signatureKeyPair,
            )
            val rawKpBytes = keyPackage.encode()
            val refHash = MlsCrypto.makeKeyPackageRef(rawKpBytes)
            val refHex = refHash.toHex()
            val privateBlob = MlsTlsCodec.encode(128) {
                writeUint32(KEY_PACKAGE_BLOB_MAGIC)
                writeUint16(SNAPSHOT_VERSION)
                writeOpaqueVar(initKeyPair.privateKey)
                writeOpaqueVar(leafEncKeyPair.privateKey)
                writeOpaqueVar(refHash)
            }
            pendingKeyPackages[refHex] = PendingKeyPackageSecrets(
                refHash = refHash,
                initKeyPair = initKeyPair,
                leafEncryptionKeyPair = leafEncKeyPair,
                keyPackage = keyPackage,
                rawKeyPackageBytes = rawKpBytes,
            )
            val mlsMessageBytes = wrapMlsMessage(WIRE_FORMAT_KEY_PACKAGE, rawKpBytes)
            records.add(
                GeneratedKeyPackageRecord(
                    refHashHex = refHex,
                    publicPackageBytes = mlsMessageBytes,
                    privateMaterialBlob = privateBlob,
                    expiresAtMs = expiresAtMs,
                )
            )
        }
        records
    }

    /**
     * Restores an unconsumed KeyPackage + its private keys from a persisted
     * [GeneratedKeyPackageRecord.privateMaterialBlob] back into memory (e.g., after Android LMK /
     * process restart). Validates blob format, ref-hash binding, and public-key correspondence.
     *
     * @return the restored KeyPackage `refHashHex`.
     */
    suspend fun restoreKeyPackageFromBlob(
        publicPackageBytes: ByteArray,
        privateMaterialBlob: ByteArray,
    ): String = mutex.withLock {
        val parsed = decodeAndVerifyKeyPackage(publicPackageBytes)
        val computedRefHash = MlsCrypto.makeKeyPackageRef(parsed.rawKeyPackageBytes)

        var initPriv: ByteArray? = null
        var leafEncPriv: ByteArray? = null
        var storedRefHash: ByteArray? = null
        try {
            MlsTlsCodec.decodeExact(privateMaterialBlob) {
                val magic = readUint32()
                if (magic != KEY_PACKAGE_BLOB_MAGIC) {
                    throw MlsCodecException("Invalid KeyPackage private blob magic: 0x${magic.toString(16)}")
                }
                val version = readUint16()
                if (version != SNAPSHOT_VERSION) {
                    throw MlsCodecException("Unsupported KeyPackage private blob version: $version")
                }
                initPriv = readOpaqueVar()
                leafEncPriv = readOpaqueVar()
                storedRefHash = readOpaqueVar()
            }
            if (!MlsCrypto.constantTimeEquals(storedRefHash!!, computedRefHash)) {
                throw MlsValidationException("KeyPackage private blob refHash does not match publicPackageBytes")
            }
            val initKp = MlsCrypto.hpkeKeyPairFromPrivate(initPriv!!)
            val leafEncKp = MlsCrypto.hpkeKeyPairFromPrivate(leafEncPriv!!)
            if (!initKp.publicKey.contentEquals(parsed.keyPackage.initKey)) {
                initKp.zeroize()
                leafEncKp.zeroize()
                throw MlsValidationException("Restored initPrivateKey does not match KeyPackage.init_key")
            }
            if (!leafEncKp.publicKey.contentEquals(parsed.keyPackage.leafNode.encryptionKey)) {
                initKp.zeroize()
                leafEncKp.zeroize()
                throw MlsValidationException("Restored leafEncryptionPrivateKey does not match LeafNode.encryption_key")
            }
            val loadedIdentity = identity
            if (loadedIdentity != null &&
                !parsed.keyPackage.leafNode.signatureKey.contentEquals(loadedIdentity.signatureKeyPair.publicKey)
            ) {
                initKp.zeroize()
                leafEncKp.zeroize()
                throw MlsValidationException("Restored KeyPackage signature_key does not match loaded identity")
            }
            val refHex = computedRefHash.toHex()
            pendingKeyPackages.remove(refHex)?.zeroize()
            pendingKeyPackages[refHex] = PendingKeyPackageSecrets(
                refHash = computedRefHash,
                initKeyPair = initKp,
                leafEncryptionKeyPair = leafEncKp,
                keyPackage = parsed.keyPackage,
                rawKeyPackageBytes = parsed.rawKeyPackageBytes,
            )
            refHex
        } finally {
            initPriv?.fill(0)
            leafEncPriv?.fill(0)
            storedRefHash?.fill(0)
        }
    }

    override suspend fun createGroup(
        groupId: ByteArray,
        peerKeyPackages: List<ByteArray>,
        era: Long,
    ): MlsCommitOutcome = mutex.withLock {
        val id = requireIdentity()
        require(groupId.isNotEmpty()) { "groupId must not be empty" }
        val groupKey = groupId.toHex()
        if (groupKey in groups) {
            throw MlsStateException("Group already exists: $groupKey")
        }

        // Step 1: RFC 9420 §11 — Initialize 1-member group at epoch 0.
        val selfEncKeyPair = MlsCrypto.generateHpkeKeyPair(secureRandom)
        val now = clockSeconds()
        val creatorLeaf = buildSignedLeafNode(
            encryptionPublicKey = selfEncKeyPair.publicKey,
            signatureKeyPair = id.signatureKeyPair,
            credential = Credential.Basic(id.sipUri.encodeToByteArray()),
            source = LeafNodeSource.KeyPackage(
                Lifetime(
                    notBefore = (now - LIFETIME_SKEW_SECONDS).coerceAtLeast(0L),
                    notAfter = now + DEFAULT_KEY_PACKAGE_TTL_SECONDS,
                )
            ),
            groupId = null,
            leafIndex = null,
        )
        val tree = RatchetTree(mutableListOf(RatchetNode.Leaf(creatorLeaf)))
        val privateKeys = mutableMapOf<Int, ByteArray>(
            MlsTreeMath.leafToNode(0) to selfEncKeyPair.privateKey.copyOf()
        )
        selfEncKeyPair.zeroize()

        val initialGroupContext = GroupContext(
            version = MlsCrypto.PROTOCOL_VERSION_MLS10,
            cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
            groupId = groupId.copyOf(),
            epoch = 0L,
            treeHash = tree.rootHash(),
            confirmedTranscriptHash = ByteArray(0),
            extensions = emptyList(),
        )
        val initialEpochSecret = MlsCrypto.randomBytes(MlsCrypto.KDF_NH, secureRandom)
        val epoch0Secrets = MlsKeySchedule.deriveFromEpochSecret(initialEpochSecret)
        initialEpochSecret.fill(0)
        val confirmTag0 = MlsKeySchedule.computeConfirmationTag(
            epoch0Secrets.confirmationKey,
            initialGroupContext.confirmedTranscriptHash,
        )
        val interimTranscript0 = MlsKeySchedule.updateInterimTranscriptHash(
            initialGroupContext.confirmedTranscriptHash,
            confirmTag0,
        )
        val epoch0State = GroupState(
            groupId = groupId.copyOf(),
            era = era,
            selfLeafIndex = 0,
            groupContext = initialGroupContext,
            interimTranscriptHash = interimTranscript0,
            ratchetTree = tree,
            privateKeys = privateKeys,
            epochSecrets = epoch0Secrets,
            secretTree = MlsSecretTree(tree.leafCount, epoch0Secrets.encryptionSecret),
        )

        if (peerKeyPackages.isEmpty()) {
            val groupInfo = buildSignedGroupInfo(
                state = epoch0State,
                confirmationTag = confirmTag0,
                signatureKeyPair = id.signatureKeyPair,
            )
            val groupInfoBytes = wrapMlsMessage(WIRE_FORMAT_GROUP_INFO, groupInfo.encode())
            groups[groupKey] = GroupRecord(active = epoch0State)
            recordResumptionPsk(epoch0State)
            return@withLock MlsCommitOutcome(
                groupId = groupId.copyOf(),
                newEpoch = 0L,
                era = era,
                commitBytes = ByteArray(0),
                welcomeBytes = null,
                groupInfoBytes = groupInfoBytes,
            )
        }

        // Step 2: Add peers and commit epoch 0 -> epoch 1 immediately for group creation.
        val parsedKps = peerKeyPackages.map { decodeAndVerifyKeyPackage(it) }
        val proposals = parsedKps.map { ProposalOrRef.Inline(Proposal.Add(it.keyPackage)) }
        val built = createMemberCommitInternal(
            currentState = epoch0State,
            id = id,
            explicitProposals = proposals,
            includePendingProposals = false,
            forcePath = true,
        )
        epoch0State.zeroize()
        groups[groupKey] = GroupRecord(active = built.nextState)
        recordResumptionPsk(built.nextState)
        built.outcome
    }

    override suspend fun joinFromWelcome(welcomeBytes: ByteArray): ByteArray =
        joinFromWelcomeReturningConsumedRef(welcomeBytes, externalRatchetTreeBytes = null).first

    /**
     * Joins a group from an RFC 9420 `Welcome` message, optionally using an out-of-band
     * serialized `ratchet_tree` vector when the `GroupInfo` omits the `ratchet_tree` extension.
     */
    suspend fun joinFromWelcome(
        welcomeBytes: ByteArray,
        externalRatchetTreeBytes: ByteArray? = null,
    ): ByteArray =
        joinFromWelcomeReturningConsumedRef(welcomeBytes, externalRatchetTreeBytes).first

    /**
     * Joins a group from an RFC 9420 `Welcome` message and returns `(groupId, consumedRefHashHex)`
     * so `RcsRuntime` can atomically delete the consumed `MlsKeyPackageEntity` and persist the new
     * `MlsGroupEntity` inside a single Room `@Transaction`.
     */
    suspend fun joinFromWelcomeReturningConsumedRef(
        welcomeBytes: ByteArray,
        externalRatchetTreeBytes: ByteArray? = null,
    ): Pair<ByteArray, String> = mutex.withLock {
        val welcome = decodeWelcomeMessage(welcomeBytes)
        if (welcome.cipherSuite != MlsCrypto.CIPHER_SUITE_ID) {
            throw MlsValidationException("Unsupported Welcome cipher suite: 0x${welcome.cipherSuite.toString(16)}")
        }

        var matchedSecrets: PendingKeyPackageSecrets? = null
        var matchedEncrypted: EncryptedGroupSecrets? = null
        for (entry in welcome.secrets) {
            val candidate = pendingKeyPackages[entry.newMemberRef.toHex()]
            if (candidate != null) {
                matchedSecrets = candidate
                matchedEncrypted = entry
                break
            }
        }
        val kpSecrets = matchedSecrets
            ?: throw MlsValidationException("No local KeyPackage matches any EncryptedGroupSecrets in Welcome")
        val encGroupSecrets = matchedEncrypted!!

        val groupSecretsBytes = MlsCrypto.decryptWithLabel(
            recipientPrivateKey = kpSecrets.initKeyPair.privateKey,
            label = "Welcome",
            context = welcome.encryptedGroupInfo,
            kemOutput = encGroupSecrets.encryptedGroupSecrets.kemOutput,
            ciphertext = encGroupSecrets.encryptedGroupSecrets.ciphertext,
        )
        val groupSecrets = MlsTlsCodec.decodeExact(groupSecretsBytes) { GroupSecrets.decode(this) }
        groupSecretsBytes.fill(0)

        val resolvedPsks = resolvePsks(groupSecrets.psks)
        val pskSecret = MlsKeySchedule.computePskSecret(resolvedPsks)
        val welcomeSecret = MlsKeySchedule.deriveWelcomeSecret(groupSecrets.joinerSecret, pskSecret)
        val (welcomeKey, welcomeNonce) = MlsKeySchedule.welcomeKeyAndNonce(welcomeSecret)

        val groupInfoBytes = try {
            MlsCrypto.aeadDecrypt(
                key = welcomeKey,
                nonce = welcomeNonce,
                aad = ByteArray(0),
                ciphertext = welcome.encryptedGroupInfo,
            )
        } finally {
            welcomeKey.fill(0)
            welcomeNonce.fill(0)
            welcomeSecret.fill(0)
        }

        val groupInfo = MlsTlsCodec.decodeExact(groupInfoBytes) { GroupInfo.decode(this) }
        val gc = groupInfo.groupContext
        if (gc.version != MlsCrypto.PROTOCOL_VERSION_MLS10 || gc.cipherSuite != MlsCrypto.CIPHER_SUITE_ID) {
            throw MlsValidationException(
                "Unsupported GroupInfo version=${gc.version} or cipherSuite=${gc.cipherSuite}"
            )
        }
        val groupKey = gc.groupId.toHex()
        if (groupKey in groups) {
            throw MlsStateException("Already a member of group $groupKey")
        }

        val treeExtensionData = groupInfo.extensions
            .firstOrNull { it.extensionType == EXTENSION_RATCHET_TREE }
            ?.extensionData
        val rawTreeBytes = treeExtensionData ?: externalRatchetTreeBytes
            ?: throw MlsValidationException("Welcome GroupInfo lacks ratchet_tree extension and no external tree provided")
        val ratchetTree = RatchetTree.decode(rawTreeBytes)

        // Verify signer leaf & GroupInfo signature.
        val signerLeaf = ratchetTree.leafAt(groupInfo.signer)
            ?: throw MlsValidationException("GroupInfo signer leaf ${groupInfo.signer} is blank or out of bounds")
        if (!MlsCrypto.verifyWithLabel(
                publicKey = signerLeaf.signatureKey,
                label = "GroupInfoTBS",
                content = groupInfo.encodeTbs(),
                signature = groupInfo.signature,
            )
        ) {
            throw MlsValidationException("GroupInfo signature verification failed")
        }

        // Verify RatchetTree root hash matches GroupContext.tree_hash.
        val computedTreeHash = ratchetTree.rootHash()
        if (!MlsCrypto.constantTimeEquals(computedTreeHash, gc.treeHash)) {
            throw MlsValidationException("RatchetTree tree_hash mismatch against GroupInfo.GroupContext")
        }

        // Verify all parent hashes in the RatchetTree (RFC 9420 §7.9.2).
        ratchetTree.verifyParentHashes()

        // Locate our leaf node matching our KeyPackage.
        val myLeafIndex = ratchetTree.findLeafIndex { leaf ->
            leaf.encryptionKey.contentEquals(kpSecrets.keyPackage.leafNode.encryptionKey) &&
                leaf.signatureKey.contentEquals(kpSecrets.keyPackage.leafNode.signatureKey)
        } ?: throw MlsValidationException("Joiner leaf node not found in Welcome ratchet tree")

        // Verify our leaf's signature as well.
        verifyLeafNodeSignature(
            leaf = ratchetTree.leafAt(myLeafIndex)!!,
            groupId = gc.groupId,
            leafIndex = myLeafIndex,
        )

        val privateKeys = mutableMapOf<Int, ByteArray>()
        privateKeys[MlsTreeMath.leafToNode(myLeafIndex)] =
            kpSecrets.leafEncryptionKeyPair.privateKey.copyOf()

        // Derive ancestor private keys along the signer's filtered direct path from common ancestor.
        if (groupSecrets.pathSecret != null) {
            val signerNode = MlsTreeMath.leafToNode(groupInfo.signer)
            val myNode = MlsTreeMath.leafToNode(myLeafIndex)
            val commonNode = MlsTreeMath.commonAncestor(signerNode, myNode, ratchetTree.leafCount)
            val signerFilteredDp = ratchetTree.filteredDirectPath(groupInfo.signer)
            val startIdx = signerFilteredDp.indexOfFirst { it.first == commonNode }
            if (startIdx < 0) {
                throw MlsValidationException(
                    "Common ancestor node $commonNode not found on signer's filtered direct path"
                )
            }
            var curPathSecret = groupSecrets.pathSecret.copyOf()
            try {
                for (i in startIdx until signerFilteredDp.size) {
                    val dpNode = signerFilteredDp[i].first
                    val parentNode = ratchetTree.parentAt(dpNode)
                        ?: throw MlsValidationException("Expected non-blank parent node at $dpNode")
                    val nodeSecret = MlsCrypto.deriveSecret(curPathSecret, "node")
                    val derivedKp = MlsCrypto.deriveHpkeKeyPair(nodeSecret)
                    nodeSecret.fill(0)
                    if (!derivedKp.publicKey.contentEquals(parentNode.encryptionKey)) {
                        derivedKp.zeroize()
                        throw MlsValidationException(
                            "Derived HPKE public key mismatch at ancestor node $dpNode during Welcome join"
                        )
                    }
                    privateKeys[dpNode] = derivedKp.privateKey
                    if (i + 1 < signerFilteredDp.size) {
                        val nextPathSecret = MlsCrypto.deriveSecret(curPathSecret, "path")
                        curPathSecret.fill(0)
                        curPathSecret = nextPathSecret
                    }
                }
            } finally {
                curPathSecret.fill(0)
            }
        }

        // Derive epoch key schedule and verify confirmation_tag.
        val gcBytes = gc.encode()
        val epochSecrets = MlsKeySchedule.deriveFromJoinerSecret(
            joinerSecret = groupSecrets.joinerSecret,
            groupContextBytes = gcBytes,
            pskSecret = pskSecret,
        )
        pskSecret.fill(0)
        groupSecrets.zeroize()

        val expectedTag = MlsKeySchedule.computeConfirmationTag(
            epochSecrets.confirmationKey,
            gc.confirmedTranscriptHash,
        )
        if (!MlsCrypto.constantTimeEquals(expectedTag, groupInfo.confirmationTag)) {
            epochSecrets.zeroize()
            throw MlsValidationException("Welcome GroupInfo confirmation_tag verification failed")
        }

        val interimTranscriptHash = MlsKeySchedule.updateInterimTranscriptHash(
            gc.confirmedTranscriptHash,
            groupInfo.confirmationTag,
        )

        // Consume and zeroize the one-time init private key upon successful join!
        val consumedRefHex = kpSecrets.refHash.toHex()
        pendingKeyPackages.remove(consumedRefHex)?.zeroize()

        val joinedState = GroupState(
            groupId = gc.groupId.copyOf(),
            era = 1L,
            selfLeafIndex = myLeafIndex,
            groupContext = gc,
            interimTranscriptHash = interimTranscriptHash,
            ratchetTree = ratchetTree,
            privateKeys = privateKeys,
            epochSecrets = epochSecrets,
            secretTree = MlsSecretTree(ratchetTree.leafCount, epochSecrets.encryptionSecret),
        )
        groups[groupKey] = GroupRecord(active = joinedState)
        recordResumptionPsk(joinedState)
        gc.groupId.copyOf() to consumedRefHex
    }

    override suspend fun externalJoin(groupInfoBytes: ByteArray): MlsCommitOutcome = mutex.withLock {
        val id = requireIdentity()
        val groupInfo = decodeGroupInfoMessage(groupInfoBytes)
        val gc = groupInfo.groupContext
        if (gc.version != MlsCrypto.PROTOCOL_VERSION_MLS10 || gc.cipherSuite != MlsCrypto.CIPHER_SUITE_ID) {
            throw MlsValidationException("Unsupported GroupInfo version/cipher suite for externalJoin")
        }
        val groupKey = gc.groupId.toHex()
        if (groupKey in groups) {
            throw MlsStateException("Already a member of group $groupKey")
        }

        val rawTreeBytes = groupInfo.extensions
            .firstOrNull { it.extensionType == EXTENSION_RATCHET_TREE }
            ?.extensionData
            ?: throw MlsValidationException("GroupInfo missing ratchet_tree extension for externalJoin")
        val externalPubExtBytes = groupInfo.extensions
            .firstOrNull { it.extensionType == EXTENSION_EXTERNAL_PUB }
            ?.extensionData
            ?: throw MlsValidationException("GroupInfo missing external_pub extension for externalJoin")
        val externalPub = MlsTlsCodec.decodeExact(externalPubExtBytes) { readOpaqueVar() }

        val workingTree = RatchetTree.decode(rawTreeBytes)
        val signerLeaf = workingTree.leafAt(groupInfo.signer)
            ?: throw MlsValidationException("GroupInfo signer leaf ${groupInfo.signer} is blank")
        if (!MlsCrypto.verifyWithLabel(
                publicKey = signerLeaf.signatureKey,
                label = "GroupInfoTBS",
                content = groupInfo.encodeTbs(),
                signature = groupInfo.signature,
            )
        ) {
            throw MlsValidationException("GroupInfo signature invalid in externalJoin")
        }
        if (!MlsCrypto.constantTimeEquals(workingTree.rootHash(), gc.treeHash)) {
            throw MlsValidationException("GroupInfo tree_hash mismatch in externalJoin")
        }
        workingTree.verifyParentHashes()

        // RFC 9420 §8.3: Derive external init_secret + kem_output via HPKE export.
        val (kemOutput, externalInitSecret) = MlsCrypto.hpkeSetupBaseSExport(externalPub)

        // RFC 9420 §12.4.1 / §12.4.3.2: Assign joiner to leftmost blank leaf (extending tree if full).
        val joinerLeafIndex = workingTree.allocateLeafSlot()
        val workingPrivKeys = mutableMapOf<Int, ByteArray>()

        // Compute interim transcript hash from GroupInfo's confirmed_transcript_hash + confirmation_tag.
        val prevInterimTranscript = MlsKeySchedule.updateInterimTranscriptHash(
            gc.confirmedTranscriptHash,
            groupInfo.confirmationTag,
        )

        val updateResult = generateUpdatePath(
            tree = workingTree,
            privateKeys = workingPrivKeys,
            selfLeafIndex = joinerLeafIndex,
            id = id,
            groupId = gc.groupId,
            newEpoch = gc.epoch + 1L,
            oldConfirmedTranscriptHash = gc.confirmedTranscriptHash,
            newExtensions = gc.extensions,
            addedLeafIndices = setOf(joinerLeafIndex),
        )

        val commit = Commit(
            proposals = listOf(ProposalOrRef.Inline(Proposal.ExternalInit(kemOutput))),
            path = updateResult.updatePath,
        )
        val framedContent = FramedContent(
            groupId = gc.groupId.copyOf(),
            epoch = gc.epoch,
            sender = Sender.NewMemberCommit,
            authenticatedData = ByteArray(0),
            contentType = CONTENT_TYPE_COMMIT,
            payload = FramedPayload.CommitPayload(commit),
        )
        val framedContentBytes = framedContent.encode()
        val tbs = encodeFramedContentTbs(
            wireFormat = WIRE_FORMAT_PUBLIC_MESSAGE,
            framedContentBytes = framedContentBytes,
            senderType = SENDER_TYPE_NEW_MEMBER_COMMIT,
            groupContext = gc,
        )
        val signature = MlsCrypto.signWithLabel(
            privateKey = id.signatureKeyPair.privateKey,
            label = "FramedContentTBS",
            content = tbs,
        )
        val newConfirmedTranscript = MlsKeySchedule.updateConfirmedTranscriptHash(
            prevInterimTranscriptHash = prevInterimTranscript,
            wireFormat = WIRE_FORMAT_PUBLIC_MESSAGE,
            framedContentBytes = framedContentBytes,
            signature = signature,
        )
        val newGroupContext = GroupContext(
            version = MlsCrypto.PROTOCOL_VERSION_MLS10,
            cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
            groupId = gc.groupId.copyOf(),
            epoch = gc.epoch + 1L,
            treeHash = workingTree.rootHash(),
            confirmedTranscriptHash = newConfirmedTranscript,
            extensions = gc.extensions,
        )
        val newEpochSecrets = MlsKeySchedule.deriveEpochSecrets(
            prevInitSecret = externalInitSecret,
            commitSecret = updateResult.commitSecret,
            groupContextBytes = newGroupContext.encode(),
        )
        externalInitSecret.fill(0)
        updateResult.zeroizeSecrets()

        val confirmationTag = MlsKeySchedule.computeConfirmationTag(
            newEpochSecrets.confirmationKey,
            newConfirmedTranscript,
        )
        val newInterimTranscript = MlsKeySchedule.updateInterimTranscriptHash(
            newConfirmedTranscript,
            confirmationTag,
        )

        val authData = FramedContentAuthData(signature = signature, confirmationTag = confirmationTag)
        val publicMessage = PublicMessage(
            content = framedContent,
            auth = authData,
            membershipTag = null,
        )
        val commitWireBytes = wrapMlsMessage(WIRE_FORMAT_PUBLIC_MESSAGE, publicMessage.encode())

        val stagedState = GroupState(
            groupId = gc.groupId.copyOf(),
            era = 1L,
            selfLeafIndex = joinerLeafIndex,
            groupContext = newGroupContext,
            interimTranscriptHash = newInterimTranscript,
            ratchetTree = workingTree,
            privateKeys = workingPrivKeys,
            epochSecrets = newEpochSecrets,
            secretTree = MlsSecretTree(workingTree.leafCount, newEpochSecrets.encryptionSecret),
        )
        val newGroupInfo = buildSignedGroupInfo(stagedState, confirmationTag, id.signatureKeyPair)
        val newGroupInfoBytes = wrapMlsMessage(WIRE_FORMAT_GROUP_INFO, newGroupInfo.encode())

        stagedExternalJoins.remove(groupKey)?.zeroize()
        stagedExternalJoins[groupKey] = PendingCommitState(
            nextState = stagedState,
            confirmedEpoch = newGroupContext.epoch,
            isLeaveProposal = false,
        )

        MlsCommitOutcome(
            groupId = gc.groupId.copyOf(),
            newEpoch = newGroupContext.epoch,
            era = 1L,
            commitBytes = commitWireBytes,
            welcomeBytes = null,
            groupInfoBytes = newGroupInfoBytes,
        )
    }

    override suspend fun addMembers(
        groupId: ByteArray,
        peerKeyPackages: List<ByteArray>,
    ): MlsCommitOutcome = mutex.withLock {
        val id = requireIdentity()
        require(peerKeyPackages.isNotEmpty()) { "peerKeyPackages must not be empty" }
        val record = requireActiveGroupRecord(groupId)
        requireNoPendingCommit(record, groupId)

        val parsedKps = peerKeyPackages.map { decodeAndVerifyKeyPackage(it) }
        val proposals = parsedKps.map { ProposalOrRef.Inline(Proposal.Add(it.keyPackage)) }
        val built = createMemberCommitInternal(
            currentState = record.active,
            id = id,
            explicitProposals = proposals,
            includePendingProposals = true,
            forcePath = true,
        )
        record.pending = PendingCommitState(
            nextState = built.nextState,
            confirmedEpoch = built.nextState.epoch,
            isLeaveProposal = false,
        )
        built.outcome
    }

    override suspend fun removeMembers(
        groupId: ByteArray,
        memberUris: List<String>,
    ): MlsCommitOutcome = mutex.withLock {
        val id = requireIdentity()
        require(memberUris.isNotEmpty()) { "memberUris must not be empty" }
        val record = requireActiveGroupRecord(groupId)
        requireNoPendingCommit(record, groupId)

        val state = record.active
        val targetSet = memberUris.toSet()
        val proposals = mutableListOf<ProposalOrRef>()
        val matchedUris = mutableSetOf<String>()

        for (leafIdx in 0 until state.ratchetTree.leafCount) {
            val leaf = state.ratchetTree.leafAt(leafIdx) ?: continue
            val uri = leaf.credentialUri()
            if (uri in targetSet) {
                if (leafIdx == state.selfLeafIndex) {
                    throw MlsValidationException("Cannot commit self-removal; use leaveGroup() instead")
                }
                proposals.add(ProposalOrRef.Inline(Proposal.Remove(leafIdx)))
                matchedUris.add(uri)
            }
        }
        if (proposals.isEmpty()) {
            throw MlsValidationException("None of the specified memberUris exist in group: $memberUris")
        }

        val built = createMemberCommitInternal(
            currentState = state,
            id = id,
            explicitProposals = proposals,
            includePendingProposals = true,
            forcePath = true,
        )
        record.pending = PendingCommitState(
            nextState = built.nextState,
            confirmedEpoch = built.nextState.epoch,
            isLeaveProposal = false,
        )
        built.outcome
    }

    override suspend fun updateSelfLeaf(groupId: ByteArray): MlsCommitOutcome = mutex.withLock {
        val id = requireIdentity()
        val record = requireActiveGroupRecord(groupId)
        requireNoPendingCommit(record, groupId)

        val built = createMemberCommitInternal(
            currentState = record.active,
            id = id,
            explicitProposals = emptyList(),
            includePendingProposals = true,
            forcePath = true,
        )
        record.pending = PendingCommitState(
            nextState = built.nextState,
            confirmedEpoch = built.nextState.epoch,
            isLeaveProposal = false,
        )
        built.outcome
    }

    /**
     * Commits all currently queued proposals for [groupId] (e.g., after receiving a peer's
     * [leaveGroup] `Remove` proposal). Stages the resulting Commit until [mergePendingCommit].
     */
    suspend fun commitPendingProposals(groupId: ByteArray): MlsCommitOutcome = mutex.withLock {
        val id = requireIdentity()
        val record = requireActiveGroupRecord(groupId)
        requireNoPendingCommit(record, groupId)

        val built = createMemberCommitInternal(
            currentState = record.active,
            id = id,
            explicitProposals = emptyList(),
            includePendingProposals = true,
            forcePath = true,
        )
        record.pending = PendingCommitState(
            nextState = built.nextState,
            confirmedEpoch = built.nextState.epoch,
            isLeaveProposal = false,
        )
        built.outcome
    }

    override suspend fun leaveGroup(groupId: ByteArray): MlsCommitOutcome = mutex.withLock {
        val id = requireIdentity()
        val record = requireActiveGroupRecord(groupId)
        requireNoPendingCommit(record, groupId)

        val state = record.active
        // Per RFC 9420 §12.1.3 & §12.2, a leaving member emits a signed Remove(self) Proposal
        // (which remaining members commit to advance the epoch with forward secrecy).
        val removeProposal = Proposal.Remove(state.selfLeafIndex)
        val framedContent = FramedContent(
            groupId = state.groupId.copyOf(),
            epoch = state.epoch,
            sender = Sender.Member(state.selfLeafIndex),
            authenticatedData = ByteArray(0),
            contentType = CONTENT_TYPE_PROPOSAL,
            payload = FramedPayload.ProposalPayload(removeProposal),
        )
        val framedContentBytes = framedContent.encode()
        val tbs = encodeFramedContentTbs(
            wireFormat = WIRE_FORMAT_PRIVATE_MESSAGE,
            framedContentBytes = framedContentBytes,
            senderType = SENDER_TYPE_MEMBER,
            groupContext = state.groupContext,
        )
        val signature = MlsCrypto.signWithLabel(
            privateKey = id.signatureKeyPair.privateKey,
            label = "FramedContentTBS",
            content = tbs,
        )
        val authData = FramedContentAuthData(signature = signature, confirmationTag = null)
        // Encrypt using a copy of secretTree? No — sending consumes one handshake generation cleanly;
        // if rolled back, generation stays monotonic (never reusing a nonce!).
        val wireBytes = encryptPrivateMessage(
            state = state,
            framedContent = framedContent,
            authData = authData,
            isHandshake = true,
        )

        record.pending = PendingCommitState(
            nextState = null,
            confirmedEpoch = state.epoch,
            isLeaveProposal = true,
        )
        MlsCommitOutcome(
            groupId = state.groupId.copyOf(),
            newEpoch = state.epoch,
            era = state.era,
            commitBytes = wireBytes,
            welcomeBytes = null,
            groupInfoBytes = null,
        )
    }

    override suspend fun mergePendingCommit(
        groupId: ByteArray,
        confirmedEpoch: Long,
    ): Unit = mutex.withLock {
        val groupKey = groupId.toHex()

        // Case 1: Promoting a staged externalJoin into active groups.
        val externalPending = stagedExternalJoins[groupKey]
        if (externalPending != null) {
            if (externalPending.confirmedEpoch != confirmedEpoch) {
                throw MlsStateException(
                    "Pending externalJoin epoch mismatch: expected ${externalPending.confirmedEpoch}, got $confirmedEpoch"
                )
            }
            stagedExternalJoins.remove(groupKey)
            val newState = externalPending.nextState!!
            groups[groupKey] = GroupRecord(active = newState)
            recordResumptionPsk(newState)
            return@withLock
        }

        // Case 2: Promoting a staged member Commit or Leave on an existing group.
        val record = groups[groupKey]
            ?: throw MlsStateException("No group found for mergePendingCommit: $groupKey")
        val pending = record.pending
        if (pending == null) {
            // Idempotent no-op if already at confirmedEpoch (e.g. after createGroup).
            if (record.active.epoch == confirmedEpoch) return@withLock
            throw MlsStateException(
                "No pending commit for group $groupKey (activeEpoch=${record.active.epoch}, confirmedEpoch=$confirmedEpoch)"
            )
        }
        if (pending.confirmedEpoch != confirmedEpoch) {
            throw MlsStateException(
                "Pending commit epoch mismatch for group $groupKey: expected ${pending.confirmedEpoch}, got $confirmedEpoch"
            )
        }
        record.pending = null
        if (pending.isLeaveProposal) {
            record.active.zeroize()
            groups.remove(groupKey)
            return@withLock
        }
        val promoted = pending.nextState!!
        record.active.zeroize()
        record.active = promoted
        recordResumptionPsk(promoted)
    }

    override suspend fun rollbackPendingCommit(groupId: ByteArray): Unit = mutex.withLock {
        val groupKey = groupId.toHex()
        stagedExternalJoins.remove(groupKey)?.zeroize()
        val record = groups[groupKey] ?: return@withLock
        record.pending?.zeroize()
        record.pending = null
    }

    override suspend fun resetGroup(groupId: ByteArray): Unit = mutex.withLock {
        val groupKey = groupId.toHex()
        stagedExternalJoins.remove(groupKey)?.zeroize()
        val removed = groups.remove(groupKey)
        removed?.zeroize()
        Unit
    }

    override suspend fun encryptApplicationMessage(
        groupId: ByteArray,
        contentType: String,
        plaintext: ByteArray,
    ): MlsCiphertext = mutex.withLock {
        val id = requireIdentity()
        require(contentType.isNotBlank() && '\r' !in contentType && '\n' !in contentType) {
            "Invalid MIME contentType: $contentType"
        }
        val record = requireActiveGroupRecord(groupId)
        requireNoPendingCommit(record, groupId)

        val state = record.active
        val appPayload = encodeMimeApplicationPayload(contentType, plaintext)
        val framedContent = FramedContent(
            groupId = state.groupId.copyOf(),
            epoch = state.epoch,
            sender = Sender.Member(state.selfLeafIndex),
            authenticatedData = ByteArray(0),
            contentType = CONTENT_TYPE_APPLICATION,
            payload = FramedPayload.ApplicationPayload(appPayload),
        )
        val framedContentBytes = framedContent.encode()
        val tbs = encodeFramedContentTbs(
            wireFormat = WIRE_FORMAT_PRIVATE_MESSAGE,
            framedContentBytes = framedContentBytes,
            senderType = SENDER_TYPE_MEMBER,
            groupContext = state.groupContext,
        )
        val signature = MlsCrypto.signWithLabel(
            privateKey = id.signatureKeyPair.privateKey,
            label = "FramedContentTBS",
            content = tbs,
        )
        val authData = FramedContentAuthData(signature = signature, confirmationTag = null)
        val wireBytes = encryptPrivateMessage(
            state = state,
            framedContent = framedContent,
            authData = authData,
            isHandshake = false,
        )

        MlsCiphertext(
            groupId = state.groupId.copyOf(),
            epoch = state.epoch,
            era = state.era,
            mlsOpaqueToken = null,
            wireBytes = wireBytes,
        )
    }

    override suspend fun processIncomingMessage(wireBytes: ByteArray): MlsProcessOutcome = mutex.withLock {
        if (wireBytes.size < 4) {
            throw MlsCodecException("MLSMessage too short: ${wireBytes.size} bytes")
        }
        val (wireFormat, bodyBytes) = unwrapMlsMessage(wireBytes)
        return@withLock when (wireFormat) {
            WIRE_FORMAT_PRIVATE_MESSAGE -> processPrivateMessage(bodyBytes)
            WIRE_FORMAT_PUBLIC_MESSAGE -> processPublicMessage(bodyBytes)
            else -> throw MlsValidationException(
                "Unsupported MLSMessage wire_format for processIncomingMessage: 0x${wireFormat.toString(16)}"
            )
        }
    }

    override suspend fun exportSafetyNumber(groupId: ByteArray): String = mutex.withLock {
        val record = requireActiveGroupRecord(groupId)
        val exported = MlsKeySchedule.mlsExporter(
            exporterSecret = record.active.epochSecrets.exporterSecret,
            label = SAFETY_NUMBER_EXPORTER_LABEL,
            context = groupId,
            length = MlsCrypto.KDF_NH,
        )
        val unsigned = BigInteger(1, exported)
        exported.fill(0)
        val digits = unsigned.mod(TEN_POW_60).toString().padStart(60, '0')
        digits.chunked(5).joinToString(" ")
    }

    override suspend fun zeroizeInMemoryKeys() = mutex.withLock {
        identity?.zeroize()
        identity = null
        for (kp in pendingKeyPackages.values) {
            kp.zeroize()
        }
        pendingKeyPackages.clear()
        for (record in groups.values) {
            record.zeroize()
        }
        groups.clear()
        for (staged in stagedExternalJoins.values) {
            staged.zeroize()
        }
        stagedExternalJoins.clear()
        for (psk in externalPsks.values) {
            psk.fill(0)
        }
        externalPsks.clear()
        for (psk in resumptionPsks.values) {
            psk.fill(0)
        }
        resumptionPsks.clear()
    }

    // -------------------------------------------------------------------------
    // Snapshot persistence, diagnostics, and RFC 9420 test-vector helpers
    // -------------------------------------------------------------------------

    /**
     * Exports the full state of [groupId] (epoch, ratchet tree, private keys, epoch secrets,
     * secret tree ratchets, pending proposals, and optional pending commit) as a binary blob
     * ready to be AEAD-wrapped via `KeyMaterialStore` and persisted into Room `mls_groups`.
     */
    suspend fun exportGroupState(groupId: ByteArray): ByteArray = mutex.withLock {
        val record = requireActiveGroupRecord(groupId)
        MlsTlsCodec.encode(512) {
            writeUint32(SNAPSHOT_MAGIC)
            writeUint16(SNAPSHOT_VERSION)
            record.active.encode(this)
            writeOptional(record.pending != null) {
                val p = record.pending!!
                writeUint64(p.confirmedEpoch)
                writeUint8(if (p.isLeaveProposal) 1 else 0)
                writeOptional(p.nextState != null) {
                    p.nextState!!.encode(this)
                }
            }
        }
    }

    /**
     * Restores a persisted group state blob previously produced by [exportGroupState].
     * Verifies snapshot magic, version, and exact [groupId] match before installing.
     */
    suspend fun importGroupState(groupId: ByteArray, blob: ByteArray) = mutex.withLock {
        val record = MlsTlsCodec.decodeExact(blob) {
            val magic = readUint32()
            if (magic != SNAPSHOT_MAGIC) {
                throw MlsCodecException("Invalid group snapshot magic: 0x${magic.toString(16)}")
            }
            val version = readUint16()
            if (version != SNAPSHOT_VERSION) {
                throw MlsCodecException("Unsupported group snapshot version: $version")
            }
            val active = GroupState.decode(this)
            if (!active.groupId.contentEquals(groupId)) {
                active.zeroize()
                throw MlsValidationException("Snapshot groupId does not match requested groupId")
            }
            val pending = readOptional { r ->
                val confirmedEpoch = r.readUint64()
                val isLeave = when (val f = r.readUint8()) {
                    0 -> false
                    1 -> true
                    else -> throw MlsCodecException("Invalid pending leave flag: $f")
                }
                val nextState = r.readOptional { nr -> GroupState.decode(nr) }
                PendingCommitState(nextState, confirmedEpoch, isLeave)
            }
            GroupRecord(active = active, pending = pending)
        }
        val key = groupId.toHex()
        groups.remove(key)?.zeroize()
        groups[key] = record
        recordResumptionPsk(record.active)
    }

    /** Exports the local signing identity for wrapped persistence in `KeyMaterialStore`. */
    suspend fun exportIdentityState(): ByteArray = mutex.withLock {
        val id = requireIdentity()
        MlsTlsCodec.encode(128) {
            writeUint32(IDENTITY_SNAPSHOT_MAGIC)
            writeUint16(SNAPSHOT_VERSION)
            writeOpaqueVar(id.sipUri.encodeToByteArray())
            writeOpaqueVar(id.signatureKeyPair.privateKey)
            writeUint32(id.x509ChainDer.size)
            for (cert in id.x509ChainDer) {
                writeOpaqueVar(cert)
            }
        }
    }

    /** Restores a signing identity previously exported via [exportIdentityState]. */
    suspend fun importIdentityState(blob: ByteArray): ByteArray = mutex.withLock {
        val restored = MlsTlsCodec.decodeExact(blob) {
            val magic = readUint32()
            if (magic != IDENTITY_SNAPSHOT_MAGIC) {
                throw MlsCodecException("Invalid identity snapshot magic: 0x${magic.toString(16)}")
            }
            val version = readUint16()
            if (version != SNAPSHOT_VERSION) {
                throw MlsCodecException("Unsupported identity snapshot version: $version")
            }
            val uri = readOpaqueVar().decodeToString()
            val sigPriv = readOpaqueVar()
            val chainLen = readUint32Int()
            if (chainLen > 16) throw MlsCodecException("Excessive X.509 chain length: $chainLen")
            val chain = List(chainLen) { readOpaqueVar() }
            val keyPair = MlsCrypto.signatureKeyPairFromPrivate(sigPriv)
            sigPriv.fill(0)
            IdentityState(uri, keyPair, chain)
        }
        identity?.zeroize()
        identity = restored
        restored.signatureKeyPair.publicKey.copyOf()
    }

    /** Exports a freshly signed RFC 9420 `GroupInfo` (with `ratchet_tree` + `external_pub`) for [groupId]. */
    suspend fun exportGroupInfo(groupId: ByteArray): ByteArray = mutex.withLock {
        val id = requireIdentity()
        val record = requireActiveGroupRecord(groupId)
        val state = record.active
        val confirmTag = MlsKeySchedule.computeConfirmationTag(
            state.epochSecrets.confirmationKey,
            state.groupContext.confirmedTranscriptHash,
        )
        val groupInfo = buildSignedGroupInfo(state, confirmTag, id.signatureKeyPair)
        wrapMlsMessage(WIRE_FORMAT_GROUP_INFO, groupInfo.encode())
    }

    /** Registers an external pre-shared key (used for RFC 9420 §8.4 PSK Welcomes & vectors). */
    suspend fun registerExternalPsk(pskId: ByteArray, pskValue: ByteArray) = mutex.withLock {
        externalPsks[pskId.toHex()] = pskValue.copyOf()
    }

    /**
     * Imports a pre-generated KeyPackage + its private keys (for RFC 9420 `passive-client-welcome`
     * vector verification and KeyPackage restoration from persistent storage).
     */
    suspend fun importKeyPackageSecrets(
        keyPackageBytes: ByteArray,
        initPrivateKey: ByteArray,
        leafEncryptionPrivateKey: ByteArray,
        signaturePrivateKey: ByteArray,
    ): ByteArray = mutex.withLock {
        val parsed = decodeAndVerifyKeyPackage(keyPackageBytes)
        val refHash = MlsCrypto.makeKeyPackageRef(parsed.rawKeyPackageBytes)
        val initKp = MlsCrypto.hpkeKeyPairFromPrivate(initPrivateKey)
        val leafEncKp = MlsCrypto.hpkeKeyPairFromPrivate(leafEncryptionPrivateKey)
        val sigKp = MlsCrypto.signatureKeyPairFromPrivate(signaturePrivateKey)
        if (!initKp.publicKey.contentEquals(parsed.keyPackage.initKey)) {
            initKp.zeroize()
            leafEncKp.zeroize()
            sigKp.zeroize()
            throw MlsValidationException("Imported initPrivateKey does not match KeyPackage.init_key")
        }
        if (!leafEncKp.publicKey.contentEquals(parsed.keyPackage.leafNode.encryptionKey)) {
            initKp.zeroize()
            leafEncKp.zeroize()
            sigKp.zeroize()
            throw MlsValidationException("Imported leafEncryptionPrivateKey does not match LeafNode.encryption_key")
        }
        identity?.zeroize()
        identity = IdentityState(
            sipUri = parsed.keyPackage.leafNode.credentialUri(),
            signatureKeyPair = sigKp,
            x509ChainDer = emptyList(),
        )
        pendingKeyPackages[refHash.toHex()] = PendingKeyPackageSecrets(
            refHash = refHash,
            initKeyPair = initKp,
            leafEncryptionKeyPair = leafEncKp,
            keyPackage = parsed.keyPackage,
            rawKeyPackageBytes = parsed.rawKeyPackageBytes,
        )
        refHash.copyOf()
    }

    /** Returns the current active epoch for [groupId], or `null` if unknown. */
    suspend fun getGroupEpoch(groupId: ByteArray): Long? = mutex.withLock {
        groups[groupId.toHex()]?.active?.epoch
    }

    /** Returns the current RFC 9420 §8.7 `epoch_authenticator` for [groupId], or `null` if unknown. */
    suspend fun getEpochAuthenticator(groupId: ByteArray): ByteArray? = mutex.withLock {
        groups[groupId.toHex()]?.active?.epochSecrets?.epochAuthenticator?.copyOf()
    }

    /** Returns the list of non-blank member credential URIs currently in [groupId]. */
    suspend fun getGroupMemberUris(groupId: ByteArray): List<String> = mutex.withLock {
        val state = groups[groupId.toHex()]?.active ?: return@withLock emptyList()
        buildList {
            for (i in 0 until state.ratchetTree.leafCount) {
                state.ratchetTree.leafAt(i)?.let { add(it.credentialUri()) }
            }
        }
    }

    /** Returns true if an unmerged pending commit exists for [groupId]. */
    suspend fun hasPendingCommit(groupId: ByteArray): Boolean = mutex.withLock {
        val key = groupId.toHex()
        key in stagedExternalJoins || groups[key]?.pending != null
    }

    /** Returns true if identity keys are currently loaded in memory (false after [zeroizeInMemoryKeys]). */
    suspend fun hasIdentityLoaded(): Boolean = mutex.withLock { identity != null }

    // -------------------------------------------------------------------------
    // Internal Commit Creation
    // -------------------------------------------------------------------------

    private data class BuiltCommit(
        val nextState: GroupState,
        val outcome: MlsCommitOutcome,
    )

    private fun createMemberCommitInternal(
        currentState: GroupState,
        id: IdentityState,
        explicitProposals: List<ProposalOrRef>,
        includePendingProposals: Boolean,
        forcePath: Boolean,
    ): BuiltCommit {
        val workingTree = currentState.ratchetTree.copyDeep()
        val workingPrivKeys = currentState.privateKeys.mapValuesTo(mutableMapOf()) { it.value.copyOf() }

        val allProposalOrRefs = mutableListOf<ProposalOrRef>()
        val resolvedProposals = mutableListOf<ResolvedProposal>()

        if (includePendingProposals) {
            for (queued in currentState.pendingProposals.values) {
                // Skip self-removal proposals targeting the committer (RFC 9420 §12.2).
                val p = queued.proposal
                if (p is Proposal.Remove && p.removedLeafIndex == currentState.selfLeafIndex) continue
                allProposalOrRefs.add(ProposalOrRef.Reference(queued.proposalRef.copyOf()))
                resolvedProposals.add(ResolvedProposal(queued.senderLeafIndex, p))
            }
        }
        for (por in explicitProposals) {
            when (por) {
                is ProposalOrRef.Inline -> {
                    allProposalOrRefs.add(por)
                    resolvedProposals.add(ResolvedProposal(currentState.selfLeafIndex, por.proposal))
                }
                is ProposalOrRef.Reference -> {
                    val q = currentState.pendingProposals[por.proposalRef.toHex()]
                        ?: throw MlsValidationException("Referenced proposal not found in pending queue")
                    allProposalOrRefs.add(por)
                    resolvedProposals.add(ResolvedProposal(q.senderLeafIndex, q.proposal))
                }
            }
        }

        val applied = applyProposalsToTree(
            tree = workingTree,
            privateKeys = workingPrivKeys,
            currentExtensions = currentState.groupContext.extensions,
            proposals = resolvedProposals,
            selfLeafIndex = currentState.selfLeafIndex,
            committerLeafIndex = currentState.selfLeafIndex,
        )

        val pathRequired = forcePath || allProposalOrRefs.isEmpty() || applied.pathRequired
        val updateResult = if (pathRequired) {
            generateUpdatePath(
                tree = workingTree,
                privateKeys = workingPrivKeys,
                selfLeafIndex = currentState.selfLeafIndex,
                id = id,
                groupId = currentState.groupId,
                newEpoch = currentState.epoch + 1L,
                oldConfirmedTranscriptHash = currentState.groupContext.confirmedTranscriptHash,
                newExtensions = applied.newExtensions,
                addedLeafIndices = applied.addedLeafIndices,
            )
        } else {
            null
        }

        val commit = Commit(
            proposals = allProposalOrRefs,
            path = updateResult?.updatePath,
        )
        val framedContent = FramedContent(
            groupId = currentState.groupId.copyOf(),
            epoch = currentState.epoch,
            sender = Sender.Member(currentState.selfLeafIndex),
            authenticatedData = ByteArray(0),
            contentType = CONTENT_TYPE_COMMIT,
            payload = FramedPayload.CommitPayload(commit),
        )
        val framedContentBytes = framedContent.encode()
        val tbs = encodeFramedContentTbs(
            wireFormat = WIRE_FORMAT_PRIVATE_MESSAGE,
            framedContentBytes = framedContentBytes,
            senderType = SENDER_TYPE_MEMBER,
            groupContext = currentState.groupContext,
        )
        val signature = MlsCrypto.signWithLabel(
            privateKey = id.signatureKeyPair.privateKey,
            label = "FramedContentTBS",
            content = tbs,
        )
        val newConfirmedTranscript = MlsKeySchedule.updateConfirmedTranscriptHash(
            prevInterimTranscriptHash = currentState.interimTranscriptHash,
            wireFormat = WIRE_FORMAT_PRIVATE_MESSAGE,
            framedContentBytes = framedContentBytes,
            signature = signature,
        )
        val newGroupContext = GroupContext(
            version = MlsCrypto.PROTOCOL_VERSION_MLS10,
            cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
            groupId = currentState.groupId.copyOf(),
            epoch = currentState.epoch + 1L,
            treeHash = workingTree.rootHash(),
            confirmedTranscriptHash = newConfirmedTranscript,
            extensions = applied.newExtensions,
        )
        val pskResolved = resolvePsks(applied.pskIds)
        val pskSecret = MlsKeySchedule.computePskSecret(pskResolved)
        val commitSecret = updateResult?.commitSecret ?: ByteArray(MlsCrypto.KDF_NH)
        val newEpochSecrets = MlsKeySchedule.deriveEpochSecrets(
            prevInitSecret = currentState.epochSecrets.initSecret,
            commitSecret = commitSecret,
            groupContextBytes = newGroupContext.encode(),
            pskSecret = pskSecret,
        )
        pskSecret.fill(0)

        val confirmationTag = MlsKeySchedule.computeConfirmationTag(
            newEpochSecrets.confirmationKey,
            newConfirmedTranscript,
        )
        val newInterimTranscript = MlsKeySchedule.updateInterimTranscriptHash(
            newConfirmedTranscript,
            confirmationTag,
        )
        val authData = FramedContentAuthData(signature = signature, confirmationTag = confirmationTag)

        // Encrypt Commit PrivateMessage under the current epoch's secret tree.
        val commitWireBytes = encryptPrivateMessage(
            state = currentState,
            framedContent = framedContent,
            authData = authData,
            isHandshake = true,
        )

        val nextState = GroupState(
            groupId = currentState.groupId.copyOf(),
            era = currentState.era,
            selfLeafIndex = currentState.selfLeafIndex,
            groupContext = newGroupContext,
            interimTranscriptHash = newInterimTranscript,
            ratchetTree = workingTree,
            privateKeys = workingPrivKeys,
            epochSecrets = newEpochSecrets,
            secretTree = MlsSecretTree(workingTree.leafCount, newEpochSecrets.encryptionSecret),
        )

        val groupInfo = buildSignedGroupInfo(nextState, confirmationTag, id.signatureKeyPair)
        val groupInfoRawBytes = groupInfo.encode()
        val groupInfoMsgBytes = wrapMlsMessage(WIRE_FORMAT_GROUP_INFO, groupInfoRawBytes)

        val welcomeBytes = if (applied.addedMembers.isNotEmpty()) {
            val (welcomeKey, welcomeNonce) = MlsKeySchedule.welcomeKeyAndNonce(newEpochSecrets.welcomeSecret)
            val encryptedGroupInfo = try {
                MlsCrypto.aeadEncrypt(
                    key = welcomeKey,
                    nonce = welcomeNonce,
                    aad = ByteArray(0),
                    plaintext = groupInfoRawBytes,
                )
            } finally {
                welcomeKey.fill(0)
                welcomeNonce.fill(0)
            }
            val encryptedSecretsList = applied.addedMembers.map { added ->
                val commonPathSecret = if (updateResult != null) {
                    val commonNode = MlsTreeMath.commonAncestor(
                        MlsTreeMath.leafToNode(currentState.selfLeafIndex),
                        MlsTreeMath.leafToNode(added.leafIndex),
                        workingTree.leafCount,
                    )
                    updateResult.pathSecretsByNode[commonNode]?.copyOf()
                } else {
                    null
                }
                val gs = GroupSecrets(
                    joinerSecret = newEpochSecrets.joinerSecret.copyOf(),
                    pathSecret = commonPathSecret,
                    psks = applied.pskIds,
                )
                val gsBytes = gs.encode()
                gs.zeroize()
                val ct = MlsCrypto.encryptWithLabel(
                    recipientPublicKey = added.keyPackage.initKey,
                    label = "Welcome",
                    context = encryptedGroupInfo,
                    plaintext = gsBytes,
                )
                gsBytes.fill(0)
                EncryptedGroupSecrets(
                    newMemberRef = added.keyPackageRef,
                    encryptedGroupSecrets = ct,
                )
            }
            val welcome = Welcome(
                cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
                secrets = encryptedSecretsList,
                encryptedGroupInfo = encryptedGroupInfo,
            )
            wrapMlsMessage(WIRE_FORMAT_WELCOME, welcome.encode())
        } else {
            null
        }

        updateResult?.zeroizeSecrets()

        return BuiltCommit(
            nextState = nextState,
            outcome = MlsCommitOutcome(
                groupId = currentState.groupId.copyOf(),
                newEpoch = nextState.epoch,
                era = nextState.era,
                commitBytes = commitWireBytes,
                welcomeBytes = welcomeBytes,
                groupInfoBytes = groupInfoMsgBytes,
            ),
        )
    }

    private data class UpdatePathBuildResult(
        val updatePath: UpdatePath,
        val commitSecret: ByteArray,
        val pathSecretsByNode: Map<Int, ByteArray>,
    ) {
        fun zeroizeSecrets() {
            commitSecret.fill(0)
            for (ps in pathSecretsByNode.values) {
                ps.fill(0)
            }
        }
    }

    private fun generateUpdatePath(
        tree: RatchetTree,
        privateKeys: MutableMap<Int, ByteArray>,
        selfLeafIndex: Int,
        id: IdentityState,
        groupId: ByteArray,
        newEpoch: Long,
        oldConfirmedTranscriptHash: ByteArray,
        newExtensions: List<MlsExtension>,
        addedLeafIndices: Set<Int>,
    ): UpdatePathBuildResult {
        val selfNode = MlsTreeMath.leafToNode(selfLeafIndex)
        val fullDirectPath = MlsTreeMath.directPath(selfNode, tree.leafCount)
        val filteredDp = tree.filteredDirectPath(selfLeafIndex)

        // 1. Blank all nodes on the sender's direct path and clear old private keys.
        for (dpNode in fullDirectPath) {
            tree.setNode(dpNode, null)
            privateKeys.remove(dpNode)?.fill(0)
        }

        // 2. Sample leaf_secret -> derive new leaf HPKE keypair and sequence of path secrets.
        val leafSecret = MlsCrypto.randomBytes(MlsCrypto.KDF_NH, secureRandom)
        val leafNodeSecret = MlsCrypto.deriveSecret(leafSecret, "node")
        val newLeafHpke = MlsCrypto.deriveHpkeKeyPair(leafNodeSecret)
        leafNodeSecret.fill(0)

        var curPathSecret = MlsCrypto.deriveSecret(leafSecret, "path")
        leafSecret.fill(0)

        val pathSecrets = ArrayList<ByteArray>(filteredDp.size)
        val nodePublicKeys = ArrayList<ByteArray>(filteredDp.size)
        val pathSecretsByNode = mutableMapOf<Int, ByteArray>()

        for (i in filteredDp.indices) {
            val dpNode = filteredDp[i].first
            pathSecrets.add(curPathSecret)
            pathSecretsByNode[dpNode] = curPathSecret
            val nodeSecret = MlsCrypto.deriveSecret(curPathSecret, "node")
            val nodeKp = MlsCrypto.deriveHpkeKeyPair(nodeSecret)
            nodeSecret.fill(0)
            nodePublicKeys.add(nodeKp.publicKey)
            privateKeys[dpNode] = nodeKp.privateKey
            curPathSecret = MlsCrypto.deriveSecret(curPathSecret, "path")
        }
        val commitSecret = curPathSecret

        // 3. Compute parent hashes from root down to leaf (RFC 9420 §7.9).
        var runningParentHash = ByteArray(0)
        for (i in filteredDp.lastIndex downTo 0) {
            val (dpNode, cpNode) = filteredDp[i]
            val pubKey = nodePublicKeys[i]
            tree.setNode(
                dpNode,
                RatchetNode.Parent(
                    ParentNode(
                        encryptionKey = pubKey,
                        parentHash = runningParentHash,
                        unmergedLeaves = emptyList(),
                    )
                ),
            )
            val siblingTreeHash = tree.treeHash(cpNode)
            runningParentHash = computeParentHash(pubKey, runningParentHash, siblingTreeHash)
        }

        // 4. Create & sign the sender's new commit LeafNode with leaf_node_source = commit.
        val newLeafNode = buildSignedLeafNode(
            encryptionPublicKey = newLeafHpke.publicKey,
            signatureKeyPair = id.signatureKeyPair,
            credential = Credential.Basic(id.sipUri.encodeToByteArray()),
            source = LeafNodeSource.Commit(runningParentHash),
            groupId = groupId,
            leafIndex = selfLeafIndex,
        )
        tree.setNode(selfNode, RatchetNode.Leaf(newLeafNode))
        privateKeys.remove(selfNode)?.fill(0)
        privateKeys[selfNode] = newLeafHpke.privateKey

        // 5. Build provisional GroupContext and encrypt path secrets to copath resolutions (excluding new adds).
        val provisionalGc = GroupContext(
            version = MlsCrypto.PROTOCOL_VERSION_MLS10,
            cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
            groupId = groupId.copyOf(),
            epoch = newEpoch,
            treeHash = tree.rootHash(),
            confirmedTranscriptHash = oldConfirmedTranscriptHash.copyOf(),
            extensions = newExtensions,
        )
        val provisionalGcBytes = provisionalGc.encode()

        val updatePathNodes = ArrayList<UpdatePathNode>(filteredDp.size)
        for (i in filteredDp.indices) {
            val cpNode = filteredDp[i].second
            val resNodes = tree.resolution(cpNode, excludeLeaves = addedLeafIndices)
            val encryptedSecrets = resNodes.map { targetNode ->
                val targetPub = tree.encryptionKeyOf(targetNode)
                MlsCrypto.encryptWithLabel(
                    recipientPublicKey = targetPub,
                    label = "UpdatePathNode",
                    context = provisionalGcBytes,
                    plaintext = pathSecrets[i],
                )
            }
            updatePathNodes.add(
                UpdatePathNode(
                    encryptionKey = nodePublicKeys[i],
                    encryptedPathSecret = encryptedSecrets,
                )
            )
        }

        return UpdatePathBuildResult(
            updatePath = UpdatePath(leafNode = newLeafNode, nodes = updatePathNodes),
            commitSecret = commitSecret,
            pathSecretsByNode = pathSecretsByNode,
        )
    }

    // -------------------------------------------------------------------------
    // Internal Message Encryption & Incoming Processing
    // -------------------------------------------------------------------------

    private fun encryptPrivateMessage(
        state: GroupState,
        framedContent: FramedContent,
        authData: FramedContentAuthData,
        isHandshake: Boolean,
    ): ByteArray {
        val genKey = state.secretTree.nextSendKeyAndNonce(state.selfLeafIndex, isHandshake)
        val reuseGuard = MlsCrypto.randomBytes(MlsCrypto.REUSE_GUARD_SIZE, secureRandom)
        val guardedNonce = MlsCrypto.xorReuseGuard(genKey.nonce, reuseGuard)

        val contentAad = encodePrivateContentAad(
            groupId = framedContent.groupId,
            epoch = framedContent.epoch,
            contentType = framedContent.contentType,
            authenticatedData = framedContent.authenticatedData,
        )
        val plaintextContent = MlsTlsCodec.encode {
            framedContent.payload.encode(this)
            authData.encode(this, framedContent.contentType)
            // Zero-length deterministic zero padding (RFC 9420 §6.3.1).
        }
        val ciphertext = try {
            MlsCrypto.aeadEncrypt(
                key = genKey.key,
                nonce = guardedNonce,
                aad = contentAad,
                plaintext = plaintextContent,
            )
        } finally {
            genKey.zeroize()
            guardedNonce.fill(0)
            plaintextContent.fill(0)
        }

        val senderData = MlsTlsCodec.encode(12) {
            writeUint32(state.selfLeafIndex)
            writeUint32(genKey.generation)
            writeBytes(reuseGuard)
        }
        val senderDataAad = encodeSenderDataAad(
            groupId = framedContent.groupId,
            epoch = framedContent.epoch,
            contentType = framedContent.contentType,
        )
        val (sdKey, sdNonce) = MlsKeySchedule.senderDataKeyAndNonce(
            state.epochSecrets.senderDataSecret,
            ciphertext,
        )
        val encryptedSenderData = try {
            MlsCrypto.aeadEncrypt(sdKey, sdNonce, senderDataAad, senderData)
        } finally {
            sdKey.fill(0)
            sdNonce.fill(0)
            senderData.fill(0)
        }

        val privateMessage = PrivateMessage(
            groupId = framedContent.groupId,
            epoch = framedContent.epoch,
            contentType = framedContent.contentType,
            authenticatedData = framedContent.authenticatedData,
            encryptedSenderData = encryptedSenderData,
            ciphertext = ciphertext,
        )
        return wrapMlsMessage(WIRE_FORMAT_PRIVATE_MESSAGE, privateMessage.encode())
    }

    private fun processPrivateMessage(bodyBytes: ByteArray): MlsProcessOutcome {
        val pm = MlsTlsCodec.decodeExact(bodyBytes) { PrivateMessage.decode(this) }
        val groupKey = pm.groupId.toHex()
        val record = groups[groupKey]
            ?: throw MlsValidationException("Received PrivateMessage for unknown group $groupKey")
        val state = record.active
        if (pm.epoch != state.epoch) {
            throw MlsValidationException(
                "PrivateMessage epoch mismatch for group $groupKey: expected ${state.epoch}, got ${pm.epoch}"
            )
        }

        // 1. Decrypt SenderData.
        val (sdKey, sdNonce) = MlsKeySchedule.senderDataKeyAndNonce(
            state.epochSecrets.senderDataSecret,
            pm.ciphertext,
        )
        val senderDataAad = encodeSenderDataAad(pm.groupId, pm.epoch, pm.contentType)
        val senderDataBytes = try {
            MlsCrypto.aeadDecrypt(sdKey, sdNonce, senderDataAad, pm.encryptedSenderData)
        } finally {
            sdKey.fill(0)
            sdNonce.fill(0)
        }
        val senderData = MlsTlsCodec.decodeExact(senderDataBytes) {
            val leafIdx = readUint32Int()
            val gen = readUint32()
            val guard = readFixedBytes(MlsCrypto.REUSE_GUARD_SIZE)
            SenderData(leafIdx, gen, guard)
        }
        val senderLeaf = state.ratchetTree.leafAt(senderData.leafIndex)
            ?: throw MlsValidationException("SenderData references blank or out-of-range leaf ${senderData.leafIndex}")

        // 2. Two-phase SecretTree lookup: peek key/nonce first without mutating ratchet.
        val isHandshake = pm.contentType != CONTENT_TYPE_APPLICATION
        val genKey = state.secretTree.peekReceiveKeyAndNonce(
            leafIndex = senderData.leafIndex,
            isHandshake = isHandshake,
            generation = senderData.generation,
        )
        val guardedNonce = MlsCrypto.xorReuseGuard(genKey.nonce, senderData.reuseGuard)
        val contentAad = encodePrivateContentAad(pm.groupId, pm.epoch, pm.contentType, pm.authenticatedData)
        val decryptedContentBytes = try {
            MlsCrypto.aeadDecrypt(genKey.key, guardedNonce, contentAad, pm.ciphertext)
        } finally {
            genKey.zeroize()
            guardedNonce.fill(0)
        }

        // 3. Parse PrivateMessageContent and strictly validate all-zero padding (RFC 9420 §6.3.1).
        val (payload, authData) = try {
            val reader = MlsTlsReader(decryptedContentBytes)
            val decodedPayload = FramedPayload.decode(reader, pm.contentType)
            val decodedAuth = FramedContentAuthData.decode(reader, pm.contentType)
            val padding = reader.readRemainingBytes()
            for (b in padding) {
                if (b.toInt() != 0) {
                    throw MlsValidationException("Non-zero padding byte detected in PrivateMessageContent")
                }
            }
            decodedPayload to decodedAuth
        } finally {
            decryptedContentBytes.fill(0)
        }

        val framedContent = FramedContent(
            groupId = pm.groupId,
            epoch = pm.epoch,
            sender = Sender.Member(senderData.leafIndex),
            authenticatedData = pm.authenticatedData,
            contentType = pm.contentType,
            payload = payload,
        )
        val framedContentBytes = framedContent.encode()
        val tbs = encodeFramedContentTbs(
            wireFormat = WIRE_FORMAT_PRIVATE_MESSAGE,
            framedContentBytes = framedContentBytes,
            senderType = SENDER_TYPE_MEMBER,
            groupContext = state.groupContext,
        )
        if (!MlsCrypto.verifyWithLabel(
                publicKey = senderLeaf.signatureKey,
                label = "FramedContentTBS",
                content = tbs,
                signature = authData.signature,
            )
        ) {
            throw MlsValidationException("PrivateMessage Ed25519 signature verification failed")
        }

        // 4. Authentication succeeded — advance SecretTree ratchet and burn this generation.
        state.secretTree.markReceiveGenerationConsumed(
            leafIndex = senderData.leafIndex,
            isHandshake = isHandshake,
            generation = senderData.generation,
        )

        return dispatchAuthenticatedContent(
            record = record,
            wireFormat = WIRE_FORMAT_PRIVATE_MESSAGE,
            framedContent = framedContent,
            framedContentBytes = framedContentBytes,
            authData = authData,
            senderUri = senderLeaf.credentialUri(),
        )
    }

    private fun processPublicMessage(bodyBytes: ByteArray): MlsProcessOutcome {
        val pubMsg = MlsTlsCodec.decodeExact(bodyBytes) { PublicMessage.decode(this) }
        val fc = pubMsg.content
        if (fc.contentType == CONTENT_TYPE_APPLICATION) {
            throw MlsValidationException("RFC 9420 forbids application messages in PublicMessage")
        }
        val groupKey = fc.groupId.toHex()
        val record = groups[groupKey]
            ?: throw MlsValidationException("Received PublicMessage for unknown group $groupKey")
        val state = record.active
        if (fc.epoch != state.epoch) {
            throw MlsValidationException(
                "PublicMessage epoch mismatch for group $groupKey: expected ${state.epoch}, got ${fc.epoch}"
            )
        }

        val framedContentBytes = fc.encode()
        val senderType = fc.sender.senderType
        val tbs = encodeFramedContentTbs(
            wireFormat = WIRE_FORMAT_PUBLIC_MESSAGE,
            framedContentBytes = framedContentBytes,
            senderType = senderType,
            groupContext = state.groupContext,
        )

        val verifyKey: ByteArray
        val senderUri: String

        when (val sender = fc.sender) {
            is Sender.Member -> {
                val leaf = state.ratchetTree.leafAt(sender.leafIndex)
                    ?: throw MlsValidationException("PublicMessage sender leaf ${sender.leafIndex} is blank")
                val expectedTag = MlsCrypto.hmacSha256(
                    state.epochSecrets.membershipKey,
                    MlsTlsCodec.encode {
                        writeBytes(tbs)
                        pubMsg.auth.encode(this, fc.contentType)
                    },
                )
                val actualTag = pubMsg.membershipTag
                    ?: throw MlsValidationException("Missing membership_tag on member PublicMessage")
                if (!MlsCrypto.constantTimeEquals(expectedTag, actualTag)) {
                    throw MlsValidationException("PublicMessage membership_tag verification failed")
                }
                verifyKey = leaf.signatureKey
                senderUri = leaf.credentialUri()
            }
            Sender.NewMemberCommit -> {
                val commitPayload = fc.payload as? FramedPayload.CommitPayload
                    ?: throw MlsValidationException("new_member_commit must carry a Commit")
                val path = commitPayload.commit.path
                    ?: throw MlsValidationException("External Commit must include an UpdatePath")
                verifyKey = path.leafNode.signatureKey
                senderUri = path.leafNode.credentialUri()
            }
            Sender.NewMemberProposal -> {
                val propPayload = fc.payload as? FramedPayload.ProposalPayload
                    ?: throw MlsValidationException("new_member_proposal must carry a Proposal")
                val addProp = propPayload.proposal as? Proposal.Add
                    ?: throw MlsValidationException("new_member_proposal must be an Add proposal")
                verifyKey = addProp.keyPackage.leafNode.signatureKey
                senderUri = addProp.keyPackage.leafNode.credentialUri()
            }
            is Sender.External -> {
                throw MlsValidationException("External proposal senders are not configured for this group")
            }
        }

        if (!MlsCrypto.verifyWithLabel(
                publicKey = verifyKey,
                label = "FramedContentTBS",
                content = tbs,
                signature = pubMsg.auth.signature,
            )
        ) {
            throw MlsValidationException("PublicMessage Ed25519 signature verification failed")
        }

        return dispatchAuthenticatedContent(
            record = record,
            wireFormat = WIRE_FORMAT_PUBLIC_MESSAGE,
            framedContent = fc,
            framedContentBytes = framedContentBytes,
            authData = pubMsg.auth,
            senderUri = senderUri,
        )
    }

    private fun dispatchAuthenticatedContent(
        record: GroupRecord,
        wireFormat: Int,
        framedContent: FramedContent,
        framedContentBytes: ByteArray,
        authData: FramedContentAuthData,
        senderUri: String,
    ): MlsProcessOutcome {
        val state = record.active
        return when (val payload = framedContent.payload) {
            is FramedPayload.ApplicationPayload -> {
                val (ct, body) = decodeMimeApplicationPayload(payload.applicationData)
                MlsProcessOutcome.ApplicationMessage(
                    groupId = state.groupId.copyOf(),
                    epoch = state.epoch,
                    senderCredentialUri = senderUri,
                    contentType = ct,
                    body = body,
                )
            }
            is FramedPayload.ProposalPayload -> {
                val senderLeafIndex = (framedContent.sender as? Sender.Member)?.leafIndex ?: -1
                validateIncomingProposal(payload.proposal, state, senderLeafIndex)
                val authContentBytes = MlsTlsCodec.encode {
                    writeUint16(wireFormat)
                    writeBytes(framedContentBytes)
                    authData.encode(this, CONTENT_TYPE_PROPOSAL)
                }
                val propRef = MlsCrypto.makeProposalRef(authContentBytes)
                val propRefHex = propRef.toHex()
                state.pendingProposals[propRefHex] = QueuedProposal(
                    senderLeafIndex = senderLeafIndex,
                    proposal = payload.proposal,
                    proposalRef = propRef,
                )
                MlsProcessOutcome.ProposalQueued(
                    groupId = state.groupId.copyOf(),
                    epoch = state.epoch,
                    proposalRefHex = propRefHex,
                )
            }
            is FramedPayload.CommitPayload -> {
                applyIncomingCommit(
                    record = record,
                    wireFormat = wireFormat,
                    framedContent = framedContent,
                    framedContentBytes = framedContentBytes,
                    authData = authData,
                    commit = payload.commit,
                )
            }
        }
    }

    private fun applyIncomingCommit(
        record: GroupRecord,
        wireFormat: Int,
        framedContent: FramedContent,
        framedContentBytes: ByteArray,
        authData: FramedContentAuthData,
        commit: Commit,
    ): MlsProcessOutcome.CommitApplied {
        val state = record.active
        val confirmationTag = authData.confirmationTag
            ?: throw MlsValidationException("Commit missing confirmation_tag")

        val isExternalCommit = framedContent.sender is Sender.NewMemberCommit
        if (isExternalCommit && commit.proposals.any { it is ProposalOrRef.Reference }) {
            throw MlsValidationException("External Commit must not include proposals by reference")
        }

        val workingTree = state.ratchetTree.copyDeep()
        val workingPrivKeys = state.privateKeys.mapValuesTo(mutableMapOf()) { it.value.copyOf() }

        val resolvedProposals = commit.proposals.map { por ->
            when (por) {
                is ProposalOrRef.Inline -> {
                    val senderLeaf = (framedContent.sender as? Sender.Member)?.leafIndex ?: -1
                    validateIncomingProposal(por.proposal, state, senderLeaf)
                    ResolvedProposal(senderLeaf, por.proposal)
                }
                is ProposalOrRef.Reference -> {
                    val queued = state.pendingProposals[por.proposalRef.toHex()]
                        ?: throw MlsValidationException(
                            "Commit references unknown proposal ${por.proposalRef.toHex()}"
                        )
                    ResolvedProposal(queued.senderLeafIndex, queued.proposal)
                }
            }
        }

        val committerLeafIndex = when (val sender = framedContent.sender) {
            is Sender.Member -> sender.leafIndex
            Sender.NewMemberCommit -> -1
            else -> throw MlsValidationException("Invalid Commit sender type: ${sender.senderType}")
        }

        val applied = applyProposalsToTree(
            tree = workingTree,
            privateKeys = workingPrivKeys,
            currentExtensions = state.groupContext.extensions,
            proposals = resolvedProposals,
            selfLeafIndex = state.selfLeafIndex,
            committerLeafIndex = committerLeafIndex,
        )

        val effectiveCommitterLeaf: Int
        val allAddedLeafIndices = applied.addedLeafIndices.toMutableSet()
        val allAddedUris = applied.addedUris.toMutableList()

        if (isExternalCommit) {
            if (applied.externalInitKemOutput == null) {
                throw MlsValidationException("External Commit missing ExternalInit proposal")
            }
            if (commit.path == null) {
                throw MlsValidationException("External Commit missing UpdatePath")
            }
            effectiveCommitterLeaf = workingTree.allocateLeafSlot()
            allAddedLeafIndices.add(effectiveCommitterLeaf)
            allAddedUris.add(commit.path.leafNode.credentialUri())
        } else {
            if (applied.externalInitKemOutput != null) {
                throw MlsValidationException("Member Commit must not contain ExternalInit proposal")
            }
            effectiveCommitterLeaf = committerLeafIndex
        }

        // If we were removed by this Commit, validate leaf/parent-hash structure if path present,
        // clean up local state, and return selfRemoved = true (forward secrecy prevents decrypting new epoch).
        if (applied.selfRemoved) {
            if (commit.path != null) {
                mergeUpdatePathPublicAndVerify(
                    tree = workingTree,
                    privateKeys = workingPrivKeys,
                    committerLeafIndex = effectiveCommitterLeaf,
                    updatePath = commit.path,
                    groupId = state.groupId,
                )
            }
            val newEpoch = state.epoch + 1L
            val era = state.era
            val gid = state.groupId.copyOf()
            record.zeroize()
            groups.remove(gid.toHex())
            return MlsProcessOutcome.CommitApplied(
                groupId = gid,
                newEpoch = newEpoch,
                era = era,
                addedUris = allAddedUris,
                removedUris = applied.removedUris,
                selfRemoved = true,
            )
        }

        val commitSecret: ByteArray
        if (commit.path != null) {
            val filteredDp = mergeUpdatePathPublicAndVerify(
                tree = workingTree,
                privateKeys = workingPrivKeys,
                committerLeafIndex = effectiveCommitterLeaf,
                updatePath = commit.path,
                groupId = state.groupId,
            )
            val provisionalGc = GroupContext(
                version = MlsCrypto.PROTOCOL_VERSION_MLS10,
                cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
                groupId = state.groupId.copyOf(),
                epoch = state.epoch + 1L,
                treeHash = workingTree.rootHash(),
                confirmedTranscriptHash = state.groupContext.confirmedTranscriptHash.copyOf(),
                extensions = applied.newExtensions,
            )
            val provisionalGcBytes = provisionalGc.encode()

            val commonNode = MlsTreeMath.commonAncestor(
                MlsTreeMath.leafToNode(effectiveCommitterLeaf),
                MlsTreeMath.leafToNode(state.selfLeafIndex),
                workingTree.leafCount,
            )
            val commonIdx = filteredDp.indexOfFirst { it.first == commonNode }
            if (commonIdx < 0) {
                throw MlsValidationException("Common ancestor node $commonNode not on committer's filtered direct path")
            }
            val copathNode = filteredDp[commonIdx].second
            val resNodes = workingTree.resolution(copathNode, excludeLeaves = allAddedLeafIndices)
            val updateNode = commit.path.nodes[commonIdx]
            if (updateNode.encryptedPathSecret.size != resNodes.size) {
                throw MlsValidationException(
                    "UpdatePath encrypted_path_secret count ${updateNode.encryptedPathSecret.size} != resolution size ${resNodes.size}"
                )
            }
            var decryptIdx = -1
            var decryptPrivKey: ByteArray? = null
            for (idx in resNodes.indices) {
                val priv = workingPrivKeys[resNodes[idx]]
                if (priv != null) {
                    decryptIdx = idx
                    decryptPrivKey = priv
                    break
                }
            }
            if (decryptIdx < 0 || decryptPrivKey == null) {
                throw MlsValidationException("No matching private key in copath resolution for UpdatePath decryption")
            }

            val encCt = updateNode.encryptedPathSecret[decryptIdx]
            var curPathSecret = MlsCrypto.decryptWithLabel(
                recipientPrivateKey = decryptPrivKey,
                label = "UpdatePathNode",
                context = provisionalGcBytes,
                kemOutput = encCt.kemOutput,
                ciphertext = encCt.ciphertext,
            )
            for (i in commonIdx until filteredDp.size) {
                val dpNode = filteredDp[i].first
                val nodeSecret = MlsCrypto.deriveSecret(curPathSecret, "node")
                val derivedKp = MlsCrypto.deriveHpkeKeyPair(nodeSecret)
                nodeSecret.fill(0)
                if (!derivedKp.publicKey.contentEquals(commit.path.nodes[i].encryptionKey)) {
                    derivedKp.zeroize()
                    curPathSecret.fill(0)
                    throw MlsValidationException(
                        "Derived UpdatePath public key mismatch at node $dpNode"
                    )
                }
                workingPrivKeys.remove(dpNode)?.fill(0)
                workingPrivKeys[dpNode] = derivedKp.privateKey
                val nextPathSecret = MlsCrypto.deriveSecret(curPathSecret, "path")
                curPathSecret.fill(0)
                curPathSecret = nextPathSecret
            }
            commitSecret = curPathSecret
        } else {
            if (applied.pathRequired || commit.proposals.isEmpty()) {
                throw MlsValidationException("Commit requires an UpdatePath but path is null")
            }
            commitSecret = ByteArray(MlsCrypto.KDF_NH)
        }

        val newConfirmedTranscript = MlsKeySchedule.updateConfirmedTranscriptHash(
            prevInterimTranscriptHash = state.interimTranscriptHash,
            wireFormat = wireFormat,
            framedContentBytes = framedContentBytes,
            signature = authData.signature,
        )
        val newGroupContext = GroupContext(
            version = MlsCrypto.PROTOCOL_VERSION_MLS10,
            cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
            groupId = state.groupId.copyOf(),
            epoch = state.epoch + 1L,
            treeHash = workingTree.rootHash(),
            confirmedTranscriptHash = newConfirmedTranscript,
            extensions = applied.newExtensions,
        )
        val initSecretToUse = if (applied.externalInitKemOutput != null) {
            MlsCrypto.hpkeSetupBaseRExport(
                kemOutput = applied.externalInitKemOutput,
                recipientPrivateKey = state.epochSecrets.externalPrivateKey,
            )
        } else {
            state.epochSecrets.initSecret
        }
        val pskResolved = resolvePsks(applied.pskIds)
        val pskSecret = MlsKeySchedule.computePskSecret(pskResolved)
        val newEpochSecrets = MlsKeySchedule.deriveEpochSecrets(
            prevInitSecret = initSecretToUse,
            commitSecret = commitSecret,
            groupContextBytes = newGroupContext.encode(),
            pskSecret = pskSecret,
        )
        commitSecret.fill(0)
        pskSecret.fill(0)
        if (applied.externalInitKemOutput != null) {
            initSecretToUse.fill(0)
        }

        val expectedTag = MlsKeySchedule.computeConfirmationTag(
            newEpochSecrets.confirmationKey,
            newConfirmedTranscript,
        )
        if (!MlsCrypto.constantTimeEquals(expectedTag, confirmationTag)) {
            newEpochSecrets.zeroize()
            for (k in workingPrivKeys.values) k.fill(0)
            throw MlsValidationException("Commit confirmation_tag verification failed")
        }

        val newInterimTranscript = MlsKeySchedule.updateInterimTranscriptHash(
            newConfirmedTranscript,
            confirmationTag,
        )

        // Atomically promote new epoch and clear any competing unmerged local pending commit.
        val nextState = GroupState(
            groupId = state.groupId.copyOf(),
            era = state.era,
            selfLeafIndex = state.selfLeafIndex,
            groupContext = newGroupContext,
            interimTranscriptHash = newInterimTranscript,
            ratchetTree = workingTree,
            privateKeys = workingPrivKeys,
            epochSecrets = newEpochSecrets,
            secretTree = MlsSecretTree(workingTree.leafCount, newEpochSecrets.encryptionSecret),
        )
        record.pending?.zeroize()
        record.pending = null
        record.active.zeroize()
        record.active = nextState
        recordResumptionPsk(nextState)

        return MlsProcessOutcome.CommitApplied(
            groupId = nextState.groupId.copyOf(),
            newEpoch = nextState.epoch,
            era = nextState.era,
            addedUris = allAddedUris,
            removedUris = applied.removedUris,
            selfRemoved = false,
        )
    }

    private fun mergeUpdatePathPublicAndVerify(
        tree: RatchetTree,
        privateKeys: MutableMap<Int, ByteArray>,
        committerLeafIndex: Int,
        updatePath: UpdatePath,
        groupId: ByteArray,
    ): List<Pair<Int, Int>> {
        if (updatePath.leafNode.source !is LeafNodeSource.Commit) {
            throw MlsValidationException("UpdatePath LeafNode must have leaf_node_source == commit")
        }
        verifyLeafNodeSignature(
            leaf = updatePath.leafNode,
            groupId = groupId,
            leafIndex = committerLeafIndex,
        )
        val committerNode = MlsTreeMath.leafToNode(committerLeafIndex)
        val fullDirectPath = MlsTreeMath.directPath(committerNode, tree.leafCount)
        val filteredDp = tree.filteredDirectPath(committerLeafIndex)
        if (updatePath.nodes.size != filteredDp.size) {
            throw MlsValidationException(
                "UpdatePath node count ${updatePath.nodes.size} != filtered direct path size ${filteredDp.size}"
            )
        }
        for (dpNode in fullDirectPath) {
            tree.setNode(dpNode, null)
            privateKeys.remove(dpNode)?.fill(0)
        }
        // Populate parent nodes top-down, recomputing expected parent hashes (RFC 9420 §7.9.2).
        var runningParentHash = ByteArray(0)
        for (i in filteredDp.lastIndex downTo 0) {
            val (dpNode, cpNode) = filteredDp[i]
            val encKey = updatePath.nodes[i].encryptionKey
            tree.setNode(
                dpNode,
                RatchetNode.Parent(
                    ParentNode(
                        encryptionKey = encKey,
                        parentHash = runningParentHash,
                        unmergedLeaves = emptyList(),
                    )
                ),
            )
            val siblingTreeHash = tree.treeHash(cpNode)
            runningParentHash = computeParentHash(encKey, runningParentHash, siblingTreeHash)
        }
        val expectedLeafParentHash = runningParentHash
        val suppliedLeafParentHash = updatePath.leafNode.source.parentHash
        if (!MlsCrypto.constantTimeEquals(expectedLeafParentHash, suppliedLeafParentHash)) {
            throw MlsValidationException("UpdatePath leaf parent_hash verification failed")
        }
        tree.setNode(committerNode, RatchetNode.Leaf(updatePath.leafNode))
        return filteredDp
    }

    private data class ResolvedProposal(
        val senderLeafIndex: Int,
        val proposal: Proposal,
    )

    private data class AddedMemberRecord(
        val leafIndex: Int,
        val keyPackage: KeyPackage,
        val keyPackageRef: ByteArray,
    )

    private data class AppliedProposalsResult(
        val addedMembers: List<AddedMemberRecord>,
        val addedLeafIndices: Set<Int>,
        val addedUris: List<String>,
        val removedUris: List<String>,
        val selfRemoved: Boolean,
        val pathRequired: Boolean,
        val newExtensions: List<MlsExtension>,
        val pskIds: List<MlsPreSharedKeyId>,
        val externalInitKemOutput: ByteArray?,
    )

    private fun applyProposalsToTree(
        tree: RatchetTree,
        privateKeys: MutableMap<Int, ByteArray>,
        currentExtensions: List<MlsExtension>,
        proposals: List<ResolvedProposal>,
        selfLeafIndex: Int,
        committerLeafIndex: Int,
    ): AppliedProposalsResult {
        var pathRequired = false
        var selfRemoved = false
        val addedMembers = mutableListOf<AddedMemberRecord>()
        val addedLeafIndices = mutableSetOf<Int>()
        val addedUris = mutableListOf<String>()
        val removedUris = mutableListOf<String>()
        var newExtensions = currentExtensions
        val pskIds = mutableListOf<MlsPreSharedKeyId>()
        var externalInitKemOutput: ByteArray? = null

        val updates = mutableListOf<Pair<Int, Proposal.Update>>()
        val removes = mutableListOf<Proposal.Remove>()
        val adds = mutableListOf<Proposal.Add>()
        val gceProposals = mutableListOf<Proposal.GroupContextExtensions>()

        for ((senderIdx, prop) in proposals) {
            when (prop) {
                is Proposal.Update -> {
                    pathRequired = true
                    updates.add(senderIdx to prop)
                }
                is Proposal.Remove -> {
                    pathRequired = true
                    if (committerLeafIndex >= 0 && prop.removedLeafIndex == committerLeafIndex) {
                        throw MlsValidationException("Commit cannot remove the committer leaf $committerLeafIndex")
                    }
                    removes.add(prop)
                }
                is Proposal.Add -> adds.add(prop)
                is Proposal.PreSharedKey -> pskIds.add(prop.psk)
                is Proposal.ExternalInit -> {
                    pathRequired = true
                    if (externalInitKemOutput != null) {
                        throw MlsValidationException("Multiple ExternalInit proposals in a single Commit")
                    }
                    externalInitKemOutput = prop.kemOutput
                }
                is Proposal.GroupContextExtensions -> {
                    pathRequired = true
                    gceProposals.add(prop)
                }
                is Proposal.ReInit -> {
                    throw MlsValidationException("ReInit proposals are not supported in Phase 1 LAB engine")
                }
            }
        }

        // RFC 9420 §12.3 application order: 1. Updates
        for ((senderIdx, update) in updates) {
            if (senderIdx < 0 || senderIdx >= tree.leafCount) {
                throw MlsValidationException("Update proposal has invalid sender leaf $senderIdx")
            }
            val nodeIdx = MlsTreeMath.leafToNode(senderIdx)
            tree.setNode(nodeIdx, RatchetNode.Leaf(update.leafNode))
            for (dpNode in MlsTreeMath.directPath(nodeIdx, tree.leafCount)) {
                tree.setNode(dpNode, null)
                privateKeys.remove(dpNode)?.fill(0)
            }
        }

        // 2. Removes (blank leaf + direct path, then truncate blank right subtree)
        val removedLeavesSeen = mutableSetOf<Int>()
        for (rem in removes) {
            if (!removedLeavesSeen.add(rem.removedLeafIndex)) {
                throw MlsValidationException("Duplicate Remove proposal for leaf ${rem.removedLeafIndex}")
            }
            val existingLeaf = tree.leafAt(rem.removedLeafIndex)
                ?: throw MlsValidationException("Remove targets blank leaf ${rem.removedLeafIndex}")
            removedUris.add(existingLeaf.credentialUri())
            if (rem.removedLeafIndex == selfLeafIndex) {
                selfRemoved = true
            }
            val nodeIdx = MlsTreeMath.leafToNode(rem.removedLeafIndex)
            tree.setNode(nodeIdx, null)
            privateKeys.remove(nodeIdx)?.fill(0)
            for (dpNode in MlsTreeMath.directPath(nodeIdx, tree.leafCount)) {
                tree.setNode(dpNode, null)
                privateKeys.remove(dpNode)?.fill(0)
            }
        }
        if (removes.isNotEmpty()) {
            tree.truncateTrailingBlankHalf(privateKeys)
        }

        // 3. Adds (leftmost blank leaf, updating unmerged_leaves on non-blank ancestors)
        for (add in adds) {
            val kp = add.keyPackage
            val leafSlot = tree.allocateLeafSlot()
            val leafNodeIdx = MlsTreeMath.leafToNode(leafSlot)
            for (dpNode in MlsTreeMath.directPath(leafNodeIdx, tree.leafCount)) {
                val parent = tree.parentAt(dpNode)
                if (parent != null) {
                    val updatedUnmerged = (parent.unmergedLeaves + leafSlot).distinct().sorted()
                    tree.setNode(dpNode, RatchetNode.Parent(parent.copy(unmergedLeaves = updatedUnmerged)))
                }
            }
            tree.setNode(leafNodeIdx, RatchetNode.Leaf(kp.leafNode))
            val rawKp = kp.encode()
            val kpRef = MlsCrypto.makeKeyPackageRef(rawKp)
            addedMembers.add(AddedMemberRecord(leafSlot, kp, kpRef))
            addedLeafIndices.add(leafSlot)
            addedUris.add(kp.leafNode.credentialUri())
        }

        // 4. GroupContextExtensions
        if (gceProposals.size > 1) {
            throw MlsValidationException("At most one GroupContextExtensions proposal allowed per Commit")
        }
        gceProposals.firstOrNull()?.let { newExtensions = it.extensions }

        return AppliedProposalsResult(
            addedMembers = addedMembers,
            addedLeafIndices = addedLeafIndices,
            addedUris = addedUris,
            removedUris = removedUris,
            selfRemoved = selfRemoved,
            pathRequired = pathRequired,
            newExtensions = newExtensions,
            pskIds = pskIds,
            externalInitKemOutput = externalInitKemOutput,
        )
    }

    private fun validateIncomingProposal(
        proposal: Proposal,
        state: GroupState,
        senderLeafIndex: Int,
    ) {
        when (proposal) {
            is Proposal.Add -> {
                verifyKeyPackage(proposal.keyPackage)
            }
            is Proposal.Update -> {
                if (proposal.leafNode.source !is LeafNodeSource.Update) {
                    throw MlsValidationException("Update proposal LeafNode must have leaf_node_source == update")
                }
                if (senderLeafIndex < 0) {
                    throw MlsValidationException("Update proposal requires member sender")
                }
                verifyLeafNodeSignature(proposal.leafNode, state.groupId, senderLeafIndex)
            }
            is Proposal.Remove -> {
                if (state.ratchetTree.leafAt(proposal.removedLeafIndex) == null) {
                    throw MlsValidationException("Remove proposal targets blank leaf ${proposal.removedLeafIndex}")
                }
            }
            is Proposal.PreSharedKey -> {
                if (proposal.psk.pskNonce.size != MlsCrypto.KDF_NH) {
                    throw MlsValidationException("PreSharedKey psk_nonce must be ${MlsCrypto.KDF_NH} bytes")
                }
            }
            is Proposal.ExternalInit -> {
                if (proposal.kemOutput.size != MlsCrypto.X25519_KEY_SIZE) {
                    throw MlsValidationException("ExternalInit kem_output must be ${MlsCrypto.X25519_KEY_SIZE} bytes")
                }
            }
            is Proposal.GroupContextExtensions, is Proposal.ReInit -> Unit
        }
    }

    // -------------------------------------------------------------------------
    // Helpers: Identity, KeyPackage, GroupInfo, PSK, MIME framing
    // -------------------------------------------------------------------------

    private fun requireIdentity(): IdentityState =
        identity ?: throw MlsStateException("MLS identity not initialized; call initIdentity() first")

    private fun requireActiveGroupRecord(groupId: ByteArray): GroupRecord =
        groups[groupId.toHex()]
            ?: throw MlsStateException("Unknown MLS group: ${groupId.toHex()}")

    private fun requireNoPendingCommit(record: GroupRecord, groupId: ByteArray) {
        if (record.pending != null) {
            throw MlsStateException(
                "Group ${groupId.toHex()} has an unmerged pending commit; call mergePendingCommit or rollbackPendingCommit first"
            )
        }
    }

    private fun resolvePsks(pskIds: List<MlsPreSharedKeyId>): List<Pair<MlsPreSharedKeyId, ByteArray>> {
        if (pskIds.isEmpty()) return emptyList()
        return pskIds.map { id ->
            val value = when (id) {
                is MlsPreSharedKeyId.External -> {
                    externalPsks[id.pskId.toHex()]
                        ?: throw MlsValidationException("Missing external PSK: ${id.pskId.toHex()}")
                }
                is MlsPreSharedKeyId.Resumption -> {
                    val key = "${id.pskGroupId.toHex()}:${id.pskEpoch}"
                    resumptionPsks[key]
                        ?: throw MlsValidationException("Missing resumption PSK for $key")
                }
            }
            id to value
        }
    }

    private fun recordResumptionPsk(state: GroupState) {
        val key = "${state.groupId.toHex()}:${state.epoch}"
        resumptionPsks[key] = state.epochSecrets.resumptionPsk.copyOf()
    }

    private fun buildSignedLeafNode(
        encryptionPublicKey: ByteArray,
        signatureKeyPair: MlsSignatureKeyPair,
        credential: Credential,
        source: LeafNodeSource,
        groupId: ByteArray?,
        leafIndex: Int?,
    ): LeafNode {
        val capabilities = Capabilities(
            versions = listOf(MlsCrypto.PROTOCOL_VERSION_MLS10),
            cipherSuites = listOf(MlsCrypto.CIPHER_SUITE_ID),
            extensions = emptyList(),
            proposals = emptyList(),
            credentials = listOf(CREDENTIAL_TYPE_BASIC),
        )
        val unsigned = LeafNode(
            encryptionKey = encryptionPublicKey.copyOf(),
            signatureKey = signatureKeyPair.publicKey.copyOf(),
            credential = credential,
            capabilities = capabilities,
            source = source,
            extensions = emptyList(),
            signature = ByteArray(0),
        )
        val tbs = unsigned.encodeTbs(groupId, leafIndex)
        val sig = MlsCrypto.signWithLabel(
            privateKey = signatureKeyPair.privateKey,
            label = "LeafNodeTBS",
            content = tbs,
        )
        return unsigned.copy(signature = sig)
    }

    private fun buildSignedKeyPackage(
        initPublicKey: ByteArray,
        leafNode: LeafNode,
        signatureKeyPair: MlsSignatureKeyPair,
    ): KeyPackage {
        val unsigned = KeyPackage(
            version = MlsCrypto.PROTOCOL_VERSION_MLS10,
            cipherSuite = MlsCrypto.CIPHER_SUITE_ID,
            initKey = initPublicKey.copyOf(),
            leafNode = leafNode,
            extensions = emptyList(),
            signature = ByteArray(0),
        )
        val sig = MlsCrypto.signWithLabel(
            privateKey = signatureKeyPair.privateKey,
            label = "KeyPackageTBS",
            content = unsigned.encodeTbs(),
        )
        return unsigned.copy(signature = sig)
    }

    private fun buildSignedGroupInfo(
        state: GroupState,
        confirmationTag: ByteArray,
        signatureKeyPair: MlsSignatureKeyPair,
    ): GroupInfo {
        val ratchetTreeExt = MlsExtension(
            extensionType = EXTENSION_RATCHET_TREE,
            extensionData = state.ratchetTree.encode(),
        )
        val externalPubExt = MlsExtension(
            extensionType = EXTENSION_EXTERNAL_PUB,
            extensionData = MlsTlsCodec.encode { writeOpaqueVar(state.epochSecrets.externalPublicKey) },
        )
        val unsigned = GroupInfo(
            groupContext = state.groupContext,
            extensions = listOf(ratchetTreeExt, externalPubExt),
            confirmationTag = confirmationTag.copyOf(),
            signer = state.selfLeafIndex,
            signature = ByteArray(0),
        )
        val sig = MlsCrypto.signWithLabel(
            privateKey = signatureKeyPair.privateKey,
            label = "GroupInfoTBS",
            content = unsigned.encodeTbs(),
        )
        return unsigned.copy(signature = sig)
    }

    private data class DecodedKeyPackage(
        val keyPackage: KeyPackage,
        val rawKeyPackageBytes: ByteArray,
    )

    private fun decodeAndVerifyKeyPackage(bytes: ByteArray): DecodedKeyPackage {
        if (bytes.size < 4) {
            throw MlsCodecException("KeyPackage bytes too short: ${bytes.size}")
        }
        val rawKpBytes = if (isMlsMessageWithFormat(bytes, WIRE_FORMAT_KEY_PACKAGE)) {
            bytes.copyOfRange(4, bytes.size)
        } else {
            bytes
        }
        val kp = MlsTlsCodec.decodeExact(rawKpBytes) { KeyPackage.decode(this) }
        verifyKeyPackage(kp)
        return DecodedKeyPackage(kp, rawKpBytes.copyOf())
    }

    private fun verifyKeyPackage(kp: KeyPackage) {
        if (kp.version != MlsCrypto.PROTOCOL_VERSION_MLS10) {
            throw MlsValidationException("Unsupported KeyPackage version: ${kp.version}")
        }
        if (kp.cipherSuite != MlsCrypto.CIPHER_SUITE_ID) {
            throw MlsValidationException("Unsupported KeyPackage cipher suite: 0x${kp.cipherSuite.toString(16)}")
        }
        if (kp.leafNode.source !is LeafNodeSource.KeyPackage) {
            throw MlsValidationException("KeyPackage LeafNode must have leaf_node_source == key_package")
        }
        if (kp.initKey.contentEquals(kp.leafNode.encryptionKey)) {
            throw MlsValidationException("KeyPackage init_key must differ from leaf encryption_key (RFC 9420 §10.1)")
        }
        verifyLeafNodeSignature(kp.leafNode, groupId = null, leafIndex = null)
        if (!MlsCrypto.verifyWithLabel(
                publicKey = kp.leafNode.signatureKey,
                label = "KeyPackageTBS",
                content = kp.encodeTbs(),
                signature = kp.signature,
            )
        ) {
            throw MlsValidationException("KeyPackage signature verification failed")
        }
    }

    private fun verifyLeafNodeSignature(leaf: LeafNode, groupId: ByteArray?, leafIndex: Int?) {
        val tbs = leaf.encodeTbs(groupId, leafIndex)
        if (!MlsCrypto.verifyWithLabel(
                publicKey = leaf.signatureKey,
                label = "LeafNodeTBS",
                content = tbs,
                signature = leaf.signature,
            )
        ) {
            throw MlsValidationException("LeafNode signature verification failed")
        }
    }

    private fun decodeWelcomeMessage(bytes: ByteArray): Welcome {
        val raw = if (isMlsMessageWithFormat(bytes, WIRE_FORMAT_WELCOME)) {
            bytes.copyOfRange(4, bytes.size)
        } else {
            bytes
        }
        return MlsTlsCodec.decodeExact(raw) { Welcome.decode(this) }
    }

    private fun decodeGroupInfoMessage(bytes: ByteArray): GroupInfo {
        val raw = if (isMlsMessageWithFormat(bytes, WIRE_FORMAT_GROUP_INFO)) {
            bytes.copyOfRange(4, bytes.size)
        } else {
            bytes
        }
        return MlsTlsCodec.decodeExact(raw) { GroupInfo.decode(this) }
    }

    // -------------------------------------------------------------------------
    // Internal state classes
    // -------------------------------------------------------------------------

    private class IdentityState(
        val sipUri: String,
        val signatureKeyPair: MlsSignatureKeyPair,
        val x509ChainDer: List<ByteArray>,
    ) {
        fun zeroize() {
            signatureKeyPair.zeroize()
        }
    }

    private class PendingKeyPackageSecrets(
        val refHash: ByteArray,
        val initKeyPair: MlsHpkeKeyPair,
        val leafEncryptionKeyPair: MlsHpkeKeyPair,
        val keyPackage: KeyPackage,
        val rawKeyPackageBytes: ByteArray,
    ) {
        fun zeroize() {
            initKeyPair.zeroize()
            leafEncryptionKeyPair.zeroize()
        }
    }

    private class QueuedProposal(
        val senderLeafIndex: Int,
        val proposal: Proposal,
        val proposalRef: ByteArray,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeUint32(if (senderLeafIndex < 0) 0xFFFF_FFFFL else senderLeafIndex.toLong())
            proposal.encode(writer)
            writer.writeOpaqueVar(proposalRef)
        }

        companion object {
            fun decode(reader: MlsTlsReader): QueuedProposal {
                val rawSender = reader.readUint32()
                val senderIdx = if (rawSender == 0xFFFF_FFFFL) -1 else rawSender.toInt()
                val prop = Proposal.decode(reader)
                val ref = reader.readOpaqueVar()
                return QueuedProposal(senderIdx, prop, ref)
            }
        }
    }

    private class GroupState(
        val groupId: ByteArray,
        val era: Long,
        val selfLeafIndex: Int,
        val groupContext: GroupContext,
        val interimTranscriptHash: ByteArray,
        val ratchetTree: RatchetTree,
        val privateKeys: MutableMap<Int, ByteArray>,
        val epochSecrets: MlsEpochSecrets,
        val secretTree: MlsSecretTree,
        val pendingProposals: MutableMap<String, QueuedProposal> = linkedMapOf(),
    ) {
        val epoch: Long
            get() = groupContext.epoch

        fun zeroize() {
            for (k in privateKeys.values) {
                k.fill(0)
            }
            privateKeys.clear()
            epochSecrets.zeroize()
            secretTree.zeroize()
            interimTranscriptHash.fill(0)
            pendingProposals.clear()
        }

        fun encode(writer: MlsTlsWriter) {
            writer.writeOpaqueVar(groupId)
            writer.writeUint64(era)
            writer.writeUint32(selfLeafIndex)
            groupContext.encode(writer)
            writer.writeOpaqueVar(interimTranscriptHash)
            writer.writeOpaqueVar(ratchetTree.encodeFullForSnapshot())
            writer.writeUint32(privateKeys.size)
            for ((nodeIdx, privKey) in privateKeys) {
                writer.writeUint32(nodeIdx)
                writer.writeOpaqueVar(privKey)
            }
            epochSecrets.encode(writer)
            secretTree.encode(writer)
            writer.writeUint32(pendingProposals.size)
            for (qp in pendingProposals.values) {
                qp.encode(writer)
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): GroupState {
                val groupId = reader.readOpaqueVar()
                val era = reader.readUint64()
                val selfLeafIndex = reader.readUint32Int()
                val gc = GroupContext.decode(reader)
                val interim = reader.readOpaqueVar()
                val treeBytes = reader.readOpaqueVar()
                val tree = RatchetTree.decode(treeBytes)
                val privCount = reader.readUint32Int()
                if (privCount > tree.nodeCount) {
                    throw MlsCodecException("Private key count $privCount exceeds tree node count ${tree.nodeCount}")
                }
                val privKeys = mutableMapOf<Int, ByteArray>()
                repeat(privCount) {
                    val nodeIdx = reader.readUint32Int()
                    val key = reader.readOpaqueVar()
                    privKeys[nodeIdx] = key
                }
                val secrets = MlsEpochSecrets.decode(reader)
                val secretTree = MlsSecretTree.decode(reader)
                val propCount = reader.readUint32Int()
                if (propCount > MAX_PENDING_PROPOSALS) {
                    throw MlsCodecException("Pending proposal count exceeds limit: $propCount")
                }
                val props = linkedMapOf<String, QueuedProposal>()
                repeat(propCount) {
                    val qp = QueuedProposal.decode(reader)
                    props[qp.proposalRef.toHex()] = qp
                }
                return GroupState(
                    groupId = groupId,
                    era = era,
                    selfLeafIndex = selfLeafIndex,
                    groupContext = gc,
                    interimTranscriptHash = interim,
                    ratchetTree = tree,
                    privateKeys = privKeys,
                    epochSecrets = secrets,
                    secretTree = secretTree,
                    pendingProposals = props,
                )
            }
        }
    }

    private class PendingCommitState(
        val nextState: GroupState?,
        val confirmedEpoch: Long,
        val isLeaveProposal: Boolean,
    ) {
        fun zeroize() {
            nextState?.zeroize()
        }
    }

    private class GroupRecord(
        var active: GroupState,
        var pending: PendingCommitState? = null,
    ) {
        fun zeroize() {
            active.zeroize()
            pending?.zeroize()
            pending = null
        }
    }

    // -------------------------------------------------------------------------
    // RFC 9420 Wire Structures (Public/Internal for test-vector verification)
    // -------------------------------------------------------------------------

    internal data class MlsExtension(
        val extensionType: Int,
        val extensionData: ByteArray,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeUint16(extensionType)
            writer.writeOpaqueVar(extensionData)
        }

        companion object {
            fun decode(reader: MlsTlsReader): MlsExtension =
                MlsExtension(
                    extensionType = reader.readUint16(),
                    extensionData = reader.readOpaqueVar(),
                )
        }
    }

    internal data class Capabilities(
        val versions: List<Int>,
        val cipherSuites: List<Int>,
        val extensions: List<Int>,
        val proposals: List<Int>,
        val credentials: List<Int>,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeVector { versions.forEach { writeUint16(it) } }
            writer.writeVector { cipherSuites.forEach { writeUint16(it) } }
            writer.writeVector { extensions.forEach { writeUint16(it) } }
            writer.writeVector { proposals.forEach { writeUint16(it) } }
            writer.writeVector { credentials.forEach { writeUint16(it) } }
        }

        companion object {
            fun decode(reader: MlsTlsReader): Capabilities = Capabilities(
                versions = reader.readVectorItems { it.readUint16() },
                cipherSuites = reader.readVectorItems { it.readUint16() },
                extensions = reader.readVectorItems { it.readUint16() },
                proposals = reader.readVectorItems { it.readUint16() },
                credentials = reader.readVectorItems { it.readUint16() },
            )
        }
    }

    internal data class Lifetime(
        val notBefore: Long,
        val notAfter: Long,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeUint64(notBefore)
            writer.writeUint64(notAfter)
        }

        companion object {
            fun decode(reader: MlsTlsReader): Lifetime =
                Lifetime(reader.readUint64(), reader.readUint64())
        }
    }

    internal sealed class Credential {
        data class Basic(val identity: ByteArray) : Credential()
        data class X509(val certificates: List<ByteArray>) : Credential()

        fun encode(writer: MlsTlsWriter) {
            when (this) {
                is Basic -> {
                    writer.writeUint16(CREDENTIAL_TYPE_BASIC)
                    writer.writeOpaqueVar(identity)
                }
                is X509 -> {
                    writer.writeUint16(CREDENTIAL_TYPE_X509)
                    writer.writeVector {
                        for (cert in certificates) {
                            writeOpaqueVar(cert)
                        }
                    }
                }
            }
        }

        fun uriString(): String = when (this) {
            is Basic -> identity.decodeToString()
            is X509 -> "x509:${certificates.firstOrNull()?.let { MlsCrypto.sha256(it).toHex().take(16) } ?: "empty"}"
        }

        companion object {
            fun decode(reader: MlsTlsReader): Credential = when (val type = reader.readUint16()) {
                CREDENTIAL_TYPE_BASIC -> Basic(reader.readOpaqueVar())
                CREDENTIAL_TYPE_X509 -> X509(reader.readVectorItems { it.readOpaqueVar() })
                else -> throw MlsCodecException("Unsupported CredentialType: 0x${type.toString(16)}")
            }
        }
    }

    internal sealed class LeafNodeSource {
        data class KeyPackage(val lifetime: Lifetime) : LeafNodeSource()
        data object Update : LeafNodeSource()
        data class Commit(val parentHash: ByteArray) : LeafNodeSource()
    }

    internal data class LeafNode(
        val encryptionKey: ByteArray,
        val signatureKey: ByteArray,
        val credential: Credential,
        val capabilities: Capabilities,
        val source: LeafNodeSource,
        val extensions: List<MlsExtension>,
        val signature: ByteArray,
    ) {
        fun credentialUri(): String = credential.uriString()

        fun encodeTbs(groupId: ByteArray?, leafIndex: Int?): ByteArray = MlsTlsCodec.encode {
            encodeBody(this)
            when (source) {
                is LeafNodeSource.KeyPackage -> Unit
                LeafNodeSource.Update, is LeafNodeSource.Commit -> {
                    if (groupId == null || leafIndex == null) {
                        throw MlsValidationException("group_id and leaf_index required for Update/Commit LeafNodeTBS")
                    }
                    writeOpaqueVar(groupId)
                    writeUint32(leafIndex)
                }
            }
        }

        fun encode(writer: MlsTlsWriter) {
            encodeBody(writer)
            writer.writeOpaqueVar(signature)
        }

        private fun encodeBody(writer: MlsTlsWriter) {
            writer.writeOpaqueVar(encryptionKey)
            writer.writeOpaqueVar(signatureKey)
            credential.encode(writer)
            capabilities.encode(writer)
            when (val s = source) {
                is LeafNodeSource.KeyPackage -> {
                    writer.writeUint8(LEAF_SOURCE_KEY_PACKAGE)
                    s.lifetime.encode(writer)
                }
                LeafNodeSource.Update -> {
                    writer.writeUint8(LEAF_SOURCE_UPDATE)
                }
                is LeafNodeSource.Commit -> {
                    writer.writeUint8(LEAF_SOURCE_COMMIT)
                    writer.writeOpaqueVar(s.parentHash)
                }
            }
            writer.writeVector {
                for (ext in extensions) {
                    ext.encode(this)
                }
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): LeafNode {
                val encKey = reader.readOpaqueVar()
                val sigKey = reader.readOpaqueVar()
                val cred = Credential.decode(reader)
                val caps = Capabilities.decode(reader)
                val source = when (val src = reader.readUint8()) {
                    LEAF_SOURCE_KEY_PACKAGE -> LeafNodeSource.KeyPackage(Lifetime.decode(reader))
                    LEAF_SOURCE_UPDATE -> LeafNodeSource.Update
                    LEAF_SOURCE_COMMIT -> LeafNodeSource.Commit(reader.readOpaqueVar())
                    else -> throw MlsCodecException("Invalid LeafNodeSource: $src")
                }
                val exts = reader.readVectorItems { MlsExtension.decode(it) }
                val sig = reader.readOpaqueVar()
                return LeafNode(encKey, sigKey, cred, caps, source, exts, sig)
            }
        }
    }

    internal data class ParentNode(
        val encryptionKey: ByteArray,
        val parentHash: ByteArray,
        val unmergedLeaves: List<Int>,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeOpaqueVar(encryptionKey)
            writer.writeOpaqueVar(parentHash)
            writer.writeVector {
                for (leaf in unmergedLeaves) {
                    writeUint32(leaf)
                }
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): ParentNode {
                val encKey = reader.readOpaqueVar()
                val parentHash = reader.readOpaqueVar()
                val unmerged = reader.readVectorItems { it.readUint32Int() }
                for (i in 1 until unmerged.size) {
                    if (unmerged[i] <= unmerged[i - 1]) {
                        throw MlsValidationException("ParentNode.unmerged_leaves must be strictly sorted")
                    }
                }
                return ParentNode(encKey, parentHash, unmerged)
            }
        }
    }

    internal sealed class RatchetNode {
        data class Leaf(val leafNode: LeafNode) : RatchetNode()
        data class Parent(val parentNode: ParentNode) : RatchetNode()

        fun encode(writer: MlsTlsWriter) {
            when (this) {
                is Leaf -> {
                    writer.writeUint8(NODE_TYPE_LEAF)
                    leafNode.encode(writer)
                }
                is Parent -> {
                    writer.writeUint8(NODE_TYPE_PARENT)
                    parentNode.encode(writer)
                }
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): RatchetNode = when (val t = reader.readUint8()) {
                NODE_TYPE_LEAF -> Leaf(LeafNode.decode(reader))
                NODE_TYPE_PARENT -> Parent(ParentNode.decode(reader))
                else -> throw MlsCodecException("Invalid NodeType: $t")
            }
        }
    }

    /** Complete power-of-two RFC 9420 RatchetTree with TreeHash, Resolution, and §7.9.2 ParentHash validation. */
    internal class RatchetTree(
        private val nodes: MutableList<RatchetNode?>,
    ) {
        init {
            require(nodes.isNotEmpty() && ((nodes.size + 1) and nodes.size) == 0) {
                "RatchetTree node array size must be 2^(d+1) - 1, got ${nodes.size}"
            }
        }

        val nodeCount: Int
            get() = nodes.size

        val leafCount: Int
            get() = (nodes.size + 1) ushr 1

        fun nodeAt(nodeIndex: Int): RatchetNode? =
            if (nodeIndex in nodes.indices) nodes[nodeIndex] else null

        fun leafAt(leafIndex: Int): LeafNode? {
            if (leafIndex !in 0 until leafCount) return null
            return (nodes[MlsTreeMath.leafToNode(leafIndex)] as? RatchetNode.Leaf)?.leafNode
        }

        fun parentAt(nodeIndex: Int): ParentNode? {
            if (nodeIndex !in nodes.indices || MlsTreeMath.isLeaf(nodeIndex)) return null
            return (nodes[nodeIndex] as? RatchetNode.Parent)?.parentNode
        }

        fun setNode(nodeIndex: Int, node: RatchetNode?) {
            require(nodeIndex in nodes.indices) { "nodeIndex $nodeIndex out of range 0..${nodes.lastIndex}" }
            if (node is RatchetNode.Leaf) require(MlsTreeMath.isLeaf(nodeIndex))
            if (node is RatchetNode.Parent) require(!MlsTreeMath.isLeaf(nodeIndex))
            nodes[nodeIndex] = node
        }

        fun encryptionKeyOf(nodeIndex: Int): ByteArray = when (val n = nodes[nodeIndex]) {
            is RatchetNode.Leaf -> n.leafNode.encryptionKey
            is RatchetNode.Parent -> n.parentNode.encryptionKey
            null -> throw MlsValidationException("Node $nodeIndex is blank; no encryption key")
        }

        fun findLeafIndex(predicate: (LeafNode) -> Boolean): Int? {
            for (i in 0 until leafCount) {
                val leaf = leafAt(i) ?: continue
                if (predicate(leaf)) return i
            }
            return null
        }

        /** Allocates the leftmost blank leaf slot, doubling tree capacity if full (RFC 9420 §7.7). */
        fun allocateLeafSlot(): Int {
            for (i in 0 until leafCount) {
                if (nodes[MlsTreeMath.leafToNode(i)] == null) return i
            }
            val firstNewLeaf = leafCount
            val toAppend = nodes.size + 1
            repeat(toAppend) { nodes.add(null) }
            return firstNewLeaf
        }

        /** Truncates trailing blank right half of the tree after removals (RFC 9420 §7.7). */
        fun truncateTrailingBlankHalf(privateKeys: MutableMap<Int, ByteArray>) {
            while (leafCount > 1) {
                val halfLeaves = leafCount ushr 1
                var rightHalfAllBlank = true
                for (leaf in halfLeaves until leafCount) {
                    if (nodes[MlsTreeMath.leafToNode(leaf)] != null) {
                        rightHalfAllBlank = false
                        break
                    }
                }
                if (!rightHalfAllBlank) break
                val newSize = (nodes.size - 1) ushr 1
                for (i in newSize until nodes.size) {
                    privateKeys.remove(i)?.fill(0)
                }
                while (nodes.size > newSize) {
                    nodes.removeAt(nodes.lastIndex)
                }
            }
        }

        /** RFC 9420 §4.1.1 resolution of [nodeIndex], optionally excluding newly added leaf indices. */
        fun resolution(nodeIndex: Int, excludeLeaves: Set<Int> = emptySet()): List<Int> {
            if (MlsTreeMath.isLeaf(nodeIndex)) {
                val leafIdx = MlsTreeMath.nodeToLeaf(nodeIndex)
                return if (nodes[nodeIndex] != null && leafIdx !in excludeLeaves) {
                    listOf(nodeIndex)
                } else {
                    emptyList()
                }
            }
            val parent = parentAt(nodeIndex)
                ?: return resolution(MlsTreeMath.left(nodeIndex), excludeLeaves) +
                    resolution(MlsTreeMath.right(nodeIndex), excludeLeaves)
            val result = ArrayList<Int>(1 + parent.unmergedLeaves.size)
            result.add(nodeIndex)
            for (unmergedLeaf in parent.unmergedLeaves) {
                if (unmergedLeaf !in excludeLeaves) {
                    result.add(MlsTreeMath.leafToNode(unmergedLeaf))
                }
            }
            return result
        }

        /** RFC 9420 §4.1.2 filtered direct path of [leafIndex] as `(directPathNode, copathNode)` pairs. */
        fun filteredDirectPath(leafIndex: Int): List<Pair<Int, Int>> {
            val leafNode = MlsTreeMath.leafToNode(leafIndex)
            val dp = MlsTreeMath.directPath(leafNode, leafCount)
            val cp = MlsTreeMath.copath(leafNode, leafCount)
            val filtered = ArrayList<Pair<Int, Int>>(dp.size)
            for (i in dp.indices) {
                if (resolution(cp[i]).isNotEmpty()) {
                    filtered.add(dp[i] to cp[i])
                }
            }
            return filtered
        }

        /** RFC 9420 §7.8 tree hash of the entire tree (root node hash). */
        fun rootHash(): ByteArray = treeHash(MlsTreeMath.root(leafCount))

        /** RFC 9420 §7.8 recursive tree hash of [nodeIndex], optionally blanking [excludedLeaves]. */
        fun treeHash(nodeIndex: Int, excludedLeaves: Set<Int> = emptySet()): ByteArray {
            if (MlsTreeMath.isLeaf(nodeIndex)) {
                val leafIdx = MlsTreeMath.nodeToLeaf(nodeIndex)
                val leaf = if (leafIdx in excludedLeaves) null else leafAt(leafIdx)
                val input = MlsTlsCodec.encode {
                    writeUint8(NODE_TYPE_LEAF)
                    writeUint32(leafIdx)
                    writeOptional(leaf != null) { leaf!!.encode(this) }
                }
                return MlsCrypto.sha256(input)
            }
            val leftHash = treeHash(MlsTreeMath.left(nodeIndex), excludedLeaves)
            val rightHash = treeHash(MlsTreeMath.right(nodeIndex), excludedLeaves)
            val rawParent = parentAt(nodeIndex)
            val effectiveParent = if (rawParent != null && excludedLeaves.isNotEmpty()) {
                rawParent.copy(unmergedLeaves = rawParent.unmergedLeaves.filter { it !in excludedLeaves })
            } else {
                rawParent
            }
            val input = MlsTlsCodec.encode {
                writeUint8(NODE_TYPE_PARENT)
                writeOptional(effectiveParent != null) { effectiveParent!!.encode(this) }
                writeOpaqueVar(leftHash)
                writeOpaqueVar(rightHash)
            }
            return MlsCrypto.sha256(input)
        }

        /**
         * RFC 9420 §7.9.2 top-down parent-hash verification over all non-blank parent nodes.
         * Throws [MlsValidationException] if any parent node fails parent-hash validation.
         */
        fun verifyParentHashes() {
            for (nodeIdx in nodes.indices) {
                if (MlsTreeMath.isLeaf(nodeIdx)) continue
                val parent = parentAt(nodeIdx) ?: continue
                val leftChild = MlsTreeMath.left(nodeIdx)
                val rightChild = MlsTreeMath.right(nodeIdx)

                val leftValid = isParentHashValidForChild(nodeIdx, parent, child = leftChild, sibling = rightChild)
                val rightValid = isParentHashValidForChild(nodeIdx, parent, child = rightChild, sibling = leftChild)
                val matchCount = (if (leftValid) 1 else 0) + (if (rightValid) 1 else 0)
                if (matchCount != 1) {
                    throw MlsValidationException(
                        "Parent-hash verification failed at parent node $nodeIdx (matches=$matchCount)"
                    )
                }
            }
        }

        private fun isParentHashValidForChild(
            parentIdx: Int,
            parent: ParentNode,
            child: Int,
            sibling: Int,
        ): Boolean {
            val excludedSet = parent.unmergedLeaves.toSet()
            val originalSiblingHash = treeHash(sibling, excludedLeaves = excludedSet)
            val expectedPh = computeParentHash(parent.encryptionKey, parent.parentHash, originalSiblingHash)

            val childResolution = resolution(child)
            val childResSet = childResolution.toSet()
            val unmergedUnderChild = parent.unmergedLeaves
                .map { MlsTreeMath.leafToNode(it) }
                .filter { MlsTreeMath.isDescendant(it, child, leafCount) }
                .toSet()

            var matches = 0
            for (dNode in childResolution) {
                val dParentHash = when (val n = nodes[dNode]) {
                    is RatchetNode.Parent -> n.parentNode.parentHash
                    is RatchetNode.Leaf -> (n.leafNode.source as? LeafNodeSource.Commit)?.parentHash
                    null -> null
                } ?: continue
                if (MlsCrypto.constantTimeEquals(dParentHash, expectedPh)) {
                    if ((childResSet - dNode) == unmergedUnderChild) {
                        matches++
                    }
                }
            }
            return matches == 1
        }

        fun copyDeep(): RatchetTree = RatchetTree(ArrayList(nodes))

        /** Encodes `optional<Node> ratchet_tree<V>` trimming trailing blank nodes per RFC 9420 §12.4.3.3. */
        fun encode(): ByteArray {
            val lastNonBlank = nodes.indexOfLast { it != null }
            return MlsTlsCodec.encode {
                writeVector {
                    for (i in 0..lastNonBlank) {
                        val node = nodes[i]
                        writeOptional(node != null) { node!!.encode(this) }
                    }
                }
            }
        }

        fun encodeFullForSnapshot(): ByteArray = encode()

        companion object {
            fun decode(bytes: ByteArray): RatchetTree {
                val rawItems = MlsTlsCodec.decodeExact(bytes) {
                    readVectorItems { r -> r.readOptional { nr -> RatchetNode.decode(nr) } }
                }
                if (rawItems.isEmpty() || rawItems.last() == null) {
                    throw MlsValidationException("ratchet_tree must be non-empty and end with a non-blank node")
                }
                for (i in rawItems.indices) {
                    val item = rawItems[i] ?: continue
                    if (MlsTreeMath.isLeaf(i) && item !is RatchetNode.Leaf) {
                        throw MlsValidationException("Even node index $i must contain LeafNode")
                    }
                    if (!MlsTreeMath.isLeaf(i) && item !is RatchetNode.Parent) {
                        throw MlsValidationException("Odd node index $i must contain ParentNode")
                    }
                }
                var fullSize = 1
                while (fullSize < rawItems.size) {
                    fullSize = fullSize * 2 + 1
                }
                val padded = ArrayList<RatchetNode?>(fullSize)
                padded.addAll(rawItems)
                while (padded.size < fullSize) {
                    padded.add(null)
                }
                return RatchetTree(padded)
            }
        }
    }

    internal data class GroupContext(
        val version: Int,
        val cipherSuite: Int,
        val groupId: ByteArray,
        val epoch: Long,
        val treeHash: ByteArray,
        val confirmedTranscriptHash: ByteArray,
        val extensions: List<MlsExtension>,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeUint16(version)
            writer.writeUint16(cipherSuite)
            writer.writeOpaqueVar(groupId)
            writer.writeUint64(epoch)
            writer.writeOpaqueVar(treeHash)
            writer.writeOpaqueVar(confirmedTranscriptHash)
            writer.writeVector {
                for (ext in extensions) {
                    ext.encode(this)
                }
            }
        }

        fun encode(): ByteArray = MlsTlsCodec.encode { encode(this) }

        companion object {
            fun decode(reader: MlsTlsReader): GroupContext = GroupContext(
                version = reader.readUint16(),
                cipherSuite = reader.readUint16(),
                groupId = reader.readOpaqueVar(),
                epoch = reader.readUint64(),
                treeHash = reader.readOpaqueVar(),
                confirmedTranscriptHash = reader.readOpaqueVar(),
                extensions = reader.readVectorItems { MlsExtension.decode(it) },
            )
        }
    }

    internal data class KeyPackage(
        val version: Int,
        val cipherSuite: Int,
        val initKey: ByteArray,
        val leafNode: LeafNode,
        val extensions: List<MlsExtension>,
        val signature: ByteArray,
    ) {
        fun encodeTbs(): ByteArray = MlsTlsCodec.encode {
            writeUint16(version)
            writeUint16(cipherSuite)
            writeOpaqueVar(initKey)
            leafNode.encode(this)
            writeVector {
                for (ext in extensions) {
                    ext.encode(this)
                }
            }
        }

        fun encode(writer: MlsTlsWriter) {
            writer.writeUint16(version)
            writer.writeUint16(cipherSuite)
            writer.writeOpaqueVar(initKey)
            leafNode.encode(writer)
            writer.writeVector {
                for (ext in extensions) {
                    ext.encode(this)
                }
            }
            writer.writeOpaqueVar(signature)
        }

        fun encode(): ByteArray = MlsTlsCodec.encode { encode(this) }

        companion object {
            fun decode(reader: MlsTlsReader): KeyPackage = KeyPackage(
                version = reader.readUint16(),
                cipherSuite = reader.readUint16(),
                initKey = reader.readOpaqueVar(),
                leafNode = LeafNode.decode(reader),
                extensions = reader.readVectorItems { MlsExtension.decode(it) },
                signature = reader.readOpaqueVar(),
            )
        }
    }

    internal sealed class Proposal {
        data class Add(val keyPackage: KeyPackage) : Proposal()
        data class Update(val leafNode: LeafNode) : Proposal()
        data class Remove(val removedLeafIndex: Int) : Proposal()
        data class PreSharedKey(val psk: MlsPreSharedKeyId) : Proposal()
        data class ReInit(
            val groupId: ByteArray,
            val version: Int,
            val cipherSuite: Int,
            val extensions: List<MlsExtension>,
        ) : Proposal()
        data class ExternalInit(val kemOutput: ByteArray) : Proposal()
        data class GroupContextExtensions(val extensions: List<MlsExtension>) : Proposal()

        fun encode(writer: MlsTlsWriter) {
            when (this) {
                is Add -> {
                    writer.writeUint16(PROPOSAL_ADD)
                    keyPackage.encode(writer)
                }
                is Update -> {
                    writer.writeUint16(PROPOSAL_UPDATE)
                    leafNode.encode(writer)
                }
                is Remove -> {
                    writer.writeUint16(PROPOSAL_REMOVE)
                    writer.writeUint32(removedLeafIndex)
                }
                is PreSharedKey -> {
                    writer.writeUint16(PROPOSAL_PSK)
                    psk.encode(writer)
                }
                is ReInit -> {
                    writer.writeUint16(PROPOSAL_REINIT)
                    writer.writeOpaqueVar(groupId)
                    writer.writeUint16(version)
                    writer.writeUint16(cipherSuite)
                    writer.writeVector { extensions.forEach { it.encode(this) } }
                }
                is ExternalInit -> {
                    writer.writeUint16(PROPOSAL_EXTERNAL_INIT)
                    writer.writeOpaqueVar(kemOutput)
                }
                is GroupContextExtensions -> {
                    writer.writeUint16(PROPOSAL_GROUP_CONTEXT_EXTENSIONS)
                    writer.writeVector { extensions.forEach { it.encode(this) } }
                }
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): Proposal = when (val type = reader.readUint16()) {
                PROPOSAL_ADD -> Add(KeyPackage.decode(reader))
                PROPOSAL_UPDATE -> Update(LeafNode.decode(reader))
                PROPOSAL_REMOVE -> Remove(reader.readUint32Int())
                PROPOSAL_PSK -> PreSharedKey(MlsPreSharedKeyId.decode(reader))
                PROPOSAL_REINIT -> ReInit(
                    groupId = reader.readOpaqueVar(),
                    version = reader.readUint16(),
                    cipherSuite = reader.readUint16(),
                    extensions = reader.readVectorItems { MlsExtension.decode(it) },
                )
                PROPOSAL_EXTERNAL_INIT -> ExternalInit(reader.readOpaqueVar())
                PROPOSAL_GROUP_CONTEXT_EXTENSIONS ->
                    GroupContextExtensions(reader.readVectorItems { MlsExtension.decode(it) })
                else -> throw MlsCodecException("Unsupported ProposalType: 0x${type.toString(16)}")
            }
        }
    }

    internal sealed class ProposalOrRef {
        data class Inline(val proposal: Proposal) : ProposalOrRef()
        data class Reference(val proposalRef: ByteArray) : ProposalOrRef()

        fun encode(writer: MlsTlsWriter) {
            when (this) {
                is Inline -> {
                    writer.writeUint8(PROPOSAL_OR_REF_PROPOSAL)
                    proposal.encode(writer)
                }
                is Reference -> {
                    writer.writeUint8(PROPOSAL_OR_REF_REFERENCE)
                    writer.writeOpaqueVar(proposalRef)
                }
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): ProposalOrRef = when (val t = reader.readUint8()) {
                PROPOSAL_OR_REF_PROPOSAL -> Inline(Proposal.decode(reader))
                PROPOSAL_OR_REF_REFERENCE -> Reference(reader.readOpaqueVar())
                else -> throw MlsCodecException("Invalid ProposalOrRefType: $t")
            }
        }
    }

    internal data class UpdatePathNode(
        val encryptionKey: ByteArray,
        val encryptedPathSecret: List<MlsHpkeCiphertext>,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeOpaqueVar(encryptionKey)
            writer.writeVector { encryptedPathSecret.forEach { it.encode(this) } }
        }

        companion object {
            fun decode(reader: MlsTlsReader): UpdatePathNode = UpdatePathNode(
                encryptionKey = reader.readOpaqueVar(),
                encryptedPathSecret = reader.readVectorItems { MlsHpkeCiphertext.decode(it) },
            )
        }
    }

    internal data class UpdatePath(
        val leafNode: LeafNode,
        val nodes: List<UpdatePathNode>,
    ) {
        fun encode(writer: MlsTlsWriter) {
            leafNode.encode(writer)
            writer.writeVector { nodes.forEach { it.encode(this) } }
        }

        companion object {
            fun decode(reader: MlsTlsReader): UpdatePath = UpdatePath(
                leafNode = LeafNode.decode(reader),
                nodes = reader.readVectorItems { UpdatePathNode.decode(it) },
            )
        }
    }

    internal data class Commit(
        val proposals: List<ProposalOrRef>,
        val path: UpdatePath?,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeVector { proposals.forEach { it.encode(this) } }
            writer.writeOptional(path != null) { path!!.encode(this) }
        }

        companion object {
            fun decode(reader: MlsTlsReader): Commit = Commit(
                proposals = reader.readVectorItems { ProposalOrRef.decode(it) },
                path = reader.readOptional { UpdatePath.decode(it) },
            )
        }
    }

    internal sealed class Sender(val senderType: Int) {
        data class Member(val leafIndex: Int) : Sender(SENDER_TYPE_MEMBER)
        data class External(val senderIndex: Int) : Sender(SENDER_TYPE_EXTERNAL)
        data object NewMemberProposal : Sender(SENDER_TYPE_NEW_MEMBER_PROPOSAL)
        data object NewMemberCommit : Sender(SENDER_TYPE_NEW_MEMBER_COMMIT)

        fun encode(writer: MlsTlsWriter) {
            writer.writeUint8(senderType)
            when (this) {
                is Member -> writer.writeUint32(leafIndex)
                is External -> writer.writeUint32(senderIndex)
                NewMemberProposal, NewMemberCommit -> Unit
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): Sender = when (val t = reader.readUint8()) {
                SENDER_TYPE_MEMBER -> Member(reader.readUint32Int())
                SENDER_TYPE_EXTERNAL -> External(reader.readUint32Int())
                SENDER_TYPE_NEW_MEMBER_PROPOSAL -> NewMemberProposal
                SENDER_TYPE_NEW_MEMBER_COMMIT -> NewMemberCommit
                else -> throw MlsCodecException("Invalid SenderType: $t")
            }
        }
    }

    internal sealed class FramedPayload {
        data class ApplicationPayload(val applicationData: ByteArray) : FramedPayload()
        data class ProposalPayload(val proposal: Proposal) : FramedPayload()
        data class CommitPayload(val commit: Commit) : FramedPayload()

        fun encode(writer: MlsTlsWriter) {
            when (this) {
                is ApplicationPayload -> writer.writeOpaqueVar(applicationData)
                is ProposalPayload -> proposal.encode(writer)
                is CommitPayload -> commit.encode(writer)
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader, contentType: Int): FramedPayload = when (contentType) {
                CONTENT_TYPE_APPLICATION -> ApplicationPayload(reader.readOpaqueVar())
                CONTENT_TYPE_PROPOSAL -> ProposalPayload(Proposal.decode(reader))
                CONTENT_TYPE_COMMIT -> CommitPayload(Commit.decode(reader))
                else -> throw MlsCodecException("Invalid ContentType: $contentType")
            }
        }
    }

    internal data class FramedContent(
        val groupId: ByteArray,
        val epoch: Long,
        val sender: Sender,
        val authenticatedData: ByteArray,
        val contentType: Int,
        val payload: FramedPayload,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeOpaqueVar(groupId)
            writer.writeUint64(epoch)
            sender.encode(writer)
            writer.writeOpaqueVar(authenticatedData)
            writer.writeUint8(contentType)
            payload.encode(writer)
        }

        fun encode(): ByteArray = MlsTlsCodec.encode { encode(this) }

        companion object {
            fun decode(reader: MlsTlsReader): FramedContent {
                val groupId = reader.readOpaqueVar()
                val epoch = reader.readUint64()
                val sender = Sender.decode(reader)
                val aad = reader.readOpaqueVar()
                val ct = reader.readUint8()
                val payload = FramedPayload.decode(reader, ct)
                return FramedContent(groupId, epoch, sender, aad, ct, payload)
            }
        }
    }

    internal data class FramedContentAuthData(
        val signature: ByteArray,
        val confirmationTag: ByteArray?,
    ) {
        fun encode(writer: MlsTlsWriter, contentType: Int) {
            writer.writeOpaqueVar(signature)
            if (contentType == CONTENT_TYPE_COMMIT) {
                writer.writeOpaqueVar(
                    confirmationTag ?: throw MlsCodecException("Commit auth requires confirmation_tag")
                )
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader, contentType: Int): FramedContentAuthData {
                val sig = reader.readOpaqueVar()
                val tag = if (contentType == CONTENT_TYPE_COMMIT) reader.readOpaqueVar() else null
                return FramedContentAuthData(sig, tag)
            }
        }
    }

    internal data class PublicMessage(
        val content: FramedContent,
        val auth: FramedContentAuthData,
        val membershipTag: ByteArray?,
    ) {
        fun encode(): ByteArray = MlsTlsCodec.encode {
            content.encode(this)
            auth.encode(this, content.contentType)
            if (content.sender is Sender.Member) {
                writeOpaqueVar(
                    membershipTag ?: throw MlsCodecException("Member PublicMessage requires membership_tag")
                )
            }
        }

        companion object {
            fun decode(reader: MlsTlsReader): PublicMessage {
                val content = FramedContent.decode(reader)
                val auth = FramedContentAuthData.decode(reader, content.contentType)
                val tag = if (content.sender is Sender.Member) reader.readOpaqueVar() else null
                return PublicMessage(content, auth, tag)
            }
        }
    }

    internal data class PrivateMessage(
        val groupId: ByteArray,
        val epoch: Long,
        val contentType: Int,
        val authenticatedData: ByteArray,
        val encryptedSenderData: ByteArray,
        val ciphertext: ByteArray,
    ) {
        fun encode(): ByteArray = MlsTlsCodec.encode {
            writeOpaqueVar(groupId)
            writeUint64(epoch)
            writeUint8(contentType)
            writeOpaqueVar(authenticatedData)
            writeOpaqueVar(encryptedSenderData)
            writeOpaqueVar(ciphertext)
        }

        companion object {
            fun decode(reader: MlsTlsReader): PrivateMessage = PrivateMessage(
                groupId = reader.readOpaqueVar(),
                epoch = reader.readUint64(),
                contentType = reader.readUint8(),
                authenticatedData = reader.readOpaqueVar(),
                encryptedSenderData = reader.readOpaqueVar(),
                ciphertext = reader.readOpaqueVar(),
            )
        }
    }

    internal data class SenderData(
        val leafIndex: Int,
        val generation: Long,
        val reuseGuard: ByteArray,
    )

    internal data class GroupSecrets(
        val joinerSecret: ByteArray,
        val pathSecret: ByteArray?,
        val psks: List<MlsPreSharedKeyId>,
    ) {
        fun zeroize() {
            joinerSecret.fill(0)
            pathSecret?.fill(0)
        }

        fun encode(): ByteArray = MlsTlsCodec.encode {
            writeOpaqueVar(joinerSecret)
            writeOptional(pathSecret != null) {
                writeOpaqueVar(pathSecret!!)
            }
            writeVector { psks.forEach { it.encode(this) } }
        }

        companion object {
            fun decode(reader: MlsTlsReader): GroupSecrets = GroupSecrets(
                joinerSecret = reader.readOpaqueVar(),
                pathSecret = reader.readOptional { it.readOpaqueVar() },
                psks = reader.readVectorItems { MlsPreSharedKeyId.decode(it) },
            )
        }
    }

    internal data class EncryptedGroupSecrets(
        val newMemberRef: ByteArray,
        val encryptedGroupSecrets: MlsHpkeCiphertext,
    ) {
        fun encode(writer: MlsTlsWriter) {
            writer.writeOpaqueVar(newMemberRef)
            encryptedGroupSecrets.encode(writer)
        }

        companion object {
            fun decode(reader: MlsTlsReader): EncryptedGroupSecrets = EncryptedGroupSecrets(
                newMemberRef = reader.readOpaqueVar(),
                encryptedGroupSecrets = MlsHpkeCiphertext.decode(reader),
            )
        }
    }

    internal data class Welcome(
        val cipherSuite: Int,
        val secrets: List<EncryptedGroupSecrets>,
        val encryptedGroupInfo: ByteArray,
    ) {
        fun encode(): ByteArray = MlsTlsCodec.encode {
            writeUint16(cipherSuite)
            writeVector { secrets.forEach { it.encode(this) } }
            writeOpaqueVar(encryptedGroupInfo)
        }

        companion object {
            fun decode(reader: MlsTlsReader): Welcome = Welcome(
                cipherSuite = reader.readUint16(),
                secrets = reader.readVectorItems { EncryptedGroupSecrets.decode(it) },
                encryptedGroupInfo = reader.readOpaqueVar(),
            )
        }
    }

    internal data class GroupInfo(
        val groupContext: GroupContext,
        val extensions: List<MlsExtension>,
        val confirmationTag: ByteArray,
        val signer: Int,
        val signature: ByteArray,
    ) {
        fun encodeTbs(): ByteArray = MlsTlsCodec.encode {
            groupContext.encode(this)
            writeVector { extensions.forEach { it.encode(this) } }
            writeOpaqueVar(confirmationTag)
            writeUint32(signer)
        }

        fun encode(): ByteArray = MlsTlsCodec.encode {
            groupContext.encode(this)
            writeVector { extensions.forEach { it.encode(this) } }
            writeOpaqueVar(confirmationTag)
            writeUint32(signer)
            writeOpaqueVar(signature)
        }

        companion object {
            fun decode(reader: MlsTlsReader): GroupInfo = GroupInfo(
                groupContext = GroupContext.decode(reader),
                extensions = reader.readVectorItems { MlsExtension.decode(it) },
                confirmationTag = reader.readOpaqueVar(),
                signer = reader.readUint32Int(),
                signature = reader.readOpaqueVar(),
            )
        }
    }

    companion object {
        const val WIRE_FORMAT_PUBLIC_MESSAGE = 0x0001
        const val WIRE_FORMAT_PRIVATE_MESSAGE = 0x0002
        const val WIRE_FORMAT_WELCOME = 0x0003
        const val WIRE_FORMAT_GROUP_INFO = 0x0004
        const val WIRE_FORMAT_KEY_PACKAGE = 0x0005

        const val CONTENT_TYPE_APPLICATION = 1
        const val CONTENT_TYPE_PROPOSAL = 2
        const val CONTENT_TYPE_COMMIT = 3

        const val SENDER_TYPE_MEMBER = 1
        const val SENDER_TYPE_EXTERNAL = 2
        const val SENDER_TYPE_NEW_MEMBER_PROPOSAL = 3
        const val SENDER_TYPE_NEW_MEMBER_COMMIT = 4

        const val CREDENTIAL_TYPE_BASIC = 0x0001
        const val CREDENTIAL_TYPE_X509 = 0x0002

        const val LEAF_SOURCE_KEY_PACKAGE = 1
        const val LEAF_SOURCE_UPDATE = 2
        const val LEAF_SOURCE_COMMIT = 3

        const val NODE_TYPE_LEAF = 1
        const val NODE_TYPE_PARENT = 2

        const val EXTENSION_APPLICATION_ID = 0x0001
        const val EXTENSION_RATCHET_TREE = 0x0002
        const val EXTENSION_REQUIRED_CAPABILITIES = 0x0003
        const val EXTENSION_EXTERNAL_PUB = 0x0004
        const val EXTENSION_EXTERNAL_SENDERS = 0x0005

        const val PROPOSAL_ADD = 0x0001
        const val PROPOSAL_UPDATE = 0x0002
        const val PROPOSAL_REMOVE = 0x0003
        const val PROPOSAL_PSK = 0x0004
        const val PROPOSAL_REINIT = 0x0005
        const val PROPOSAL_EXTERNAL_INIT = 0x0006
        const val PROPOSAL_GROUP_CONTEXT_EXTENSIONS = 0x0007

        const val PROPOSAL_OR_REF_PROPOSAL = 1
        const val PROPOSAL_OR_REF_REFERENCE = 2

        const val SAFETY_NUMBER_EXPORTER_LABEL = "lightrcs-safety-number-v1"
        private const val MAX_KEY_PACKAGE_BATCH = 100
        private const val MAX_PENDING_PROPOSALS = 256
        private const val LIFETIME_SKEW_SECONDS = 300L
        private const val DEFAULT_KEY_PACKAGE_TTL_SECONDS = 90L * 86_400L
        private const val SNAPSHOT_MAGIC: Long = 0x4C524353L // "LRCS"
        private const val IDENTITY_SNAPSHOT_MAGIC: Long = 0x4C524944L // "LRID"
        private const val KEY_PACKAGE_BLOB_MAGIC: Long = 0x4C524B50L // "LRKP"
        private const val SNAPSHOT_VERSION: Int = 1

        private val TEN_POW_60: BigInteger = BigInteger.TEN.pow(60)
        private val MIME_PREFIX_BYTES = "Content-Type:".encodeToByteArray()
        private val CRLF_CRLF = "\r\n\r\n".encodeToByteArray()

        internal fun computeParentHash(
            encryptionKey: ByteArray,
            parentHash: ByteArray,
            originalSiblingTreeHash: ByteArray,
        ): ByteArray {
            val input = MlsTlsCodec.encode {
                writeOpaqueVar(encryptionKey)
                writeOpaqueVar(parentHash)
                writeOpaqueVar(originalSiblingTreeHash)
            }
            return MlsCrypto.sha256(input)
        }

        internal fun wrapMlsMessage(wireFormat: Int, body: ByteArray): ByteArray = MlsTlsCodec.encode(4 + body.size) {
            writeUint16(MlsCrypto.PROTOCOL_VERSION_MLS10)
            writeUint16(wireFormat)
            writeBytes(body)
        }

        internal fun unwrapMlsMessage(wireBytes: ByteArray): Pair<Int, ByteArray> {
            val reader = MlsTlsReader(wireBytes)
            val version = reader.readUint16()
            if (version != MlsCrypto.PROTOCOL_VERSION_MLS10) {
                throw MlsValidationException("Unsupported MLSMessage protocol version: 0x${version.toString(16)}")
            }
            val wireFormat = reader.readUint16()
            val body = reader.readRemainingBytes()
            return wireFormat to body
        }

        internal fun isMlsMessageWithFormat(bytes: ByteArray, expectedWireFormat: Int): Boolean {
            if (bytes.size < 4) return false
            val version = ((bytes[0].toInt() and 0xFF) shl 8) or (bytes[1].toInt() and 0xFF)
            val wireFormat = ((bytes[2].toInt() and 0xFF) shl 8) or (bytes[3].toInt() and 0xFF)
            return version == MlsCrypto.PROTOCOL_VERSION_MLS10 && wireFormat == expectedWireFormat
        }

        internal fun encodeFramedContentTbs(
            wireFormat: Int,
            framedContentBytes: ByteArray,
            senderType: Int,
            groupContext: GroupContext,
        ): ByteArray = MlsTlsCodec.encode {
            writeUint16(MlsCrypto.PROTOCOL_VERSION_MLS10)
            writeUint16(wireFormat)
            writeBytes(framedContentBytes)
            if (senderType == SENDER_TYPE_MEMBER || senderType == SENDER_TYPE_NEW_MEMBER_COMMIT) {
                groupContext.encode(this)
            }
        }

        internal fun encodePrivateContentAad(
            groupId: ByteArray,
            epoch: Long,
            contentType: Int,
            authenticatedData: ByteArray,
        ): ByteArray = MlsTlsCodec.encode {
            writeOpaqueVar(groupId)
            writeUint64(epoch)
            writeUint8(contentType)
            writeOpaqueVar(authenticatedData)
        }

        internal fun encodeSenderDataAad(
            groupId: ByteArray,
            epoch: Long,
            contentType: Int,
        ): ByteArray = MlsTlsCodec.encode {
            writeOpaqueVar(groupId)
            writeUint64(epoch)
            writeUint8(contentType)
        }

        internal fun encodeMimeApplicationPayload(contentType: String, plaintext: ByteArray): ByteArray {
            val header = "Content-Type: $contentType\r\n\r\n".encodeToByteArray()
            val out = ByteArray(header.size + plaintext.size)
            header.copyInto(out, 0)
            plaintext.copyInto(out, header.size)
            return out
        }

        internal fun decodeMimeApplicationPayload(raw: ByteArray): Pair<String, ByteArray> {
            if (raw.size >= MIME_PREFIX_BYTES.size + CRLF_CRLF.size) {
                var prefixMatches = true
                for (i in MIME_PREFIX_BYTES.indices) {
                    val a = raw[i].toInt().toChar().lowercaseChar()
                    val b = MIME_PREFIX_BYTES[i].toInt().toChar().lowercaseChar()
                    if (a != b) {
                        prefixMatches = false
                        break
                    }
                }
                if (prefixMatches) {
                    val sepIdx = indexOfBytes(raw, CRLF_CRLF)
                    if (sepIdx >= MIME_PREFIX_BYTES.size) {
                        val contentType = raw
                            .copyOfRange(MIME_PREFIX_BYTES.size, sepIdx)
                            .decodeToString()
                            .trim()
                        val body = raw.copyOfRange(sepIdx + CRLF_CRLF.size, raw.size)
                        if (contentType.isNotEmpty()) {
                            return contentType to body
                        }
                    }
                }
            }
            return "text/plain" to raw
        }

        private fun indexOfBytes(haystack: ByteArray, needle: ByteArray): Int {
            outer@ for (i in 0..(haystack.size - needle.size)) {
                for (j in needle.indices) {
                    if (haystack[i + j] != needle[j]) continue@outer
                }
                return i
            }
            return -1
        }
    }
}

internal fun ByteArray.toHex(): String {
    val chars = CharArray(size * 2)
    val alphabet = "0123456789abcdef"
    for (i in indices) {
        val v = this[i].toInt() and 0xFF
        chars[i * 2] = alphabet[v ushr 4]
        chars[i * 2 + 1] = alphabet[v and 0x0F]
    }
    return String(chars)
}

internal fun String.hexToBytes(): ByteArray {
    val cleaned = trim()
    require(cleaned.length % 2 == 0) { "Hex string must have even length: ${cleaned.length}" }
    val out = ByteArray(cleaned.length / 2)
    for (i in out.indices) {
        val hi = Character.digit(cleaned[i * 2], 16)
        val lo = Character.digit(cleaned[i * 2 + 1], 16)
        require(hi >= 0 && lo >= 0) { "Invalid hex character at index ${i * 2}" }
        out[i] = ((hi shl 4) or lo).toByte()
    }
    return out
}
