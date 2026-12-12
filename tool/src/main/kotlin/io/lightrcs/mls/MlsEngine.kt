package io.lightrcs.mls

enum class MlsEngineTier {
    LAB_EXPERIMENTAL_JVM,
    AUDITED_NATIVE_RUST,
}

data class MlsCiphertext(
    val groupId: ByteArray,
    val epoch: Long,
    val era: Long = 0L,
    val mlsOpaqueToken: String? = null,
    val wireBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        other is MlsCiphertext &&
            groupId.contentEquals(other.groupId) &&
            epoch == other.epoch &&
            era == other.era &&
            mlsOpaqueToken == other.mlsOpaqueToken &&
            wireBytes.contentEquals(other.wireBytes)

    override fun hashCode(): Int {
        var result = groupId.contentHashCode()
        result = 31 * result + epoch.hashCode()
        result = 31 * result + era.hashCode()
        result = 31 * result + (mlsOpaqueToken?.hashCode() ?: 0)
        result = 31 * result + wireBytes.contentHashCode()
        return result
    }
}

data class MlsCommitOutcome(
    val groupId: ByteArray,
    val newEpoch: Long,
    val era: Long = 0L,
    val commitBytes: ByteArray,
    val welcomeBytes: ByteArray? = null,
    val groupInfoBytes: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean =
        other is MlsCommitOutcome &&
            groupId.contentEquals(other.groupId) &&
            newEpoch == other.newEpoch &&
            era == other.era &&
            commitBytes.contentEquals(other.commitBytes) &&
            (welcomeBytes?.contentEquals(other.welcomeBytes) ?: (other.welcomeBytes == null)) &&
            (groupInfoBytes?.contentEquals(other.groupInfoBytes) ?: (other.groupInfoBytes == null))

    override fun hashCode(): Int {
        var result = groupId.contentHashCode()
        result = 31 * result + newEpoch.hashCode()
        result = 31 * result + era.hashCode()
        result = 31 * result + commitBytes.contentHashCode()
        result = 31 * result + (welcomeBytes?.contentHashCode() ?: 0)
        result = 31 * result + (groupInfoBytes?.contentHashCode() ?: 0)
        return result
    }
}

sealed interface MlsProcessOutcome {
    data class ApplicationMessage(
        val groupId: ByteArray,
        val epoch: Long,
        val senderCredentialUri: String,
        val contentType: String,
        val body: ByteArray,
    ) : MlsProcessOutcome {
        override fun equals(other: Any?): Boolean =
            other is ApplicationMessage &&
                groupId.contentEquals(other.groupId) &&
                epoch == other.epoch &&
                senderCredentialUri == other.senderCredentialUri &&
                contentType == other.contentType &&
                body.contentEquals(other.body)

        override fun hashCode(): Int {
            var result = groupId.contentHashCode()
            result = 31 * result + epoch.hashCode()
            result = 31 * result + senderCredentialUri.hashCode()
            result = 31 * result + contentType.hashCode()
            result = 31 * result + body.contentHashCode()
            return result
        }
    }

    data class CommitApplied(
        val groupId: ByteArray,
        val newEpoch: Long,
        val era: Long = 0L,
        val addedUris: List<String>,
        val removedUris: List<String>,
        val selfRemoved: Boolean,
    ) : MlsProcessOutcome {
        override fun equals(other: Any?): Boolean =
            other is CommitApplied &&
                groupId.contentEquals(other.groupId) &&
                newEpoch == other.newEpoch &&
                era == other.era &&
                addedUris == other.addedUris &&
                removedUris == other.removedUris &&
                selfRemoved == other.selfRemoved

        override fun hashCode(): Int {
            var result = groupId.contentHashCode()
            result = 31 * result + newEpoch.hashCode()
            result = 31 * result + era.hashCode()
            result = 31 * result + addedUris.hashCode()
            result = 31 * result + removedUris.hashCode()
            result = 31 * result + selfRemoved.hashCode()
            return result
        }
    }

    data class ProposalQueued(
        val groupId: ByteArray,
        val epoch: Long,
        val proposalRefHex: String,
    ) : MlsProcessOutcome {
        override fun equals(other: Any?): Boolean =
            other is ProposalQueued &&
                groupId.contentEquals(other.groupId) &&
                epoch == other.epoch &&
                proposalRefHex == other.proposalRefHex

        override fun hashCode(): Int {
            var result = groupId.contentHashCode()
            result = 31 * result + epoch.hashCode()
            result = 31 * result + proposalRefHex.hashCode()
            return result
        }
    }
}

interface MlsEngine {
    val tier: MlsEngineTier
    val cipherSuiteId: Int

    suspend fun initIdentity(sipUri: String, x509ChainDer: List<ByteArray> = emptyList()): ByteArray
    suspend fun generateKeyPackages(count: Int): List<ByteArray>
    suspend fun createGroup(
        groupId: ByteArray,
        peerKeyPackages: List<ByteArray>,
        era: Long = 1L,
    ): MlsCommitOutcome
    suspend fun joinFromWelcome(welcomeBytes: ByteArray): ByteArray
    suspend fun externalJoin(groupInfoBytes: ByteArray): MlsCommitOutcome
    suspend fun addMembers(groupId: ByteArray, peerKeyPackages: List<ByteArray>): MlsCommitOutcome
    suspend fun removeMembers(groupId: ByteArray, memberUris: List<String>): MlsCommitOutcome
    suspend fun updateSelfLeaf(groupId: ByteArray): MlsCommitOutcome
    suspend fun leaveGroup(groupId: ByteArray): MlsCommitOutcome
    suspend fun mergePendingCommit(groupId: ByteArray, confirmedEpoch: Long)
    suspend fun rollbackPendingCommit(groupId: ByteArray)
    suspend fun resetGroup(groupId: ByteArray)
    suspend fun encryptApplicationMessage(
        groupId: ByteArray,
        contentType: String,
        plaintext: ByteArray,
    ): MlsCiphertext
    suspend fun processIncomingMessage(wireBytes: ByteArray): MlsProcessOutcome
    suspend fun exportSafetyNumber(groupId: ByteArray): String
    suspend fun zeroizeInMemoryKeys()
}
