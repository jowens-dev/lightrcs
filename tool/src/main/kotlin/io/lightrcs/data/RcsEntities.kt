package io.lightrcs.data

import androidx.annotation.Keep
import androidx.room.DatabaseView
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.PrimaryKey

@Keep
object MessageDirection {
    const val IN: String = "IN"
    const val OUT: String = "OUT"
}

@Keep
object DeliveryState {
    const val QUEUED: String = "QUEUED"
    const val SENT: String = "SENT"
    const val DELIVERED: String = "DELIVERED"
    const val READ: String = "READ"
    const val FAILED: String = "FAILED"
}

@Keep
object AttachmentTransferState {
    const val PENDING: String = "PENDING"
    const val UPLOADING: String = "UPLOADING"
    const val DOWNLOADING: String = "DOWNLOADING"
    const val COMPLETED: String = "COMPLETED"
    const val FAILED: String = "FAILED"
}

@Keep
object ParticipantRole {
    const val ADMIN: String = "ADMIN"
    const val MEMBER: String = "MEMBER"
    const val SELF: String = "SELF"
}

/**
 * Conversation thread table. Intentionally omits any duplicate `mlsEpoch` column:
 * current MLS epoch and era are derived exclusively from `mls_groups` via [ThreadSummaryView].
 */
@Keep
@Entity(
    tableName = "threads",
    indices = [
        Index(value = ["lastTimestampMs"], orders = [Index.Order.DESC]),
        Index(value = ["mlsGroupId"]),
    ],
)
data class ThreadEntity(
    @PrimaryKey val id: String,
    val isGroup: Boolean,
    val title: String,
    val lastMessageId: String? = null,
    val lastMessagePreview: String = "",
    val lastTimestampMs: Long = 0L,
    val unreadCount: Int = 0,
    val mlsGroupId: ByteArray? = null,
    val mlsTier: String = "LAB_EXPERIMENTAL_JVM",
    val muted: Boolean = false,
) {
    override fun equals(other: Any?): Boolean =
        other is ThreadEntity &&
            id == other.id &&
            isGroup == other.isGroup &&
            title == other.title &&
            lastMessageId == other.lastMessageId &&
            lastMessagePreview == other.lastMessagePreview &&
            lastTimestampMs == other.lastTimestampMs &&
            unreadCount == other.unreadCount &&
            (mlsGroupId?.contentEquals(other.mlsGroupId) ?: (other.mlsGroupId == null)) &&
            mlsTier == other.mlsTier &&
            muted == other.muted

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + isGroup.hashCode()
        result = 31 * result + title.hashCode()
        result = 31 * result + (lastMessageId?.hashCode() ?: 0)
        result = 31 * result + lastMessagePreview.hashCode()
        result = 31 * result + lastTimestampMs.hashCode()
        result = 31 * result + unreadCount
        result = 31 * result + (mlsGroupId?.contentHashCode() ?: 0)
        result = 31 * result + mlsTier.hashCode()
        result = 31 * result + muted.hashCode()
        return result
    }
}

@Keep
@Entity(
    tableName = "participants",
    primaryKeys = ["threadId", "sipUri"],
    foreignKeys = [
        ForeignKey(
            entity = ThreadEntity::class,
            parentColumns = ["id"],
            childColumns = ["threadId"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
    indices = [
        Index(value = ["threadId"]),
        Index(value = ["phoneE164"]),
    ],
)
data class ParticipantEntity(
    val threadId: String,
    val sipUri: String,
    val displayName: String,
    val phoneE164: String? = null,
    val contactId: Long? = null,
    val role: String = ParticipantRole.MEMBER,
)

@Keep
@Entity(
    tableName = "messages",
    foreignKeys = [
        ForeignKey(
            entity = ThreadEntity::class,
            parentColumns = ["id"],
            childColumns = ["threadId"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
    indices = [
        Index(
            value = ["threadId", "sentAtMs"],
            orders = [Index.Order.ASC, Index.Order.DESC],
        ),
    ],
)
data class MessageEntity(
    @PrimaryKey val id: String,
    val threadId: String,
    val senderSipUri: String,
    val direction: String,
    val bodyText: String,
    val contentType: String = "text/plain",
    val sentAtMs: Long,
    val receivedAtMs: Long,
    val deliveryState: String,
    val isEncrypted: Boolean = false,
    val mlsEpoch: Long? = null,
)

@Keep
@Entity(
    tableName = "attachments",
    foreignKeys = [
        ForeignKey(
            entity = MessageEntity::class,
            parentColumns = ["id"],
            childColumns = ["messageId"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
    indices = [
        Index(value = ["messageId"]),
    ],
)
data class AttachmentEntity(
    @PrimaryKey val id: String,
    val messageId: String,
    val mimeType: String,
    val fileName: String,
    val sizeBytes: Long,
    val durationMs: Long? = null,
    val remoteUrl: String? = null,
    val mediaKeyWrapped: ByteArray? = null,
    val sha256Hex: String? = null,
    val localRelPath: String? = null,
    val transferState: String = AttachmentTransferState.PENDING,
) {
    override fun equals(other: Any?): Boolean =
        other is AttachmentEntity &&
            id == other.id &&
            messageId == other.messageId &&
            mimeType == other.mimeType &&
            fileName == other.fileName &&
            sizeBytes == other.sizeBytes &&
            durationMs == other.durationMs &&
            remoteUrl == other.remoteUrl &&
            (mediaKeyWrapped?.contentEquals(other.mediaKeyWrapped) ?: (other.mediaKeyWrapped == null)) &&
            sha256Hex == other.sha256Hex &&
            localRelPath == other.localRelPath &&
            transferState == other.transferState

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + messageId.hashCode()
        result = 31 * result + mimeType.hashCode()
        result = 31 * result + fileName.hashCode()
        result = 31 * result + sizeBytes.hashCode()
        result = 31 * result + (durationMs?.hashCode() ?: 0)
        result = 31 * result + (remoteUrl?.hashCode() ?: 0)
        result = 31 * result + (mediaKeyWrapped?.contentHashCode() ?: 0)
        result = 31 * result + (sha256Hex?.hashCode() ?: 0)
        result = 31 * result + (localRelPath?.hashCode() ?: 0)
        result = 31 * result + transferState.hashCode()
        return result
    }
}

/**
 * Single source of truth for MLS group epoch, era, ratchet tree, and wrapped epoch secrets.
 * [epochSecretsWrapped] MUST be AES-256-GCM wrapped via [KeyMaterialStore].
 */
@Keep
@Entity(tableName = "mls_groups")
data class MlsGroupEntity(
    @PrimaryKey val groupId: ByteArray,
    val epoch: Long,
    val era: Long = 1L,
    val mlsOpaqueToken: String? = null,
    val ratchetTreeBlob: ByteArray,
    val epochSecretsWrapped: ByteArray,
    val pendingCommitsBlob: ByteArray? = null,
    val updatedAtMs: Long,
) {
    override fun equals(other: Any?): Boolean =
        other is MlsGroupEntity &&
            groupId.contentEquals(other.groupId) &&
            epoch == other.epoch &&
            era == other.era &&
            mlsOpaqueToken == other.mlsOpaqueToken &&
            ratchetTreeBlob.contentEquals(other.ratchetTreeBlob) &&
            epochSecretsWrapped.contentEquals(other.epochSecretsWrapped) &&
            (pendingCommitsBlob?.contentEquals(other.pendingCommitsBlob) ?: (other.pendingCommitsBlob == null)) &&
            updatedAtMs == other.updatedAtMs

    override fun hashCode(): Int {
        var result = groupId.contentHashCode()
        result = 31 * result + epoch.hashCode()
        result = 31 * result + era.hashCode()
        result = 31 * result + (mlsOpaqueToken?.hashCode() ?: 0)
        result = 31 * result + ratchetTreeBlob.contentHashCode()
        result = 31 * result + epochSecretsWrapped.contentHashCode()
        result = 31 * result + (pendingCommitsBlob?.contentHashCode() ?: 0)
        result = 31 * result + updatedAtMs.hashCode()
        return result
    }
}

/**
 * One-time MLS KeyPackage init private keys.
 * [initPrivKeyWrapped] MUST be AES-256-GCM wrapped via [KeyMaterialStore] and deleted atomically
 * inside the same Room `@Transaction` when a Welcome consumes it.
 */
@Keep
@Entity(
    tableName = "mls_key_packages",
    indices = [
        Index(value = ["uploadedToKds", "expiresAtMs"]),
    ],
)
data class MlsKeyPackageEntity(
    @PrimaryKey val refHashHex: String,
    val publicPackageBytes: ByteArray,
    val initPrivKeyWrapped: ByteArray,
    val uploadedToKds: Boolean = false,
    val expiresAtMs: Long,
) {
    override fun equals(other: Any?): Boolean =
        other is MlsKeyPackageEntity &&
            refHashHex == other.refHashHex &&
            publicPackageBytes.contentEquals(other.publicPackageBytes) &&
            initPrivKeyWrapped.contentEquals(other.initPrivKeyWrapped) &&
            uploadedToKds == other.uploadedToKds &&
            expiresAtMs == other.expiresAtMs

    override fun hashCode(): Int {
        var result = refHashHex.hashCode()
        result = 31 * result + publicPackageBytes.contentHashCode()
        result = 31 * result + initPrivKeyWrapped.contentHashCode()
        result = 31 * result + uploadedToKds.hashCode()
        result = 31 * result + expiresAtMs.hashCode()
        return result
    }
}

@Keep
@Entity(
    tableName = "outbox_queue",
    foreignKeys = [
        ForeignKey(
            entity = MessageEntity::class,
            parentColumns = ["id"],
            childColumns = ["messageId"],
            onDelete = ForeignKey.CASCADE,
        ),
    ],
    indices = [
        Index(value = ["nextRetryAtMs"], orders = [Index.Order.ASC]),
        Index(value = ["threadId"]),
    ],
)
data class OutboxQueueEntity(
    @PrimaryKey val messageId: String,
    val threadId: String,
    val attemptCount: Int = 0,
    val nextRetryAtMs: Long,
    val lastError: String? = null,
)

@Keep
@DatabaseView(
    viewName = "thread_summaries",
    value = """
        SELECT
            t.id AS id,
            t.isGroup AS isGroup,
            t.title AS title,
            t.lastMessageId AS lastMessageId,
            t.lastMessagePreview AS lastMessagePreview,
            t.lastTimestampMs AS lastTimestampMs,
            t.unreadCount AS unreadCount,
            t.mlsGroupId AS mlsGroupId,
            t.mlsTier AS mlsTier,
            t.muted AS muted,
            g.epoch AS mlsEpoch,
            g.era AS mlsEra
        FROM threads t
        LEFT JOIN mls_groups g ON t.mlsGroupId = g.groupId
    """,
)
data class ThreadSummaryView(
    val id: String,
    val isGroup: Boolean,
    val title: String,
    val lastMessageId: String?,
    val lastMessagePreview: String,
    val lastTimestampMs: Long,
    val unreadCount: Int,
    val mlsGroupId: ByteArray?,
    val mlsTier: String,
    val muted: Boolean,
    val mlsEpoch: Long?,
    val mlsEra: Long?,
) {
    override fun equals(other: Any?): Boolean =
        other is ThreadSummaryView &&
            id == other.id &&
            isGroup == other.isGroup &&
            title == other.title &&
            lastMessageId == other.lastMessageId &&
            lastMessagePreview == other.lastMessagePreview &&
            lastTimestampMs == other.lastTimestampMs &&
            unreadCount == other.unreadCount &&
            (mlsGroupId?.contentEquals(other.mlsGroupId) ?: (other.mlsGroupId == null)) &&
            mlsTier == other.mlsTier &&
            muted == other.muted &&
            mlsEpoch == other.mlsEpoch &&
            mlsEra == other.mlsEra

    override fun hashCode(): Int {
        var result = id.hashCode()
        result = 31 * result + isGroup.hashCode()
        result = 31 * result + title.hashCode()
        result = 31 * result + (lastMessageId?.hashCode() ?: 0)
        result = 31 * result + lastMessagePreview.hashCode()
        result = 31 * result + lastTimestampMs.hashCode()
        result = 31 * result + unreadCount
        result = 31 * result + (mlsGroupId?.contentHashCode() ?: 0)
        result = 31 * result + mlsTier.hashCode()
        result = 31 * result + muted.hashCode()
        result = 31 * result + (mlsEpoch?.hashCode() ?: 0)
        result = 31 * result + (mlsEra?.hashCode() ?: 0)
        return result
    }
}
