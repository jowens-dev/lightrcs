package io.lightrcs.data

import androidx.annotation.Keep
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.Transaction
import androidx.room.migration.Migration
import com.thelightphone.sdk.SealedLightContext
import com.thelightphone.sdk.buildDatabase
import kotlinx.coroutines.flow.Flow

@Keep
@Dao
interface ThreadDao {
    @Query("SELECT * FROM thread_summaries ORDER BY lastTimestampMs DESC")
    fun observeSummaries(): Flow<List<ThreadSummaryView>>

    @Query("SELECT * FROM thread_summaries WHERE unreadCount > 0 ORDER BY lastTimestampMs DESC")
    fun observeUnreadSummaries(): Flow<List<ThreadSummaryView>>

    @Query("SELECT * FROM thread_summaries WHERE id = :threadId")
    fun observeSummary(threadId: String): Flow<ThreadSummaryView?>

    @Query("SELECT * FROM thread_summaries WHERE id = :threadId")
    suspend fun getSummary(threadId: String): ThreadSummaryView?

    @Query("SELECT * FROM threads WHERE id = :threadId")
    suspend fun getById(threadId: String): ThreadEntity?

    @Query("SELECT * FROM threads WHERE mlsGroupId = :groupId LIMIT 1")
    suspend fun getByMlsGroupId(groupId: ByteArray): ThreadEntity?

    @Query("SELECT * FROM thread_summaries WHERE unreadCount > 0 ORDER BY lastTimestampMs DESC")
    suspend fun getUnreadSummariesSnapshot(): List<ThreadSummaryView>

    @Query("SELECT COALESCE(SUM(unreadCount), 0) FROM threads WHERE muted = 0")
    suspend fun getTotalUnreadCount(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(thread: ThreadEntity)

    @Query(
        """
        UPDATE threads
        SET lastMessageId = :messageId,
            lastMessagePreview = :preview,
            lastTimestampMs = CASE WHEN :timestampMs > lastTimestampMs THEN :timestampMs ELSE lastTimestampMs END,
            unreadCount = unreadCount + :unreadDelta
        WHERE id = :threadId
        """,
    )
    suspend fun updateLastMessage(
        threadId: String,
        messageId: String,
        preview: String,
        timestampMs: Long,
        unreadDelta: Int,
    )

    @Query("UPDATE threads SET unreadCount = 0 WHERE id = :threadId")
    suspend fun markRead(threadId: String)

    @Query("UPDATE threads SET muted = :muted WHERE id = :threadId")
    suspend fun setMuted(threadId: String, muted: Boolean)

    @Query("UPDATE threads SET mlsGroupId = :groupId, mlsTier = :mlsTier WHERE id = :threadId")
    suspend fun bindMlsGroup(threadId: String, groupId: ByteArray, mlsTier: String)

    @Query("DELETE FROM threads WHERE id = :threadId")
    suspend fun deleteById(threadId: String)
}

@Keep
@Dao
interface ParticipantDao {
    @Query("SELECT * FROM participants WHERE threadId = :threadId ORDER BY displayName ASC")
    fun observeByThread(threadId: String): Flow<List<ParticipantEntity>>

    @Query("SELECT * FROM participants WHERE threadId = :threadId ORDER BY displayName ASC")
    suspend fun getByThread(threadId: String): List<ParticipantEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(participants: List<ParticipantEntity>)

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(participant: ParticipantEntity)

    @Query("DELETE FROM participants WHERE threadId = :threadId AND sipUri = :sipUri")
    suspend fun remove(threadId: String, sipUri: String)
}

@Keep
@Dao
interface MessageDao {
    @Query("SELECT * FROM messages WHERE threadId = :threadId ORDER BY sentAtMs ASC")
    fun observeByThread(threadId: String): Flow<List<MessageEntity>>

    @Query("SELECT * FROM messages WHERE threadId = :threadId ORDER BY sentAtMs DESC LIMIT :limit")
    suspend fun getRecentByThread(threadId: String, limit: Int): List<MessageEntity>

    @Query("SELECT * FROM messages WHERE id = :messageId")
    suspend fun getById(messageId: String): MessageEntity?

    /**
     * Strictly idempotent insert keyed on IMDN message UUID (`messages.id`).
     * Returns `-1L` if a duplicate delivery arrives during push/retry races.
     */
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertIgnore(message: MessageEntity): Long

    @Query("UPDATE messages SET deliveryState = :deliveryState WHERE id = :messageId")
    suspend fun updateDeliveryState(messageId: String, deliveryState: String)

    @Query("UPDATE messages SET deliveryState = :newState WHERE id = :messageId AND deliveryState != 'READ'")
    suspend fun advanceDeliveryState(messageId: String, newState: String)

    @Query("SELECT * FROM messages WHERE threadId = :threadId AND direction = 'IN' AND deliveryState != 'READ'")
    suspend fun getUnreadIncoming(threadId: String): List<MessageEntity>

    @Query("UPDATE messages SET deliveryState = 'READ' WHERE threadId = :threadId AND direction = 'IN' AND deliveryState != 'READ'")
    suspend fun markIncomingRead(threadId: String)

    @Query(
        """
        UPDATE threads
        SET lastMessageId = :messageId,
            lastMessagePreview = :preview,
            lastTimestampMs = CASE WHEN :timestampMs > lastTimestampMs THEN :timestampMs ELSE lastTimestampMs END,
            unreadCount = unreadCount + :unreadDelta
        WHERE id = :threadId
        """,
    )
    suspend fun touchThreadSummary(
        threadId: String,
        messageId: String,
        preview: String,
        timestampMs: Long,
        unreadDelta: Int,
    )

    /**
     * Atomically inserts [message] with `INSERT OR IGNORE` and updates the parent thread summary
     * ONLY when the message was newly inserted (returns `false` on duplicate IMDN UUID).
     */
    @Transaction
    suspend fun insertIdempotentAndTouchThread(
        message: MessageEntity,
        preview: String,
        unreadDelta: Int,
    ): Boolean {
        val insertedRowId = insertIgnore(message)
        if (insertedRowId == -1L) return false
        touchThreadSummary(
            threadId = message.threadId,
            messageId = message.id,
            preview = preview,
            timestampMs = message.sentAtMs,
            unreadDelta = unreadDelta,
        )
        return true
    }
}

@Keep
@Dao
interface AttachmentDao {
    @Query("SELECT * FROM attachments WHERE messageId = :messageId")
    fun observeByMessage(messageId: String): Flow<List<AttachmentEntity>>

    @Query("SELECT * FROM attachments WHERE messageId IN (SELECT id FROM messages WHERE threadId = :threadId)")
    fun observeByThread(threadId: String): Flow<List<AttachmentEntity>>

    @Query("SELECT * FROM attachments WHERE messageId = :messageId")
    suspend fun getByMessage(messageId: String): List<AttachmentEntity>

    @Query("SELECT * FROM attachments WHERE id = :attachmentId")
    suspend fun getById(attachmentId: String): AttachmentEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(attachment: AttachmentEntity)

    @Query(
        """
        UPDATE attachments
        SET transferState = :state,
            localRelPath = COALESCE(:localRelPath, localRelPath),
            remoteUrl = COALESCE(:remoteUrl, remoteUrl)
        WHERE id = :attachmentId
        """,
    )
    suspend fun updateTransferState(
        attachmentId: String,
        state: String,
        localRelPath: String? = null,
        remoteUrl: String? = null,
    )
}

@Keep
@Dao
interface MlsGroupDao {
    @Query("SELECT * FROM mls_groups WHERE groupId = :groupId")
    suspend fun getByGroupId(groupId: ByteArray): MlsGroupEntity?

    @Query("SELECT * FROM mls_groups WHERE groupId = :groupId")
    fun observeByGroupId(groupId: ByteArray): Flow<MlsGroupEntity?>

    @Query("SELECT * FROM mls_groups ORDER BY updatedAtMs DESC")
    suspend fun getAll(): List<MlsGroupEntity>

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsert(group: MlsGroupEntity)

    @Query("DELETE FROM mls_groups WHERE groupId = :groupId")
    suspend fun deleteByGroupId(groupId: ByteArray)
}

@Keep
@Dao
interface MlsKeyPackageDao {
    @Query("SELECT * FROM mls_key_packages WHERE refHashHex = :refHashHex")
    suspend fun getByRefHash(refHashHex: String): MlsKeyPackageEntity?

    @Query("SELECT * FROM mls_key_packages WHERE uploadedToKds = 0 AND expiresAtMs > :nowMs")
    suspend fun getPendingUpload(nowMs: Long): List<MlsKeyPackageEntity>

    @Query("SELECT COUNT(*) FROM mls_key_packages WHERE uploadedToKds = 1 AND expiresAtMs > :nowMs")
    suspend fun countActiveUploaded(nowMs: Long): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertAll(packages: List<MlsKeyPackageEntity>)

    @Query("UPDATE mls_key_packages SET uploadedToKds = 1 WHERE refHashHex IN (:refHashes)")
    suspend fun markUploaded(refHashes: List<String>)

    @Query("DELETE FROM mls_key_packages WHERE refHashHex = :refHashHex")
    suspend fun deleteByRefHash(refHashHex: String): Int

    @Query("DELETE FROM mls_key_packages WHERE expiresAtMs <= :nowMs")
    suspend fun pruneExpired(nowMs: Long): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertGroupDuringWelcome(group: MlsGroupEntity)

    /**
     * Atomically retrieves and deletes a one-time MLS KeyPackage so its init private key
     * can never be reused across Welcome messages.
     */
    @Transaction
    suspend fun consumeKeyPackage(refHashHex: String): MlsKeyPackageEntity? {
        val pkg = getByRefHash(refHashHex) ?: return null
        val deleted = deleteByRefHash(refHashHex)
        return if (deleted > 0) pkg else null
    }

    /**
     * Atomically consumes the one-time MLS KeyPackage and persists the newly joined [MlsGroupEntity]
     * inside a single Room transaction. If the key package was already consumed, no group is written.
     */
    @Transaction
    suspend fun consumeKeyPackageAndPersistGroup(
        refHashHex: String,
        newGroup: MlsGroupEntity,
    ): MlsKeyPackageEntity? {
        val pkg = getByRefHash(refHashHex) ?: return null
        val deleted = deleteByRefHash(refHashHex)
        if (deleted <= 0) return null
        upsertGroupDuringWelcome(newGroup)
        return pkg
    }
}

@Keep
@Dao
interface OutboxDao {
    @Query("SELECT * FROM outbox_queue WHERE nextRetryAtMs <= :nowMs ORDER BY nextRetryAtMs ASC")
    suspend fun getDue(nowMs: Long): List<OutboxQueueEntity>

    @Query("SELECT * FROM outbox_queue ORDER BY nextRetryAtMs ASC")
    suspend fun getAll(): List<OutboxQueueEntity>

    @Query("SELECT COUNT(*) FROM outbox_queue")
    suspend fun countPending(): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun enqueue(entry: OutboxQueueEntity)

    @Query(
        """
        UPDATE outbox_queue
        SET attemptCount = :attemptCount,
            nextRetryAtMs = :nextRetryAtMs,
            lastError = :lastError
        WHERE messageId = :messageId
        """,
    )
    suspend fun markRetry(
        messageId: String,
        attemptCount: Int,
        nextRetryAtMs: Long,
        lastError: String?,
    )

    @Query("DELETE FROM outbox_queue WHERE messageId = :messageId")
    suspend fun remove(messageId: String)

    @Query("DELETE FROM outbox_queue WHERE threadId = :threadId")
    suspend fun removeByThread(threadId: String)
}

/**
 * Room 2.7.0 database for LightRCS.
 * Always opened via [SealedLightContext.buildDatabase] with explicit [MIGRATIONS] and
 * NEVER with destructive migration (wiping MLS ratchet state permanently desyncs group epochs).
 */
@Keep
@Database(
    entities = [
        ThreadEntity::class,
        ParticipantEntity::class,
        MessageEntity::class,
        AttachmentEntity::class,
        MlsGroupEntity::class,
        MlsKeyPackageEntity::class,
        OutboxQueueEntity::class,
    ],
    views = [
        ThreadSummaryView::class,
    ],
    version = 1,
    exportSchema = true,
)
abstract class RcsDatabase : RoomDatabase() {
    abstract fun threadDao(): ThreadDao
    abstract fun participantDao(): ParticipantDao
    abstract fun messageDao(): MessageDao
    abstract fun attachmentDao(): AttachmentDao
    abstract fun mlsGroupDao(): MlsGroupDao
    abstract fun mlsKeyPackageDao(): MlsKeyPackageDao
    abstract fun outboxDao(): OutboxDao

    companion object {
        const val DATABASE_NAME: String = "lightrcs.db"

        /**
         * Explicit forward-only migrations. Never use `fallbackToDestructiveMigration()`
         * in release builds because wiping `mls_groups` breaks active E2EE epochs.
         */
        val MIGRATIONS: Array<Migration> = emptyArray()

        fun open(lightContext: SealedLightContext): RcsDatabase =
            lightContext.buildDatabase(RcsDatabase::class.java, DATABASE_NAME) {
                addMigrations(*MIGRATIONS)
            }
    }
}
