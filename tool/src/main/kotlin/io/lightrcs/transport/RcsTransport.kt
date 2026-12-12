package io.lightrcs.transport

import io.lightrcs.provisioning.RcsProvisioningConfig
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.StateFlow

enum class TransportState {
    OFFLINE,
    CONNECTING,
    REGISTERED,
    DEGRADED,
    AUTH_FAILED,
    UNSUPPORTED,
}

enum class ImdnType {
    DELIVERED,
    DISPLAYED,
    FAILED,
}

sealed interface IncomingTransportEvent {
    data class MessageReceived(
        val messageId: String,
        val contributionId: String,
        val senderSipUri: String,
        val recipientUris: List<String>,
        val isGroup: Boolean,
        val contentType: String,
        val payload: ByteArray,
        val sentAtEpochMs: Long,
        val requestedImdn: Set<ImdnType>,
    ) : IncomingTransportEvent {
        override fun equals(other: Any?): Boolean =
            other is MessageReceived &&
                messageId == other.messageId &&
                contributionId == other.contributionId &&
                senderSipUri == other.senderSipUri &&
                recipientUris == other.recipientUris &&
                isGroup == other.isGroup &&
                contentType == other.contentType &&
                payload.contentEquals(other.payload) &&
                sentAtEpochMs == other.sentAtEpochMs &&
                requestedImdn == other.requestedImdn

        override fun hashCode(): Int {
            var result = messageId.hashCode()
            result = 31 * result + contributionId.hashCode()
            result = 31 * result + senderSipUri.hashCode()
            result = 31 * result + recipientUris.hashCode()
            result = 31 * result + isGroup.hashCode()
            result = 31 * result + contentType.hashCode()
            result = 31 * result + payload.contentHashCode()
            result = 31 * result + sentAtEpochMs.hashCode()
            result = 31 * result + requestedImdn.hashCode()
            return result
        }
    }

    data class DeliveryReportReceived(
        val targetMessageId: String,
        val fromSipUri: String,
        val type: ImdnType,
        val timestampEpochMs: Long,
    ) : IncomingTransportEvent

    data class TypingIndicatorReceived(
        val contributionId: String,
        val fromSipUri: String,
        val isComposing: Boolean,
        val refreshSeconds: Int,
    ) : IncomingTransportEvent
}

data class OutboundRcsFrame(
    val messageId: String,
    val contributionId: String,
    val destinationUri: String,
    val contentType: String,
    val cpimBytes: ByteArray,
    val requestDeliveryReport: Boolean = true,
    val requestReadReport: Boolean = true,
) {
    override fun equals(other: Any?): Boolean =
        other is OutboundRcsFrame &&
            messageId == other.messageId &&
            contributionId == other.contributionId &&
            destinationUri == other.destinationUri &&
            contentType == other.contentType &&
            cpimBytes.contentEquals(other.cpimBytes) &&
            requestDeliveryReport == other.requestDeliveryReport &&
            requestReadReport == other.requestReadReport

    override fun hashCode(): Int {
        var result = messageId.hashCode()
        result = 31 * result + contributionId.hashCode()
        result = 31 * result + destinationUri.hashCode()
        result = 31 * result + contentType.hashCode()
        result = 31 * result + cpimBytes.contentHashCode()
        result = 31 * result + requestDeliveryReport.hashCode()
        result = 31 * result + requestReadReport.hashCode()
        return result
    }
}

sealed interface SendOutcome {
    data class Accepted(val sipStatusCode: Int, val serverTimestampMs: Long) : SendOutcome
    data class RetryableError(val code: Int?, val reason: String) : SendOutcome
    data class PermanentError(val code: Int, val reason: String) : SendOutcome
}

interface RcsTransport {
    val state: StateFlow<TransportState>
    val incomingEvents: Flow<IncomingTransportEvent>

    suspend fun connect(config: RcsProvisioningConfig): Result<Unit>
    suspend fun disconnect()
    suspend fun send(frame: OutboundRcsFrame): SendOutcome
    suspend fun sendImdn(targetMessageId: String, toUri: String, type: ImdnType): SendOutcome
    suspend fun sendTyping(contributionId: String, toUri: String, isComposing: Boolean)
    suspend fun drainPendingMailbox(config: RcsProvisioningConfig): Int
}
