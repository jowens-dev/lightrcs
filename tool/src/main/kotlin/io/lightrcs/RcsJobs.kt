package io.lightrcs

import com.thelightphone.sdk.LightJob
import com.thelightphone.sdk.LightJobHandler
import com.thelightphone.sdk.LightJobResult

const val RCS_JOB_BOOTSTRAP: String = "rcs-bootstrap"
const val RCS_JOB_PERIODIC_SYNC: String = "rcs-periodic-sync"
const val RCS_JOB_OUTBOX_RETRY: String = "rcs-outbox-retry"

/**
 * Captures the application-backed [com.thelightphone.sdk.SealedLightContext] supplied by
 * `LightJobWorkManagerWrapper.doWork()` (`LightWork.kt:243`), enabling leak-free warm-process
 * push wakeups, initial Tool Manager config import, and UnifiedPush registration.
 */
@LightJob("rcs-bootstrap")
val rcsBootstrapJob: LightJobHandler = { appLightContext, _ ->
    RcsRuntime.attachApplicationContext(appLightContext)
    RcsRuntime.runBootstrapTasks()
    LightJobResult.Success(outputFilePath = null, message = null)
}

/**
 * Unconditional periodic background mailbox drainer (WorkManager 15-minute minimum floor).
 *
 * Intentionally avoids any volatile `pendingTickleFlag` gating so cold-started processes killed
 * by Android LMK between push delivery and WorkManager execution still drain every pending
 * pager-mode and session-mode MSRP/MLS message reliably.
 */
@LightJob("rcs-periodic-sync")
val rcsPeriodicSyncJob: LightJobHandler = { appLightContext, _ ->
    RcsRuntime.attachApplicationContext(appLightContext)
    val drained = RcsRuntime.syncMailboxNow(triggeredByBackground = true)
    if (drained > 0) {
        RcsRuntime.postAggregatedUnreadNotification()
    }
    LightJobResult.Success(outputFilePath = null, message = null)
}

/**
 * Single serialized FIFO outbox retry drainer (`ExistingWorkPolicy.REPLACE`).
 * Returns [LightJobResult.Retry] when retryable rows remain so WorkManager manages backoff,
 * or [LightJobResult.Success] once the outbox queue is clear.
 */
@LightJob("rcs-outbox-retry")
val rcsOutboxRetryJob: LightJobHandler = { appLightContext, _ ->
    RcsRuntime.attachApplicationContext(appLightContext)
    val retryableRemaining = RcsRuntime.drainOutboxDue()
    if (retryableRemaining) {
        LightJobResult.Retry
    } else {
        LightJobResult.Success(outputFilePath = null, message = null)
    }
}
