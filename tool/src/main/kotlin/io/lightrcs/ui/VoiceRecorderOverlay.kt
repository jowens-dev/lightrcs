package io.lightrcs.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import com.thelightphone.sdk.SealedLightActivity
import com.thelightphone.sdk.audio.DefaultLightAudio
import com.thelightphone.sdk.audio.LightAudioRecorder
import com.thelightphone.sdk.audio.MicSource
import com.thelightphone.sdk.audio.RecorderConfig
import com.thelightphone.sdk.ui.LightThemeTokens
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.io.File
import java.util.UUID

/**
 * Hardware-key-friendly controller wrapping `DefaultLightAudio(sealedActivity).newRecorder()`
 * (`MPEG_4` + `AAC`, hard `5:00` cap, zero unsupported `maxAmplitude` meter).
 */
class VoiceRecorderController(
    private val sealedActivity: SealedLightActivity,
) {
    companion object {
        const val MAX_DURATION_MS: Long = 5L * 60L * 1_000L // 5:00 cap
        const val MIN_VALID_DURATION_MS: Long = 350L
    }

    private var recorder: LightAudioRecorder? = null
    private var activeDraftFile: File? = null
    private var startedWallMs: Long = 0L

    private val _isRecording = MutableStateFlow(false)
    val isRecording: StateFlow<Boolean> = _isRecording.asStateFlow()

    private val _elapsedMs = MutableStateFlow(0L)
    val elapsedMs: StateFlow<Long> = _elapsedMs.asStateFlow()

    private val _errorMessage = MutableStateFlow<String?>(null)
    val errorMessage: StateFlow<String?> = _errorMessage.asStateFlow()

    fun start(draftsDir: File): Boolean {
        cancel()
        _errorMessage.value = null
        val draft = File(draftsDir, "voice_${UUID.randomUUID()}.m4a")
        return try {
            val rec = DefaultLightAudio(sealedActivity).newRecorder(
                RecorderConfig(
                    source = MicSource.Mic,
                    sampleRate = 48_000,
                    channels = 1,
                ),
            )
            rec.start(draft)
            recorder = rec
            activeDraftFile = draft
            startedWallMs = System.currentTimeMillis()
            _elapsedMs.value = 0L
            _isRecording.value = true
            true
        } catch (t: Throwable) {
            runCatching { draft.delete() }
            _isRecording.value = false
            _errorMessage.value = t.message ?: "Unable to start microphone recording"
            false
        }
    }

    /** Updates elapsed timer and returns `true` if the `5:00` cap has been reached. */
    fun tick(): Boolean {
        if (!_isRecording.value) return false
        val elapsed = (System.currentTimeMillis() - startedWallMs).coerceAtLeast(0L)
        _elapsedMs.value = elapsed.coerceAtMost(MAX_DURATION_MS)
        return elapsed >= MAX_DURATION_MS
    }

    /**
     * Stops recording and returns `(file, durationMs)` if valid, or `null` if cancelled / too short.
     */
    fun stopAndFinish(): Pair<File, Long>? {
        val rec = recorder ?: return null
        val draft = activeDraftFile
        recorder = null
        activeDraftFile = null
        _isRecording.value = false

        val durationMs = runCatching { rec.stop() }.getOrDefault(0L)
        runCatching { rec.release() }
        if (draft == null || !draft.isFile || draft.length() <= 0L || durationMs < MIN_VALID_DURATION_MS) {
            draft?.delete()
            return null
        }
        return draft to durationMs.coerceAtMost(MAX_DURATION_MS)
    }

    fun cancel() {
        val rec = recorder
        recorder = null
        runCatching { rec?.cancel() }
        runCatching { rec?.release() }
        activeDraftFile?.delete()
        activeDraftFile = null
        _isRecording.value = false
        _elapsedMs.value = 0L
    }

    fun release() {
        cancel()
    }
}

/**
 * High-contrast monochrome voice-note recording overlay for Light Flip & LP3.
 *
 * Renders monospace `REC 0:12 / 5:00` + pulsing 1-bit indicator (`[●]` / `[○]`) +
 * `CENTER: SEND | BACK: CANCEL`. Intentionally avoids any unsupported amplitude bar meter.
 */
@Composable
fun VoiceRecorderOverlay(
    controller: VoiceRecorderController,
    onSend: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    val isRecording by controller.isRecording.collectAsState()
    val elapsedMs by controller.elapsedMs.collectAsState()
    val errorMessage by controller.errorMessage.collectAsState()

    var pulseOn by remember { mutableStateOf(true) }

    LaunchedEffect(isRecording) {
        if (!isRecording) return@LaunchedEffect
        var step = 0
        while (true) {
            delay(250L)
            step++
            if (step % 2 == 0) {
                pulseOn = !pulseOn
            }
            if (controller.tick()) {
                onSend()
                break
            }
        }
    }

    Column(
        modifier = modifier
            .fillMaxWidth()
            .background(colors.background)
            .border(2.dp, colors.content),
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.content)
                .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 4.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            FlipText(
                text = "VOICE NOTE (AAC)",
                role = FlipTextRole.Meta,
                color = colors.background,
                monospace = true,
                bold = true,
            )
            FlipText(
                text = if (isRecording) {
                    if (pulseOn) "[●]" else "[○]"
                } else {
                    "[!]"
                },
                role = FlipTextRole.Meta,
                color = colors.background,
                monospace = true,
                bold = true,
            )
        }

        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 14.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (!errorMessage.isNullOrBlank()) {
                FlipText(
                    text = "MIC ERROR",
                    role = FlipTextRole.Header,
                    color = colors.content,
                    monospace = true,
                    bold = true,
                )
                FlipText(
                    text = errorMessage!!,
                    role = FlipTextRole.Meta,
                    color = colors.contentSecondary,
                    align = TextAlign.Center,
                )
            } else {
                val indicator = if (pulseOn) "[●]" else "[○]"
                val timerText = "REC ${formatDurationMmSs(elapsedMs)} / 5:00"
                FlipText(
                    text = "$indicator  $timerText",
                    role = FlipTextRole.Header,
                    color = colors.content,
                    monospace = true,
                    bold = true,
                    align = TextAlign.Center,
                )
                FlipText(
                    text = "CENTER: SEND  |  BACK: CANCEL",
                    role = FlipTextRole.Meta,
                    color = colors.contentSecondary,
                    monospace = true,
                    align = TextAlign.Center,
                )
            }
        }

        Spacer(modifier = Modifier.height(2.dp))

        SoftKeyBar(
            left = if (isRecording) "SEND" else "",
            center = if (isRecording) "SEND" else "CLOSE",
            right = "CANCEL",
            onLeftClick = if (isRecording) onSend else null,
            onCenterClick = if (isRecording) onSend else onCancel,
            onRightClick = onCancel,
        )
    }
}
