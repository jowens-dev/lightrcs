package io.lightrcs.ui

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.view.KeyEvent
import androidx.annotation.Keep
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.unit.dp
import androidx.lifecycle.viewModelScope
import com.thelightphone.sdk.LightMedia
import com.thelightphone.sdk.LightScreen
import com.thelightphone.sdk.LightViewModel
import com.thelightphone.sdk.SealedLightActivity
import com.thelightphone.sdk.SealedLightContext
import com.thelightphone.sdk.SimpleLightScreen
import com.thelightphone.sdk.ui.LightTheme
import com.thelightphone.sdk.ui.LightThemeController
import com.thelightphone.sdk.ui.LightThemeTokens
import io.lightrcs.RcsRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

@Keep
class AttachmentPickerViewModel(
    private val lightContext: SealedLightContext,
    private val threadId: String,
) : LightViewModel<Unit>() {

    companion object {
        const val MAX_UPLOAD_EDGE_PX: Int = 1080
        private const val JPEG_QUALITY: Int = 82
    }

    private val _images = MutableStateFlow<List<LightMedia.Item.Image>>(emptyList())
    val images: StateFlow<List<LightMedia.Item.Image>> = _images.asStateFlow()

    private val _focusedIndex = MutableStateFlow(0)
    val focusedIndex: StateFlow<Int> = _focusedIndex.asStateFlow()

    private val _previewBitmap = MutableStateFlow<ImageBitmap?>(null)
    val previewBitmap: StateFlow<ImageBitmap?> = _previewBitmap.asStateFlow()

    private val _isLoading = MutableStateFlow(true)
    val isLoading: StateFlow<Boolean> = _isLoading.asStateFlow()

    private val _isUploading = MutableStateFlow(false)
    val isUploading: StateFlow<Boolean> = _isUploading.asStateFlow()

    private val _statusText = MutableStateFlow<String?>(null)
    val statusText: StateFlow<String?> = _statusText.asStateFlow()

    override fun onScreenShow(screen: SimpleLightScreen<Unit>) {
        super.onScreenShow(screen)
        loadGallery()
    }

    fun loadGallery() {
        viewModelScope.launch {
            _isLoading.value = true
            _statusText.value = null
            val loaded = withContext(Dispatchers.IO) {
                runCatching { lightContext.media.loadImages(limit = 100).items }
            }
            _isLoading.value = false
            loaded.fold(
                onSuccess = { list ->
                    _images.value = list
                    _focusedIndex.value = 0
                    loadPreviewForIndex(0)
                },
                onFailure = { err ->
                    _images.value = emptyList()
                    _statusText.value = err.message ?: "Unable to read photo gallery"
                },
            )
        }
    }

    fun moveFocus(delta: Int) {
        val count = _images.value.size
        if (count == 0) return
        val next = FlipKeyMap.wrapIndex(_focusedIndex.value, delta, count)
        _focusedIndex.value = next
        loadPreviewForIndex(next)
    }

    fun setFocus(index: Int) {
        val count = _images.value.size
        if (count == 0) return
        val clamped = index.coerceIn(0, count - 1)
        _focusedIndex.value = clamped
        loadPreviewForIndex(clamped)
    }

    private fun loadPreviewForIndex(index: Int) {
        val item = _images.value.getOrNull(index) ?: run {
            _previewBitmap.value = null
            return
        }
        viewModelScope.launch {
            val bmp = runCatching { lightContext.media.decodeImage(item) }.getOrNull()
            if (_images.value.getOrNull(_focusedIndex.value)?.id == item.id) {
                _previewBitmap.value = bmp
            }
        }
    }

    fun sendSelectedImage(onDone: () -> Unit) {
        if (_isUploading.value) return
        val item = _images.value.getOrNull(_focusedIndex.value) ?: return
        _isUploading.value = true
        _statusText.value = "Downscaling & encrypting..."
        viewModelScope.launch {
            val prepared = prepareDownscaledJpeg(item)
            if (prepared == null) {
                _isUploading.value = false
                _statusText.value = "Failed to decode image"
                return@launch
            }
            val safeName = item.name.substringBeforeLast('.').ifBlank { "photo" } + ".jpg"
            val result = RcsRuntime.sendImageAttachment(threadId, prepared, safeName)
            _isUploading.value = false
            result.fold(
                onSuccess = { onDone() },
                onFailure = { err ->
                    _statusText.value = err.message ?: "Upload failed"
                },
            )
        }
    }

    private suspend fun prepareDownscaledJpeg(item: LightMedia.Item.Image): File? =
        withContext(Dispatchers.IO) {
            val mediaDir = RcsRuntime.getMediaDirectory() ?: return@withContext null
            val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
            lightContext.media.readItem(item) { input ->
                BitmapFactory.decodeStream(input, null, bounds)
            }
            val srcW = bounds.outWidth
            val srcH = bounds.outHeight
            if (srcW <= 0 || srcH <= 0) return@withContext null

            var sample = 1
            while (srcW / sample > MAX_UPLOAD_EDGE_PX || srcH / sample > MAX_UPLOAD_EDGE_PX) {
                sample *= 2
            }
            val decodeOpts = BitmapFactory.Options().apply { inSampleSize = sample }
            val decoded = lightContext.media.readItem(item) { input ->
                BitmapFactory.decodeStream(input, null, decodeOpts)
            } ?: return@withContext null

            var finalBitmap = decoded
            try {
                val maxEdge = maxOf(decoded.width, decoded.height)
                if (maxEdge > MAX_UPLOAD_EDGE_PX) {
                    val ratio = MAX_UPLOAD_EDGE_PX.toFloat() / maxEdge.toFloat()
                    val dstW = (decoded.width * ratio).toInt().coerceAtLeast(1)
                    val dstH = (decoded.height * ratio).toInt().coerceAtLeast(1)
                    finalBitmap = Bitmap.createScaledBitmap(decoded, dstW, dstH, true)
                }
                val outFile = File(mediaDir, "out_${UUID.randomUUID()}.jpg")
                outFile.outputStream().use { out ->
                    check(finalBitmap.compress(Bitmap.CompressFormat.JPEG, JPEG_QUALITY, out))
                }
                outFile
            } catch (_: Throwable) {
                null
            } finally {
                if (finalBitmap !== decoded) {
                    finalBitmap.recycle()
                }
                decoded.recycle()
            }
        }
}

/**
 * Outbound gallery photo picker using `lightContext.media.loadImages()` (outbound ONLY;
 * received media is decoded strictly via `BitmapFactory.decodeFile` from `filesDir/media/`).
 */
@Keep
class AttachmentPickerScreen(
    sealedActivity: SealedLightActivity,
    private val threadId: String,
) : LightScreen<Unit, AttachmentPickerViewModel>(sealedActivity) {

    override val viewModelClass: Class<AttachmentPickerViewModel>
        get() = AttachmentPickerViewModel::class.java

    override fun createViewModel(): AttachmentPickerViewModel =
        AttachmentPickerViewModel(lightContext, threadId)

    override fun onKeyDown(keyCode: Int, event: KeyEvent): Boolean {
        val action = FlipKeyMap.mapKey(keyCode) ?: return super.onKeyDown(keyCode, event)
        return when (action) {
            FlipAction.Up -> {
                viewModel.moveFocus(-1)
                true
            }
            FlipAction.Down -> {
                viewModel.moveFocus(1)
                true
            }
            FlipAction.Select, FlipAction.SoftLeft -> {
                viewModel.sendSelectedImage { goBack() }
                true
            }
            FlipAction.SoftRight, FlipAction.Back -> {
                goBack()
                true
            }
            else -> super.onKeyDown(keyCode, event)
        }
    }

    @Composable
    override fun Content() {
        val themeColors by LightThemeController.colors.collectAsState()
        val images by viewModel.images.collectAsState()
        val focusedIndex by viewModel.focusedIndex.collectAsState()
        val preview by viewModel.previewBitmap.collectAsState()
        val isLoading by viewModel.isLoading.collectAsState()
        val isUploading by viewModel.isUploading.collectAsState()
        val statusText by viewModel.statusText.collectAsState()

        val listState = rememberLazyListState()
        LaunchedEffect(focusedIndex, images.size) {
            if (images.isNotEmpty()) {
                listState.animateScrollToItem(focusedIndex.coerceIn(0, images.lastIndex))
            }
        }

        LightTheme(colors = themeColors) {
            val colors = LightThemeTokens.colors
            val metrics = rememberFlipMetrics()
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .background(colors.background),
            ) {
                FlipScreenHeader(
                    title = "ATTACH PHOTO",
                    badge = if (isUploading) "SEND" else "${images.size}",
                    badgeInverted = isUploading,
                    onBackClick = { goBack() },
                )

                if (!statusText.isNullOrBlank()) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .background(colors.content)
                            .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 4.dp),
                    ) {
                        FlipText(
                            text = statusText!!,
                            role = FlipTextRole.Meta,
                            color = colors.background,
                            monospace = true,
                            maxLines = 1,
                        )
                    }
                }

                if (preview != null) {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = metrics.headerPadHorizontalDp.dp, vertical = 4.dp)
                            .height(if (metrics.isCompactFlip) 72.dp else 112.dp)
                            .border(1.dp, colors.content),
                        contentAlignment = Alignment.Center,
                    ) {
                        Image(
                            bitmap = preview!!,
                            contentDescription = "Selected photo preview",
                            contentScale = ContentScale.Fit,
                            modifier = Modifier.fillMaxSize(),
                        )
                    }
                }

                LazyColumn(
                    state = listState,
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth(),
                    contentPadding = PaddingValues(
                        horizontal = metrics.headerPadHorizontalDp.dp,
                        vertical = metrics.listSpacingDp.dp,
                    ),
                    verticalArrangement = Arrangement.spacedBy(metrics.listSpacingDp.dp),
                ) {
                    if (isLoading) {
                        item(key = "loading") {
                            EmptyStateBanner(
                                title = "Loading photos...",
                                subtitle = "Reading device image library",
                            )
                        }
                    } else if (images.isEmpty()) {
                        item(key = "empty") {
                            EmptyStateBanner(
                                title = "No photos found",
                                subtitle = "Grant READ_MEDIA_IMAGES or capture a photo first.",
                            )
                        }
                    } else {
                        itemsIndexed(images, key = { _, img -> img.id }) { index, img ->
                            FocusRow(
                                title = img.name,
                                subtitle = "Downscales to <= 1080px encrypted JPEG",
                                trailing = formatByteSize(img.sizeBytes),
                                focused = index == focusedIndex,
                                enabled = !isUploading,
                                onClick = {
                                    viewModel.setFocus(index)
                                    viewModel.sendSelectedImage { goBack() }
                                },
                            )
                        }
                    }
                }

                SoftKeyBar(
                    left = if (images.isNotEmpty() && !isUploading) "SEND" else "",
                    center = if (images.isNotEmpty() && !isUploading) "ATTACH" else "",
                    right = "CANCEL",
                    onLeftClick = if (images.isNotEmpty() && !isUploading) {
                        { viewModel.sendSelectedImage { goBack() } }
                    } else null,
                    onCenterClick = if (images.isNotEmpty() && !isUploading) {
                        { viewModel.sendSelectedImage { goBack() } }
                    } else null,
                    onRightClick = { goBack() },
                )
            }
        }
    }
}
