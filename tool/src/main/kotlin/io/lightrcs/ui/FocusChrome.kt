package io.lightrcs.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.thelightphone.sdk.ui.LightThemeTokens
import com.thelightphone.sdk.ui.lightClickable
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter

/**
 * Pure-Kotlin Flip display typography & spacing metrics.
 *
 * Explicitly bypasses `LightGrid.kt:30-36`'s `designVerticalPxToSp()` (`screenHeightDp / 600f`),
 * which collapses 16px text to an unreadable `8.53.sp` on Light Flip's `480×640 xhdpi`
 * (`240×320 dp`) OLED screen. Enforces a hard `>= 12.sp` effective font floor across every
 * display size while keeping compact `4–8.dp` paddings on Flip.
 */
@Immutable
data class FlipTypographyMetrics(
    val isCompactFlip: Boolean,
    val headerSp: Float,
    val bodySp: Float,
    val metaSp: Float,
    val rowPadHorizontalDp: Float,
    val rowPadVerticalDp: Float,
    val headerPadHorizontalDp: Float,
    val headerPadVerticalDp: Float,
    val listSpacingDp: Float,
)

object FlipMetrics {
    const val MIN_READABLE_FONT_SP: Float = 12f
    const val COMPACT_HEIGHT_THRESHOLD_DP: Int = 420
    const val COMPACT_WIDTH_THRESHOLD_DP: Int = 300

    fun compute(screenWidthDp: Int, screenHeightDp: Int): FlipTypographyMetrics {
        val isCompactFlip = screenHeightDp < COMPACT_HEIGHT_THRESHOLD_DP ||
            screenWidthDp <= COMPACT_WIDTH_THRESHOLD_DP
        return if (isCompactFlip) {
            FlipTypographyMetrics(
                isCompactFlip = true,
                headerSp = 16f,
                bodySp = 14f,
                metaSp = 12f,
                rowPadHorizontalDp = 6f,
                rowPadVerticalDp = 5f,
                headerPadHorizontalDp = 8f,
                headerPadVerticalDp = 6f,
                listSpacingDp = 4f,
            )
        } else {
            val scale = (screenHeightDp / 600f).coerceIn(0.85f, 1.35f)
            FlipTypographyMetrics(
                isCompactFlip = false,
                headerSp = (20f * scale).coerceAtLeast(16f),
                bodySp = (16f * scale).coerceAtLeast(14f),
                metaSp = (14f * scale).coerceAtLeast(MIN_READABLE_FONT_SP),
                rowPadHorizontalDp = 10f,
                rowPadVerticalDp = 8f,
                headerPadHorizontalDp = 12f,
                headerPadVerticalDp = 8f,
                listSpacingDp = 6f,
            )
        }
    }
}

enum class FlipTextRole {
    Header,
    Body,
    Meta,
}

@Composable
fun rememberFlipMetrics(): FlipTypographyMetrics {
    val config = LocalConfiguration.current
    return remember(config.screenWidthDp, config.screenHeightDp) {
        FlipMetrics.compute(config.screenWidthDp, config.screenHeightDp)
    }
}

/**
 * Flip-safe monochrome text primitive guaranteeing `>= 12.sp` legibility on `480×640` displays.
 */
@Composable
fun FlipText(
    text: String,
    role: FlipTextRole = FlipTextRole.Body,
    modifier: Modifier = Modifier,
    color: Color? = null,
    lighten: Boolean = false,
    monospace: Boolean = false,
    bold: Boolean = false,
    align: TextAlign? = null,
    maxLines: Int = Int.MAX_VALUE,
    overflow: TextOverflow = TextOverflow.Clip,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    val fontSizeSp = when (role) {
        FlipTextRole.Header -> metrics.headerSp
        FlipTextRole.Body -> metrics.bodySp
        FlipTextRole.Meta -> metrics.metaSp
    }.coerceAtLeast(FlipMetrics.MIN_READABLE_FONT_SP)

    val resolvedColor = when {
        color != null -> color
        lighten -> colors.contentSecondary
        else -> colors.content
    }
    val baseFontFamily = LightThemeTokens.typography.detail.fontFamily ?: FontFamily.Default
    val style = TextStyle(
        fontFamily = if (monospace) FontFamily.Monospace else baseFontFamily,
        fontSize = fontSizeSp.sp,
        lineHeight = (fontSizeSp * 1.25f).sp,
        fontWeight = if (bold || role == FlipTextRole.Header) FontWeight.Medium else FontWeight.Normal,
        fontFeatureSettings = if (monospace) "tnum" else null,
        textAlign = align ?: TextAlign.Unspecified,
    )

    Text(
        text = text,
        modifier = modifier,
        color = resolvedColor,
        style = style,
        maxLines = maxLines,
        overflow = overflow,
    )
}

/**
 * High-contrast 1-bit monochrome status badge for LightOS screens.
 */
@Composable
fun StatusPill(
    text: String,
    modifier: Modifier = Modifier,
    inverted: Boolean = false,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    val bg = if (inverted) colors.content else colors.background
    val fg = if (inverted) colors.background else colors.content

    Box(
        modifier = modifier
            .background(bg)
            .border(1.dp, colors.content)
            .padding(
                horizontal = if (metrics.isCompactFlip) 5.dp else 7.dp,
                vertical = if (metrics.isCompactFlip) 2.dp else 3.dp,
            ),
        contentAlignment = Alignment.Center,
    ) {
        FlipText(
            text = text,
            role = FlipTextRole.Meta,
            color = fg,
            monospace = true,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

/**
 * Pure monochrome screen header with optional back affordance, subtitle, and right-aligned status pill.
 */
@Composable
fun FlipScreenHeader(
    title: String,
    modifier: Modifier = Modifier,
    badge: String? = null,
    badgeInverted: Boolean = false,
    subtitle: String? = null,
    onBackClick: (() -> Unit)? = null,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()

    Column(modifier = modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(
                    horizontal = metrics.headerPadHorizontalDp.dp,
                    vertical = metrics.headerPadVerticalDp.dp,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (onBackClick != null) {
                Box(
                    modifier = Modifier
                        .border(1.dp, colors.content)
                        .lightClickable(onClick = onBackClick)
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    FlipText(
                        text = "<",
                        role = FlipTextRole.Body,
                        color = colors.content,
                        monospace = true,
                    )
                }
                Spacer(modifier = Modifier.width(6.dp))
            }

            Column(modifier = Modifier.weight(1f)) {
                FlipText(
                    text = title,
                    role = FlipTextRole.Header,
                    color = colors.content,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (!subtitle.isNullOrBlank()) {
                    FlipText(
                        text = subtitle,
                        role = FlipTextRole.Meta,
                        color = colors.contentSecondary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            if (!badge.isNullOrBlank()) {
                Spacer(modifier = Modifier.width(6.dp))
                StatusPill(text = badge, inverted = badgeInverted)
            }
        }
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(colors.content),
        )
    }
}

/**
 * 1-bit monochrome focusable list row.
 *
 * When [focused] is true, inverts foreground/background (`colors.content` bg / `colors.background` fg)
 * with a `>` caret and `2.dp` border to compensate for `lightClickable`'s `indication = null`.
 */
@Composable
fun FocusRow(
    title: String,
    focused: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    subtitle: String? = null,
    trailing: String? = null,
    enabled: Boolean = true,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    val rowBg = if (focused) colors.content else colors.background
    val titleFg = when {
        focused -> colors.background
        enabled -> colors.content
        else -> colors.contentSecondary
    }
    val subFg = if (focused) colors.background else colors.contentSecondary
    val borderColor = if (focused) colors.content else colors.contentSecondary

    Row(
        modifier = modifier
            .fillMaxWidth()
            .background(rowBg)
            .border(width = if (focused) 2.dp else 1.dp, color = borderColor)
            .lightClickable(enabled = enabled, onClick = onClick)
            .padding(
                horizontal = metrics.rowPadHorizontalDp.dp,
                vertical = metrics.rowPadVerticalDp.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        FlipText(
            text = if (focused) ">" else " ",
            role = FlipTextRole.Body,
            color = titleFg,
            monospace = true,
            modifier = Modifier.width(12.dp),
        )

        Column(modifier = Modifier.weight(1f)) {
            FlipText(
                text = title,
                role = FlipTextRole.Body,
                color = titleFg,
                bold = focused,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            if (!subtitle.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(1.dp))
                FlipText(
                    text = subtitle,
                    role = FlipTextRole.Meta,
                    color = subFg,
                    maxLines = if (metrics.isCompactFlip) 1 else 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        if (!trailing.isNullOrBlank()) {
            Spacer(modifier = Modifier.width(6.dp))
            FlipText(
                text = trailing,
                role = FlipTextRole.Meta,
                color = titleFg,
                monospace = true,
                maxLines = 1,
            )
        }
    }
}

/**
 * 3-slot hardware soft-key / D-pad footer bar (`SOFT_LEFT` | `CENTER` | `SOFT_RIGHT`).
 * Every non-blank slot is also touch-clickable via [lightClickable] for LP3 and emulator use.
 */
@Composable
fun SoftKeyBar(
    left: String = "",
    center: String = "",
    right: String = "",
    modifier: Modifier = Modifier,
    onLeftClick: (() -> Unit)? = null,
    onCenterClick: (() -> Unit)? = null,
    onRightClick: (() -> Unit)? = null,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()

    Column(modifier = modifier.fillMaxWidth()) {
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(1.dp)
                .background(colors.content),
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .background(colors.background)
                .padding(
                    horizontal = metrics.headerPadHorizontalDp.dp,
                    vertical = if (metrics.isCompactFlip) 5.dp else 7.dp,
                ),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .let { m ->
                        if (onLeftClick != null && left.isNotBlank()) m.lightClickable(onClick = onLeftClick) else m
                    },
                contentAlignment = Alignment.CenterStart,
            ) {
                if (left.isNotBlank()) {
                    FlipText(
                        text = left.uppercase(),
                        role = FlipTextRole.Meta,
                        color = colors.content,
                        monospace = true,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }

            Box(
                modifier = Modifier
                    .weight(1f)
                    .let { m ->
                        if (onCenterClick != null && center.isNotBlank()) m.lightClickable(onClick = onCenterClick) else m
                    },
                contentAlignment = Alignment.Center,
            ) {
                if (center.isNotBlank()) {
                    Box(
                        modifier = Modifier
                            .background(colors.content)
                            .padding(horizontal = 7.dp, vertical = 2.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        FlipText(
                            text = center.uppercase(),
                            role = FlipTextRole.Meta,
                            color = colors.background,
                            monospace = true,
                            bold = true,
                            align = TextAlign.Center,
                            maxLines = 1,
                        )
                    }
                }
            }

            Box(
                modifier = Modifier
                    .weight(1f)
                    .let { m ->
                        if (onRightClick != null && right.isNotBlank()) m.lightClickable(onClick = onRightClick) else m
                    },
                contentAlignment = Alignment.CenterEnd,
            ) {
                if (right.isNotBlank()) {
                    FlipText(
                        text = right.uppercase(),
                        role = FlipTextRole.Meta,
                        color = colors.content,
                        monospace = true,
                        align = TextAlign.End,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

/**
 * Monochrome empty-state / guidance panel for lists with no entries.
 */
@Composable
fun EmptyStateBanner(
    title: String,
    subtitle: String,
    modifier: Modifier = Modifier,
) {
    val colors = LightThemeTokens.colors
    val metrics = rememberFlipMetrics()
    Column(
        modifier = modifier
            .fillMaxWidth()
            .border(1.dp, colors.contentSecondary)
            .padding(
                horizontal = metrics.headerPadHorizontalDp.dp,
                vertical = if (metrics.isCompactFlip) 8.dp else 12.dp,
            ),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        FlipText(
            text = title,
            role = FlipTextRole.Body,
            color = colors.content,
            bold = true,
        )
        FlipText(
            text = subtitle,
            role = FlipTextRole.Meta,
            color = colors.contentSecondary,
        )
    }
}

internal fun formatDurationMmSs(durationMs: Long): String {
    if (durationMs <= 0L) return "0:00"
    val totalSec = durationMs / 1_000L
    val mins = totalSec / 60L
    val secs = totalSec % 60L
    return "%d:%02d".format(mins, secs)
}

private val SHORT_TIME_FMT: DateTimeFormatter = DateTimeFormatter.ofPattern("HH:mm")

internal fun formatShortTime(epochMs: Long): String {
    if (epochMs <= 0L) return ""
    return runCatching {
        Instant.ofEpochMilli(epochMs).atZone(ZoneId.systemDefault()).format(SHORT_TIME_FMT)
    }.getOrDefault("")
}

internal fun formatByteSize(bytes: Long): String {
    if (bytes < 1024L) return "${bytes}B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return "%.0fKB".format(kb)
    return "%.1fMB".format(kb / 1024.0)
}
