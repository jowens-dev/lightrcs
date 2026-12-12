package io.lightrcs

import androidx.annotation.Keep
import com.thelightphone.sdk.EntryPoint
import com.thelightphone.sdk.LightEntryPoint
import com.thelightphone.sdk.shared.LightServerData
import com.thelightphone.toolmanager.ClientLeafNode
import com.thelightphone.toolmanager.ClientToolManifest
import com.thelightphone.toolmanager.FileBrowserSpec
import kotlinx.coroutines.flow.StateFlow

/**
 * LightOS SDK entry point for LightRCS.
 *
 * Explicitly enables UnifiedPush (`enablePushNotifications = true`) so `LightSdkApplication`
 * registers `PUSH_INSTANCE_REMOTE`, exposes the Tool Manager `config` folder for
 * `lightrcs_config.json`, and delegates push notifications directly to [RcsRuntime] with
 * zero Activity references.
 */
@Keep
@EntryPoint
object RcsEntryPoint : LightEntryPoint {

    override val enablePushNotifications: Boolean = true

    val toolManagerRoots: List<FileBrowserSpec> = listOf(
        FileBrowserSpec(
            label = "Config",
            path = "config",
            headerText = "Upload lightrcs_config.json with your ACS URL, MSISDN, and optional lab CA PEM.",
        ),
    )

    override fun getToolManagerManifest(): ClientToolManifest = ClientToolManifest(
        title = "LightRCS",
        roots = toolManagerRoots.map { spec ->
            ClientLeafNode(spec, canBeBackedUp = (spec.path == "config"))
        },
    )

    override suspend fun onToolCreate(serverData: StateFlow<LightServerData?>) {
        RcsRuntime.onToolCreate(serverData)
    }

    override suspend fun onPushNotification(data: ByteArray) {
        RcsRuntime.onIncomingPush(data)
    }

    override suspend fun onToolManagerDataUpdate() {
        RcsRuntime.onToolManagerDataUpdated()
    }
}
