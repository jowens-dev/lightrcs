pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        maven {
            name = "JitPack"
            url = uri("https://jitpack.io")
            content {
                includeGroup("com.github.lightphone")
                includeGroup("com.github.lightphone.light-tool-manager")
            }
        }
    }
    versionCatalogs {
        create("libs") {
            from(files("light-sdk/gradle/libs.versions.toml"))
        }
    }
}

rootProject.name = "lightrcs"

val sdkDir = file("light-sdk")
if (!File(sdkDir, "sdk").exists()) {
    error("light-sdk directory is missing. Clone https://github.com/lightphone/light-sdk.git into lightrcs/light-sdk")
}

includeBuild("light-sdk/plugin")

include(":lint-rules")
project(":lint-rules").projectDir = file("light-sdk/lint-rules")

include(":sdk:shared")
project(":sdk").projectDir = file("light-sdk/sdk")
project(":sdk:shared").projectDir = file("light-sdk/sdk/shared")

include(":sdk:ui")
project(":sdk:ui").projectDir = file("light-sdk/sdk/ui")

include(":sdk:client")
project(":sdk:client").projectDir = file("light-sdk/sdk/client")

include(":tool")

if (providers.systemProperty("lightSdk.toolOnly").orNull != "true") {
    include(":sdk:digest")
    project(":sdk:digest").projectDir = file("light-sdk/sdk/digest")
    include(":sdk:trust")
    project(":sdk:trust").projectDir = file("light-sdk/sdk/trust")
    include(":sdk:trust-apksig")
    project(":sdk:trust-apksig").projectDir = file("light-sdk/sdk/trust-apksig")
    include(":sdk:trust-android-validation")
    project(":sdk:trust-android-validation").projectDir = file("light-sdk/sdk/trust-android-validation")
    include(":sdk:server")
    project(":sdk:server").projectDir = file("light-sdk/sdk/server")
    include(":sdk:emulator")
    project(":sdk:emulator").projectDir = file("light-sdk/sdk/emulator")
}
