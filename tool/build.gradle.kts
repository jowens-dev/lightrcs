plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
    alias(libs.plugins.light.sdk)
}

android {
    compileSdk = rootProject.ext["compileSdk"] as Int

    val devKeystore =
        file("../light-sdk/sdk/keys/lightsdk-dev.jks").takeIf { it.exists() }
            ?: file("../sdk/keys/lightsdk-dev.jks").takeIf { it.exists() }

    if (devKeystore != null) {
        signingConfigs {
            create("lightsdkDev") {
                storeFile = devKeystore
                storePassword = "android"
                keyAlias = "lightsdk-dev"
                keyPassword = "android"
                enableV3Signing = true
                enableV4Signing = true
            }
        }
    }

    defaultConfig {
        minSdk = rootProject.ext["minSdk"] as Int
        targetSdk = rootProject.ext["targetSdk"] as Int

        manifestPlaceholders["sdkVersion"] = property("sdkVersion") as String
    }

    androidResources {
        ignoreAssetsPattern =
            "!.svn:!.git:!.ds_store:!*.scc:.*:!CVS:!thumbs.db:!picasa.ini:!*~:!schemas:!r8"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }

    buildTypes {
        debug {
            if (devKeystore != null) {
                signingConfig = signingConfigs.getByName("lightsdkDev")
            }
        }
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"))
            if (devKeystore != null) {
                signingConfig = signingConfigs.getByName("lightsdkDev")
            }
        }
    }

    lint {
        warningsAsErrors = false
        error += "RestrictedApi"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.toVersion(rootProject.ext["jvmTarget"] as String)
        targetCompatibility = JavaVersion.toVersion(rootProject.ext["jvmTarget"] as String)
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(
            org.jetbrains.kotlin.gradle.dsl.JvmTarget.fromTarget(
                rootProject.ext["jvmTarget"] as String
            )
        )
    }
}

ksp {
    arg("room.schemaLocation", "$projectDir/src/main/assets/schemas")
}

dependencies {
    implementation(project(":sdk:client"))
    implementation(libs.light.toolmanager.client)
    implementation(libs.androidx.annotation)
    implementation("com.squareup.okhttp3:okhttp:5.3.2")
    implementation(libs.bouncycastle.provider)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    implementation(libs.androidx.work.runtime)
    implementation(libs.androidx.datastore.preferences)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.kotlinx.coroutines)
    implementation(libs.kotlinx.datetime)
    implementation(libs.zxing.core)

    ksp(libs.androidx.room.compiler)

    testImplementation(libs.kotlin.test)
}
