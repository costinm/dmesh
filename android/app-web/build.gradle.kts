plugins {
    alias(libs.plugins.android.application)
}

android {
    fun stringPropertyOrEnv(name: String, defaultValue: String): String {
        return providers.gradleProperty(name)
            .orElse(providers.environmentVariable(name))
            .orElse(defaultValue)
            .get()
    }

    val releaseKeystore = file(stringPropertyOrEnv(
        "DMESH_RELEASE_STORE_FILE",
        "${System.getProperty("user.home")}/.ssh/secrets/android/release.jks"
    ))
    val releaseStorePassword = stringPropertyOrEnv("DMESH_RELEASE_STORE_PASSWORD", "android")
    val releaseKeyAlias = stringPropertyOrEnv("DMESH_RELEASE_KEY_ALIAS", "key0")
    val releaseKeyPassword = stringPropertyOrEnv("DMESH_RELEASE_KEY_PASSWORD", "android")

    signingConfigs {
        if (releaseKeystore.exists()) {
            create("release") {
                storeFile = releaseKeystore
                storePassword = releaseStorePassword
                keyAlias = releaseKeyAlias
                keyPassword = releaseKeyPassword
            }
        }
    }

    namespace = "com.github.costinm.dmesh.web"
    compileSdkVersion(providers.gradleProperty("COMPILE_SDK_VERSION").get())
    buildToolsVersion = providers.gradleProperty("BUILD_TOOLS_VERSION").get()

    defaultConfig {
        applicationId = "com.github.costinm.dmesh.web"
        minSdk = providers.gradleProperty("MIN_SDK_VERSION").get().toInt()
        targetSdk = providers.gradleProperty("TARGET_SDK_VERSION").get().toInt()
        versionCode = 1
        versionName = "0.1"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = false
            signingConfig = if (releaseKeystore.exists()) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    lint {
        abortOnError = false
    }
}

dependencies {
    implementation(project(mapOf("path" to ":android:lib-dmesh")))
    testImplementation(libs.junit)
}
