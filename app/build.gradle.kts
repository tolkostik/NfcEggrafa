import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

// Υπογραφή release (προαιρετική): keystore.properties ή μεταβλητές περιβάλλοντος.
// Χωρίς αυτά βγαίνει «unsigned» APK, που το υπογράφει το APK Builder με το μόνιμο κλειδί του.
val keystoreProps = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}
fun signingValue(key: String, env: String): String? = keystoreProps.getProperty(key) ?: System.getenv(env)

android {
    namespace = "gr.nfcreader.app"
    compileSdk = 35

    defaultConfig {
        applicationId = "gr.nfcreader.app"
        minSdk = 26
        targetSdk = 35
        versionCode = (System.getenv("GITHUB_RUN_NUMBER")?.toIntOrNull() ?: 1)
        versionName = "1.0." + (System.getenv("GITHUB_RUN_NUMBER") ?: "0")
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
    }

    signingConfigs {
        create("release") {
            val path = signingValue("storeFile", "NFC_KEYSTORE_PATH")
            if (path != null) {
                storeFile = file(path)
                storePassword = signingValue("storePassword", "NFC_KEYSTORE_PASSWORD")
                keyAlias = signingValue("keyAlias", "NFC_KEY_ALIAS")
                keyPassword = signingValue("keyPassword", "NFC_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            // Χωρίς R8: οι βιβλιοθήκες κρυπτογραφίας (JMRTD/BouncyCastle) χρησιμοποιούν reflection.
            isMinifyEnabled = false
            val sc = signingConfigs.getByName("release")
            if (sc.storeFile != null) signingConfig = sc
        }
        debug { applicationIdSuffix = ".debug" }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
    buildFeatures { compose = true }
    testOptions { unitTests.isReturnDefaultValues = true }
    packaging {
        resources {
            excludes += listOf(
                "/META-INF/{AL2.0,LGPL2.1}", "META-INF/LICENSE", "META-INF/LICENSE.txt", "META-INF/NOTICE",
                "META-INF/NOTICE.txt", "META-INF/DEPENDENCIES", "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/BCKEY.DSA", "META-INF/BCKEY.SF",
            )
        }
    }
    lint {
        // Ελληνικό UI γραμμένο απευθείας στον κώδικα· δεν σταματάμε το build για προειδοποιήσεις
        abortOnError = false
        checkReleaseBuilds = false
    }
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2024.10.01")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")

    // Ηλεκτρονικά διαβατήρια / ταυτότητες (ICAO 9303): BAC, PACE, Passive/Chip/Active Authentication
    implementation("org.jmrtd:jmrtd:0.7.18")
    implementation("net.sf.scuba:scuba-sc-android:0.0.18")
    implementation("com.madgag.spongycastle:prov:1.58.0.0")
    implementation("org.bouncycastle:bcpkix-jdk15on:1.65")
    // Φωτογραφίες JPEG 2000 από το chip
    implementation("dev.keiji.jp2:jp2-android:1.0.5")
    // Κάρτες πληρωμών EMV (contactless)
    implementation("com.github.devnied.emvnfccard:library:3.0.1")

    // Ανάγνωση MRZ με την κάμερα (μοντέλο μέσα στο APK – δουλεύει χωρίς internet)
    implementation("com.google.mlkit:text-recognition:16.0.1")
    implementation("androidx.camera:camera-core:1.4.0")
    implementation("androidx.camera:camera-camera2:1.4.0")
    implementation("androidx.camera:camera-lifecycle:1.4.0")
    implementation("androidx.camera:camera-view:1.4.0")
    implementation("com.google.guava:listenablefuture:1.0")

    testImplementation("junit:junit:4.13.2")
}
