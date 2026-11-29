plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("com.google.gms.google-services")
}

android {
    namespace = "com.veridex.shield"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.veridex.shield"
        minSdk = 26
        targetSdk = 35
        versionCode = 2
        versionName = "2.0.0-android"
        buildConfigField("String", "VERIDEX_API_BASE", "\"https://ais-pre-rqykykvuto2ea5gd4pgime-95451905621.asia-southeast1.run.app\"")
        buildConfigField("String", "FIRESTORE_DATABASE_ID", "\"ai-studio-d3cbad6c-cb5b-4d29-acc5-3ef98a4e0915\"")
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions {
        jvmTarget = "17"
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.02.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.7")

    // Firebase Auth + Google OAuth + Firestore Cross-Device Sync
    implementation(platform("com.google.firebase:firebase-bom:33.9.0"))
    implementation("com.google.firebase:firebase-auth-ktx")
    implementation("com.google.firebase:firebase-firestore-ktx")
    implementation("androidx.credentials:credentials:1.5.0-rc01")
    implementation("com.google.android.libraries.identity.googleid:googleid:1.1.1")

    // Networking for /api/analyze
    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-play-services:1.9.0")
}
