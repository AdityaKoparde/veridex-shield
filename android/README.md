# Veridex Shield — Android Companion (Kotlin + Jetpack Compose)

This companion module connects directly to the same Firebase project (`gentle-park-g07pf`, Firestore database `ai-studio-d3cbad6c-cb5b-4d29-acc5-3ef98a4e0915`) and Veridex API backend so scans, SHA-256 hashes, and Scam Radar alerts sync seamlessly between desktop Web and Android.

## Setup
1. Open `/android` in Android Studio Ladybug+ (JDK 17).
2. Download `google-services.json` from Firebase Console for project `gentle-park-g07pf` (package `com.veridex.shield`) and place it in `android/app/google-services.json`.
3. Enable Google Sign-In in Firebase Auth and build/run on device.
4. You can also install the **Veridex Shield PWA** directly in Chrome on Android (`Install Android / App`) for instant zero-build standalone usage.
