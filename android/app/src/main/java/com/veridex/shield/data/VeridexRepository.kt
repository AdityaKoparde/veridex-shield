package com.veridex.shield.data

import com.google.firebase.FirebaseApp
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.Query
import com.veridex.shield.BuildConfig
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.util.UUID

data class SyncedScan(
    val id: String,
    val channel: String,
    val inputPreview: String,
    val verdict: String,
    val riskScore: Int,
    val scamCategory: String,
    val sha256: String,
    val devicePlatform: String
)

class VeridexRepository {
    private val auth: FirebaseAuth = FirebaseAuth.getInstance()
    private val db: FirebaseFirestore = FirebaseFirestore.getInstance(
        FirebaseApp.getInstance(),
        BuildConfig.FIRESTORE_DATABASE_ID
    )
    private val httpClient = OkHttpClient()

    fun sha256Hex(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    suspend fun registerAndroidDevice(deviceModel: String) {
        val user = auth.currentUser ?: return
        val payload = hashMapOf(
            "id" to "android_primary_${user.uid.take(8)}",
            "ownerId" to user.uid,
            "platform" to "android",
            "deviceName" to deviceModel.take(120),
            "appVersion" to BuildConfig.VERSION_NAME,
            "lastSyncAt" to FieldValue.serverTimestamp()
        )
        db.collection("users").document(user.uid)
            .collection("devices").document("android_primary_${user.uid.take(8)}")
            .set(payload)
            .await()
    }

    fun observeSyncedScans(): Flow<List<SyncedScan>> = callbackFlow {
        val user = auth.currentUser
        if (user == null) {
            trySend(emptyList())
            close()
            return@callbackFlow
        }
        val registration = db.collection("scans")
            .whereEqualTo("ownerId", user.uid)
            .orderBy("createdAt", Query.Direction.DESCENDING)
            .limit(40)
            .addSnapshotListener { snapshot, error ->
                if (error != null || snapshot == null) return@addSnapshotListener
                val items = snapshot.documents.mapNotNull { doc ->
                    SyncedScan(
                        id = doc.getString("id") ?: doc.id,
                        channel = doc.getString("channel") ?: "Auto",
                        inputPreview = doc.getString("inputPreview") ?: "",
                        verdict = doc.getString("verdict") ?: "Suspicious",
                        riskScore = (doc.getLong("riskScore") ?: 0L).toInt(),
                        scamCategory = doc.getString("scamCategory") ?: "benign_communication",
                        sha256 = doc.getString("sha256") ?: "",
                        devicePlatform = doc.getString("devicePlatform") ?: "android"
                    )
                }
                trySend(items)
            }
        awaitClose { registration.remove() }
    }

    suspend fun analyzeAndSync(content: String, channel: String): SyncedScan = withContext(Dispatchers.IO) {
        val hash = sha256Hex(content)
        val reqBody = JSONObject().apply {
            put("content", content)
            put("channel", channel)
            put("urls", JSONArray())
        }.toString().toRequestBody("application/json".toMediaType())

        val request = Request.Builder()
            .url("${BuildConfig.VERIDEX_API_BASE}/api/analyze")
            .post(reqBody)
            .build()

        var verdict = "Suspicious"
        var riskScore = 45
        var summaryReason = "Analyzed on Android companion"

        runCatching {
            httpClient.newCall(request).execute().use { response ->
                val raw = response.body?.string().orEmpty()
                val json = JSONObject(raw)
                val ai = json.optJSONObject("aiAssessment")
                if (ai != null) {
                    verdict = ai.optString("verdict", verdict)
                    riskScore = ai.optInt("aiRiskScore", riskScore)
                    summaryReason = ai.optString("summary", summaryReason)
                }
            }
        }

        val user = auth.currentUser
        val scanId = "scan_${UUID.randomUUID().toString().replace("-", "").take(16)}"
        val scan = SyncedScan(
            id = scanId,
            channel = channel,
            inputPreview = content.take(1200),
            verdict = verdict,
            riskScore = riskScore,
            scamCategory = "mobile_triage",
            sha256 = hash,
            devicePlatform = "android"
        )

        if (user != null) {
            db.collection("scans").document(scanId).set(
                hashMapOf(
                    "id" to scanId,
                    "ownerId" to user.uid,
                    "channel" to channel,
                    "inputPreview" to scan.inputPreview,
                    "verdict" to verdict,
                    "riskScore" to riskScore,
                    "scamCategory" to scan.scamCategory,
                    "sha256" to hash,
                    "reasons" to listOf(summaryReason.take(200)),
                    "feedbackStatus" to "unreviewed",
                    "groundTruth" to "",
                    "adminNote" to "",
                    "devicePlatform" to "android",
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
            ).await()
        }
        scan
    }
}
