package com.veridex.shield

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.google.firebase.auth.FirebaseAuth
import com.veridex.shield.data.SyncedScan
import com.veridex.shield.data.VeridexRepository
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val repository = VeridexRepository()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val sharedText = if (intent?.action == Intent.ACTION_SEND && intent.type == "text/plain") {
            intent.getStringExtra(Intent.EXTRA_TEXT).orEmpty()
        } else {
            ""
        }

        setContent {
            MaterialTheme {
                VeridexAndroidScreen(
                    initialText = sharedText,
                    repository = repository,
                    onDial1930 = {
                        startActivity(Intent(Intent.ACTION_DIAL, Uri.parse("tel:1930")))
                    },
                    onOpenPortal = { url ->
                        startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(url)))
                    }
                )
            }
        }
    }
}

@Composable
fun VeridexAndroidScreen(
    initialText: String,
    repository: VeridexRepository,
    onDial1930: () -> Unit,
    onOpenPortal: (String) -> Unit
) {
    val scope = rememberCoroutineScope()
    var input by remember { mutableStateOf(initialText) }
    var isScanning by remember { mutableStateOf(false) }
    var lastScan by remember { mutableStateOf<SyncedScan?>(null) }
    val syncedScans by repository.observeSyncedScans().collectAsState(initial = emptyList())
    val currentUser = FirebaseAuth.getInstance().currentUser

    LaunchedEffect(currentUser?.uid) {
        if (currentUser != null) {
            repository.registerAndroidDevice("${Build.MANUFACTURER} ${Build.MODEL}")
        }
    }

    Scaffold(
        topBar = {
            Surface(tonalElevation = 2.dp) {
                Row(
                    modifier = Modifier.fillMaxWidth().padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween
                ) {
                    Text("Veridex Shield", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
                    Button(
                        onClick = onDial1930,
                        colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error)
                    ) {
                        Text("Call 1930")
                    }
                }
            }
        }
    ) { padding ->
        Column(modifier = Modifier.padding(padding).padding(16.dp).fillMaxSize()) {
            OutlinedTextField(
                value = input,
                onValueChange = { input = it },
                label = { Text("Paste suspicious SMS, WhatsApp forward, or URL") },
                modifier = Modifier.fillMaxWidth().height(120.dp)
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(
                    onClick = {
                        if (input.isNotBlank() && !isScanning) {
                            isScanning = true
                            scope.launch {
                                lastScan = repository.analyzeAndSync(input, "SMS")
                                isScanning = false
                            }
                        }
                    },
                    enabled = !isScanning
                ) {
                    Text(if (isScanning) "Scanning..." else "Analyze & Sync")
                }
                OutlinedButton(onClick = { onOpenPortal("https://cybercrime.gov.in/") }) {
                    Text("Cybercrime Portal")
                }
            }

            lastScan?.let { scan ->
                Spacer(modifier = Modifier.height(12.dp))
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp)) {
                        Text("${scan.verdict} (${scan.riskScore}/100)", fontWeight = FontWeight.Bold)
                        Text("SHA-256: ${scan.sha256.take(24)}...", style = MaterialTheme.typography.bodySmall)
                    }
                }
            }

            Spacer(modifier = Modifier.height(16.dp))
            Text("Synced History (Web & Android)", style = MaterialTheme.typography.titleMedium)
            Spacer(modifier = Modifier.height(8.dp))
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(syncedScans) { item ->
                    Card(modifier = Modifier.fillMaxWidth()) {
                        Column(modifier = Modifier.padding(12.dp)) {
                            Text("${item.verdict} · ${item.riskScore}/100 · ${item.devicePlatform}", fontWeight = FontWeight.SemiBold)
                            Text(item.inputPreview, maxLines = 2, style = MaterialTheme.typography.bodySmall)
                        }
                    }
                }
            }
        }
    }
}
