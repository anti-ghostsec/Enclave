package app.enclave.ui

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.systemBarsPadding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.enclave.disguise.Disguise
import app.enclave.ui.screens.CalculatorScreen
import app.enclave.ui.screens.LockScreen
import app.enclave.vault.PlainPrefs
import app.enclave.vault.Session
import app.enclave.vault.VaultManager
import app.enclave.vault.VaultStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Takes files another app shares (Whisker, a gallery, a browser) straight into the vault: the
 * other app hands over a link, and Enclave reads and encrypts it, so nothing is written to the
 * phone's storage on the way. Off unless turned on in Settings; Enclave must be unlocked first,
 * and nothing is added until you say so.
 *
 * Other apps reach it through one alias per disguise (see the manifest), so in their Share lists
 * it carries the disguise's name and icon, like the picker.
 */
class ReceiveActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        protectWindow()
        enableEdgeToEdge()
        if (!VaultManager.exists()) return finish()
        val uris = shared(intent)
        if (uris.isEmpty()) return finish()
        setContent {
            EnclaveTheme {
                Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) { NoKeyboardLearning {
                    val unlocked by Session.state.collectAsStateWithLifecycle()
                    val s = unlocked
                    val front by Session.front.collectAsState()
                    var passedAt by remember { mutableStateOf(-1) }
                    LaunchedEffect(s) { if (s == null) passedAt = -1 }
                    if (s == null) {
                        if (PlainPrefs.calculatorFacade && passedAt != front) CalculatorScreen(onSecret = { passedAt = front })
                        else key(front) { LockScreen() }
                    } else key(s) {
                        // Keyed by the session: what one vault was about to take in is never
                        // shown to the next one unlocked.
                        Box(Modifier.systemBarsPadding()) { Receive(s.store, uris) }
                    }
                    Box(Modifier.fillMaxSize()) {
                        MessageHost(Modifier.align(Alignment.BottomCenter).systemBarsPadding().imePadding())
                    }
                } }
            }
        }
    }

    @androidx.compose.runtime.Composable
    private fun Receive(store: VaultStore, uris: List<Uri>) {
        val names = remember(uris) { uris.map { nameOf(it) } }
        var progress by remember { mutableStateOf<Pair<Int, Int>?>(null) }
        val scope = rememberCoroutineScope()
        Column(Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(
                if (uris.size == 1) "Encrypt this file into the vault?" else "Encrypt these ${uris.size} files into the vault?",
                style = MaterialTheme.typography.titleLarge,
            )
            Text(
                "They go in at the top of the vault, read straight from the app that shared them: nothing is saved to the phone. " +
                    "The app that shared them may still have its own copy.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            LazyColumn(Modifier.weight(1f).fillMaxWidth()) {
                items(names) { n -> Text(n, maxLines = 1, overflow = TextOverflow.Ellipsis, modifier = Modifier.padding(vertical = 6.dp)) }
            }
            progress?.let { (i, n) -> LinearProgressIndicator(progress = { i.toFloat() / n }, modifier = Modifier.fillMaxWidth()) }
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(12.dp, Alignment.End)) {
                OutlinedButton(enabled = progress == null, onClick = { finish() }) { Text("Cancel") }
                Button(enabled = progress == null, onClick = {
                    scope.launch {
                        var done = 0
                        var failed = 0
                        uris.forEachIndexed { i, u ->
                            progress = i to uris.size
                            withContext(Dispatchers.IO) { runCatching { store.import(contentResolver, u, null) } }
                                .onSuccess { done++ }
                                .onFailure { failed++; toast("Couldn't import a file" + VaultStore.reasonToShow(it)) }
                        }
                        progress = null
                        if (done > 0) toast(if (done == 1) "1 file encrypted" else "$done files encrypted")
                        if (failed == 0) finish()
                    }
                }) { Text(if (uris.size == 1) "Encrypt" else "Encrypt ${uris.size}") }
            }
        }
    }

    private fun nameOf(u: Uri): String = runCatching {
        contentResolver.query(u, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
            if (c.moveToFirst() && !c.isNull(0)) c.getString(0) else null
        }
    }.getOrNull() ?: u.lastPathSegment ?: "file"

    companion object {
        /** The files an ACTION_SEND or ACTION_SEND_MULTIPLE intent carries. */
        fun shared(intent: Intent): List<Uri> {
            val out = LinkedHashSet<Uri>()
            intent.clipData?.let { clip -> for (i in 0 until clip.itemCount) clip.getItemAt(i).uri?.let(out::add) }
            when (intent.action) {
                Intent.ACTION_SEND -> stream(intent)?.let(out::add)
                Intent.ACTION_SEND_MULTIPLE -> streams(intent).forEach(out::add)
            }
            return out.toList()
        }

        @Suppress("DEPRECATION")
        private fun stream(i: Intent): Uri? =
            if (Build.VERSION.SDK_INT >= 33) i.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java) else i.getParcelableExtra(Intent.EXTRA_STREAM)

        @Suppress("DEPRECATION")
        private fun streams(i: Intent): List<Uri> =
            (if (Build.VERSION.SDK_INT >= 33) i.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java) else i.getParcelableArrayListExtra(Intent.EXTRA_STREAM)) ?: emptyList()

        fun isEnabled(c: Context) = Disguise.receiverEnabled(c)

        fun setEnabled(c: Context, on: Boolean) = Disguise.setReceiverEnabled(c, on)
    }
}
