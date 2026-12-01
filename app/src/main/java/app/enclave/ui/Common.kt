package app.enclave.ui

import android.app.Activity
import java.io.File
import androidx.core.graphics.drawable.toBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.clickable
import androidx.compose.foundation.Image
import android.app.ActivityManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.OpenableColumns
import android.view.View
import android.view.Window
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.DialogWindowProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.enclave.crypto.Aead
import app.enclave.crypto.Kdf
import app.enclave.disguise.Disguise
import app.enclave.vault.Session
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update

/**
 * Messages shown inside Enclave's own window by [MessageHost], never as Android toasts: a toast
 * is drawn outside the window, so screenshots and screen recording catch it, and from Android 12
 * it carries the app's real icon whatever the disguise.
 *
 * Each message belongs to the vault that was unlocked when it was posted (or to the lock screen),
 * and is dropped unshown if that has changed: one vault's file names never reach another's screen.
 */
object Messages {
    class Message(val text: String, val session: Session.Unlocked?)

    val queue = MutableStateFlow<List<Message>>(emptyList())

    fun post(text: String) {
        val m = Message(text, Session.current)
        queue.update { it + m }
    }

    fun done(m: Message) = queue.update { list -> list.filter { it !== m } }
}

/** Shows [msg] inside Enclave's window (see [Messages]). Safe to call from any thread. */
@Suppress("UnusedReceiverParameter")
fun Context.toast(msg: String) = Messages.post(msg)

/** Shows [Messages] one at a time at the bottom of the screen. Place once per activity. */
@Composable
fun MessageHost(modifier: Modifier = Modifier) {
    val host = remember { SnackbarHostState() }
    val queue by Messages.queue.collectAsStateWithLifecycle()
    val unlocked by Session.state.collectAsStateWithLifecycle()
    val next = queue.firstOrNull()
    LaunchedEffect(next, unlocked) {
        if (next == null) return@LaunchedEffect
        if (next.session === unlocked) {
            host.showSnackbar(next.text, withDismissAction = true, duration = SnackbarDuration.Long)
        }
        Messages.done(next)
    }
    SnackbarHost(host, modifier)
}

/** Hands [block] the characters of [s] in an array that is zeroed as soon as it returns. */
inline fun <T> withChars(s: String, block: (CharArray) -> T): T {
    val chars = s.toCharArray()
    try {
        return block(chars)
    } finally {
        chars.fill('\u0000')
    }
}

/**
 * What Enclave's activities do to their window, besides blocking screenshots: no autofill service
 * is offered anything typed or shown in it; from Android 14, accessibility services that aren't
 * tools for people with disabilities can't read it; and from Android 12, other apps' overlays are
 * hidden while it's on screen, so nothing can be drawn over the password field or the files.
 */
fun Activity.protectWindow() = window.protect()

private fun Window.protect() {
    decorView.protectContent()
    if (Build.VERSION.SDK_INT >= 31) setHideOverlayWindows(true)
}

/** No autofill for anything in this view or under it, and (Android 14) only accessibility tools may read it. */
private fun View.protectContent() {
    importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    if (Build.VERSION.SDK_INT >= 34) setAccessibilityDataSensitive(View.ACCESSIBILITY_DATA_SENSITIVE_YES)
}

/**
 * Gives the window this is composed in what [protectWindow] gives an activity's. A dialog and a
 * popup menu each get a window of their own, which the activity's settings don't reach: place
 * this inside every one. Screenshots are blocked in them already (they take FLAG_SECURE from the
 * activity). A popup's window isn't Enclave's to change, so it gets the autofill and
 * accessibility settings on its views.
 */
@Composable
fun ProtectThisWindow() {
    val view = LocalView.current
    DisposableEffect(view) {
        val dialog = (view.parent as? DialogWindowProvider)?.window
        if (dialog != null) dialog.protect() else view.rootView.protectContent()
        onDispose { }
    }
}

/** An AlertDialog whose window is protected like the activity's (see [ProtectThisWindow]). Use it for every dialog. */
@Composable
fun EnclaveDialog(
    onDismissRequest: () -> Unit,
    confirmButton: @Composable () -> Unit,
    dismissButton: @Composable (() -> Unit)? = null,
    title: @Composable (() -> Unit)? = null,
    text: @Composable (() -> Unit)? = null,
) {
    AlertDialog(
        onDismissRequest = onDismissRequest,
        confirmButton = {
            ProtectThisWindow()
            confirmButton()
        },
        dismissButton = dismissButton,
        title = title,
        text = text,
    )
}

/**
 * Gives this activity's task the disguise's name and icon, for the recent-apps list. Without it
 * the system falls back to the app's own label and icon, "Enclave", whatever the disguise.
 */
@Suppress("DEPRECATION")
fun Activity.showDisguise() {
    val d = Disguise.current()
    runCatching { setTaskDescription(ActivityManager.TaskDescription(d.label, d.icon)) }
}

/** Call right before opening a system picker, so auto-lock allows a few minutes to choose. */
fun leavingOnPurpose() = Session.leaving(Session.Away.PICKER)

/**
 * For names and search words: asks the keyboard not to suggest, correct or learn what's typed,
 * so file names don't end up in its dictionary.
 */
val PrivateKeyboard = KeyboardOptions(autoCorrectEnabled = false)

/**
 * Tells the keyboard not to learn from anything typed inside [content], whichever field it is:
 * every text field in Enclave holds a password, a file name or a search for one.
 */
@OptIn(androidx.compose.ui.ExperimentalComposeUiApi::class)
@Composable
fun NoKeyboardLearning(content: @Composable () -> Unit) {
    androidx.compose.ui.platform.InterceptPlatformTextInput(
        interceptor = { request, next ->
            next.startInputMethod(
                androidx.compose.ui.platform.PlatformTextInputMethodRequest { info ->
                    request.createInputConnection(info).also {
                        info.imeOptions = info.imeOptions or android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING
                    }
                },
            )
        },
        content = content,
    )
}

@Composable
fun PasswordField(
    value: String,
    onChange: (String) -> Unit,
    label: String,
    modifier: Modifier = Modifier.fillMaxWidth(),
) {
    var show by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        modifier = modifier,
        visualTransformation = if (show) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password, autoCorrectEnabled = false),
        trailingIcon = {
            IconButton(onClick = { show = !show }) {
                Icon(if (show) Icons.Default.VisibilityOff else Icons.Default.Visibility, contentDescription = "Show")
            }
        },
    )
}

/**
 * The keyfiles picked for one password box. Any number, in any order: all of them are needed
 * (see [Kdf.keyfilesSecret]). Only each file's hash and name are kept, never where it is.
 */
class KeyfileState {
    /** Each keyfile's name and SHA-512. */
    val files = mutableStateListOf<Pair<String, ByteArray>>()

    /** What the keyfiles add to the password; null without any. */
    var secret by mutableStateOf<ByteArray?>(null)
        private set

    private fun mix() {
        secret?.fill(0)
        secret = Kdf.keyfilesSecret(files.map { it.second })
    }

    /** Adds a keyfile; false if it couldn't be read. The same file twice counts once. */
    fun load(input: () -> java.io.InputStream, name: String): Boolean = runCatching {
        val s = Kdf.keyfileSecret(input())
        if (files.any { it.second.contentEquals(s) }) s.fill(0) else files += name to s
        mix()
    }.isSuccess

    fun clear() {
        files.forEach { it.second.fill(0) }
        files.clear()
        mix()
    }
}

/**
 * The keyfiles for one password box, as Whisker shows them: what's picked, add more, forget
 * them. Any file works (a photo, a song...), and several can be used together. Enclave never
 * remembers where they are.
 */
@Composable
fun KeyfileRow(state: KeyfileState, allowCreate: Boolean) {
    val ctx = LocalContext.current
    var browsing by remember { mutableStateOf(false) }
    var sources by remember { mutableStateOf<List<AppSource>?>(null) }
    var making by remember { mutableStateOf(false) }
    val fromApps = rememberLauncherForActivityResult(ActivityResultContracts.StartActivityForResult()) { r ->
        val uris = if (r.resultCode == Activity.RESULT_OK) pickedUris(r.data) else emptyList()
        if (uris.isNotEmpty()) browsing = false
        var failed = 0
        uris.forEach { uri ->
            val name = runCatching { ctx.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c -> if (c.moveToFirst() && !c.isNull(0)) c.getString(0) else null } }.getOrNull() ?: "keyfile"
            if (!state.load({ ctx.contentResolver.openInputStream(uri)!! }, name)) failed++
        }
        if (failed > 0) ctx.toast("Couldn't read ${if (failed == 1) "a file" else "$failed files"}")
    }

    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = { browsing = true }) {
                Text(if (state.files.isEmpty()) "Keyfiles…" else "Add keyfile…")
            }
            if (state.files.isNotEmpty()) {
                OutlinedButton(onClick = { state.clear() }) { Text("Clear") }
            } else if (allowCreate) {
                // A name that says nothing about which app the file is for.
                OutlinedButton(onClick = { making = true }) { Text("Make a keyfile…") }
            }
        }
        state.files.forEach { (name, _) ->
            Text("🔑 $name", style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
    if (browsing) {
        StorageBrowser(
            BrowseMode.FILES, onDismiss = { browsing = false }, confirmLabel = "Add",
            fromApp = { sources = appSources(ctx) },
        ) { files ->
            browsing = false
            val failed = files.count { f -> !state.load({ f.inputStream() }, f.name) }
            if (failed > 0) ctx.toast("Couldn't read ${if (failed == 1) "a file" else "$failed files"}")
        }
    }
    // Enclave's own list of apps, each opened directly: Android's chooser would open its Files
    // app when that's the only one, and in a Secure Folder that shows only Recent.
    sources?.let { list ->
        AppSourceDialog(list, onDismiss = { sources = null }) { s ->
            sources = null
            leavingOnPurpose()
            runCatching { fromApps.launch(s.intent()) }.onFailure { Session.cameBack(); ctx.toast("That app couldn't be opened") }
        }
    }
    // Saved through Enclave's own folder browser, not Android's (only Recent in a Secure Folder).
    if (making) {
        StorageBrowser(BrowseMode.FOLDER, onDismiss = { making = false }, confirmLabel = "Save keyfile here") { dirs ->
            making = false
            val dir = dirs.firstOrNull() ?: return@StorageBrowser
            runCatching {
                // A name that says nothing about which app the file is for.
                var f = File(dir, "data.bin")
                var n = 1
                while (f.exists()) f = File(dir, "data-${n++}.bin")
                val bytes = Aead.random(64)
                f.writeBytes(bytes)
                bytes.fill(0)
                if (!state.load({ f.inputStream() }, f.name)) error("unreadable")
                ctx.toast("Keyfile saved as ${f.name}")
            }.onFailure { ctx.toast("Couldn't save the keyfile") }
        }
    }
}

/** An app files can be picked from: Files, a gallery, Whisker... */
class AppSource(val pkg: String, val cls: String, val name: String, val icon: android.graphics.drawable.Drawable?) {
    fun intent(): Intent = Intent(Intent.ACTION_GET_CONTENT)
        .setType("*/*")
        .addCategory(Intent.CATEGORY_OPENABLE)
        .putExtra(Intent.EXTRA_ALLOW_MULTIPLE, true)
        .setClassName(pkg, cls)
}

fun appSources(ctx: Context): List<AppSource> {
    val pm = ctx.packageManager
    val get = Intent(Intent.ACTION_GET_CONTENT).setType("*/*").addCategory(Intent.CATEGORY_OPENABLE)
    return pm.queryIntentActivities(get, 0)
        .mapNotNull { r -> r.activityInfo?.takeIf { it.packageName != ctx.packageName }?.let { AppSource(it.packageName, it.name, r.loadLabel(pm).toString(), runCatching { r.loadIcon(pm) }.getOrNull()) } }
        .sortedBy { it.name.lowercase() }
}

private fun pickedUris(data: Intent?): List<Uri> {
    if (data == null) return emptyList()
    val out = LinkedHashSet<Uri>()
    data.clipData?.let { c -> for (i in 0 until c.itemCount) c.getItemAt(i).uri?.let(out::add) }
    data.data?.let(out::add)
    return out.toList()
}

@Composable
fun AppSourceDialog(list: List<AppSource>, onDismiss: () -> Unit, onPick: (AppSource) -> Unit) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Pick from") },
        text = {
            if (list.isEmpty()) Text("No app on this phone gives files to others.")
            else LazyColumn {
                items(list) { s ->
                    Row(
                        Modifier.fillMaxWidth().clickable { onPick(s) }.padding(vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                    ) {
                        val bmp = remember(s) { s.icon?.let { runCatching { it.toBitmap(96, 96).asImageBitmap() }.getOrNull() } }
                        if (bmp != null) Image(bmp, null, Modifier.size(36.dp)) else Box(Modifier.size(36.dp))
                        Text(s.name, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = { TextButton(onClick = onDismiss) { Text("Cancel") } },
    )
}

@Composable
fun SectionTitle(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
        modifier = Modifier.padding(top = 20.dp, bottom = 8.dp),
    )
}

fun Context.openExternally(intent: Intent) {
    Session.leaving(Session.Away.HANDOFF)
    runCatching { startActivity(intent) }.onFailure {
        Session.cameBack()
        toast("No app can open this")
    }
}
