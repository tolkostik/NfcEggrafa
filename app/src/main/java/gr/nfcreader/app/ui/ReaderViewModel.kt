package gr.nfcreader.app.ui

import android.app.Application
import android.nfc.Tag
import android.nfc.TagLostException
import android.nfc.tech.IsoDep
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import gr.nfcreader.app.nfc.AccessKey
import gr.nfcreader.app.nfc.DocKind
import gr.nfcreader.app.nfc.Detector
import gr.nfcreader.app.nfc.EmvReader
import gr.nfcreader.app.nfc.MrtdReader
import gr.nfcreader.app.nfc.OtherTagReader
import gr.nfcreader.app.nfc.ReadResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import android.os.Build
import java.io.IOException

sealed interface Screen {
    data object Home : Screen
    data class Reading(val step: String, val progress: Float) : Screen
    data class Result(val result: ReadResult) : Screen
    data class Error(val message: String, val needsKey: Boolean = false, val diagnostics: String = "") : Screen
}

data class UiState(
    val screen: Screen = Screen.Home,
    /** Το κλειδί κρατιέται ΜΟΝΟ στη μνήμη και σβήνει με το κλείσιμο της εφαρμογής. */
    val key: AccessKey? = null,
)

class ReaderViewModel(app: Application) : AndroidViewModel(app) {
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()
    @Volatile private var busy = false

    fun setKey(key: AccessKey?) = _state.update { it.copy(key = key, screen = if (it.screen is Screen.Error) Screen.Home else it.screen) }

    fun home() = _state.update { it.copy(screen = Screen.Home) }

    /** Σβήνει από τη μνήμη τα αποτελέσματα και το κλειδί. */
    fun wipe() = _state.update { UiState() }

    @Volatile private var lastStep = ""
    @Volatile private var kind = "—"

    private fun isLost(e: Throwable): Boolean {
        var c: Throwable? = e
        while (c != null) {
            if (c is TagLostException || c.message?.contains("lost", ignoreCase = true) == true) return true
            c = c.cause
        }
        return false
    }

    /** Μία πλήρης ανάγνωση με το ήδη συνδεδεμένο IsoDep. */
    private fun readOnce(tag: Tag, iso: IsoDep): Screen {
        progress("Αναγνώριση εγγράφου…", 0.02f)
        val k = Detector.detect(iso)
        kind = k.name
        return when (k) {
            DocKind.MRTD -> {
                val key = _state.value.key
                    ?: return Screen.Error("Βρέθηκε ηλεκτρονικό έγγραφο (ταυτότητα/διαβατήριο). Για να ανοίξει το chip χρειάζεται ο αριθμός CAN ή τα στοιχεία MRZ. Συμπληρώστε τα και ακουμπήστε ξανά.", needsKey = true)
                Screen.Result(MrtdReader(getApplication()) { step, p -> progress(step, p) }.read(iso, key))
            }
            DocKind.PAYMENT -> {
                progress("Ανάγνωση κάρτας πληρωμών – κρατήστε την ακίνητη…", 0.3f)
                Screen.Result(EmvReader.read(iso) { step, p -> progress(step, p) })
            }
            DocKind.UNKNOWN -> {
                progress("Ανάγνωση chip…", 0.3f)
                Screen.Result(OtherTagReader.read(tag, iso))
            }
        }
    }

    /** Καλείται από το NFC (νήμα παρασκηνίου) μόλις ακουμπήσει έγγραφο/κάρτα. */
    fun onTag(tag: Tag) {
        if (busy) return
        busy = true
        lastStep = ""; kind = "—"
        val started = System.currentTimeMillis()
        viewModelScope.launch(Dispatchers.IO) {
            var attempts = 0
            var iso: IsoDep? = null
            try {
                iso = IsoDep.get(tag)
                if (iso == null) {
                    kind = "OTHER"
                    progress("Ανάγνωση chip…", 0.3f)
                    show(Screen.Result(OtherTagReader.read(tag, null)))
                    return@launch
                }
                val dep: IsoDep = iso
                // Έως 3 προσπάθειες: αν χαθεί στιγμιαία η επαφή αλλά η κάρτα είναι ακόμα εκεί,
                // επανασύνδεση και ανάγνωση από την αρχή, χωρίς να χρειαστεί νέο άγγιγμα.
                while (true) {
                    attempts++
                    try {
                        if (!dep.isConnected) dep.connect()
                        dep.timeout = 15_000
                        show(readOnce(tag, dep))
                        break
                    } catch (e: Exception) {
                        if (e is MrtdReader.AccessDenied || !isLost(e) || attempts >= 3) throw e
                        progress("Η επαφή χάθηκε – επανασύνδεση (προσπάθεια ${attempts + 1}/3)…", 0.05f)
                        runCatching { dep.close() }
                        Thread.sleep(400)
                    }
                }
            } catch (e: MrtdReader.AccessDenied) {
                show(Screen.Error(e.message ?: "", needsKey = true))
            } catch (e: Exception) {
                val diag = diagnostics(e, iso, tag, attempts, started)
                when {
                    isLost(e) -> show(Screen.Error(LOST_HELP, diagnostics = diag))
                    e is IOException -> show(Screen.Error("Πρόβλημα επικοινωνίας με το chip (${e.message ?: e.javaClass.simpleName}). Δοκιμάστε ξανά, χωρίς θήκη και πιο σταθερά.", diagnostics = diag))
                    else -> show(Screen.Error("Η ανάγνωση απέτυχε: ${e.message ?: e.javaClass.simpleName}", diagnostics = diag))
                }
            } finally {
                runCatching { iso?.close() }
                busy = false
            }
        }
    }

    /** Τεχνικά στοιχεία για διάγνωση (χωρίς προσωπικά δεδομένα). */
    private fun diagnostics(e: Throwable, iso: IsoDep?, tag: Tag, attempts: Int, started: Long): String = buildString {
        append("Συσκευή: ${Build.MANUFACTURER} ${Build.MODEL} · Android ${Build.VERSION.RELEASE} (SDK ${Build.VERSION.SDK_INT})\n")
        append("Είδος chip: $kind · Τεχνολογίες: ${Detector.techs(tag).joinToString(",")}\n")
        append("Τελευταίο βήμα: ${lastStep.ifEmpty { "—" }}\n")
        append("Χρόνος μέχρι το σφάλμα: ${System.currentTimeMillis() - started} ms · Προσπάθειες: $attempts\n")
        iso?.let {
            append("ISO-DEP: max ${runCatching { it.maxTransceiveLength }.getOrDefault(-1)} bytes · extended ${runCatching { it.isExtendedLengthApduSupported }.getOrDefault(false)}")
            append(" · hist ${it.historicalBytes?.joinToString("") { b -> "%02X".format(b) } ?: "—"}\n")
        }
        var c: Throwable? = e
        var depth = 0
        while (c != null && depth < 4) {
            append("Σφάλμα: ${c.javaClass.name}: ${c.message ?: ""}\n")
            c.stackTrace.firstOrNull { it.className.startsWith("gr.nfcreader") }?.let { append("   στο ${it.className.substringAfterLast('.')}.${it.methodName}:${it.lineNumber}\n") }
            c = c.cause; depth++
        }
    }

    private companion object {
        const val LOST_HELP = "Η επαφή με το chip χάθηκε πριν ολοκληρωθεί η ανάγνωση. Δοκιμάστε ξανά:\n" +
            "• Βγάλτε την κάρτα από το πορτοφόλι/θήκη – δύο κάρτες μαζί μπερδεύουν το NFC.\n" +
            "• Ακουμπήστε την επίπεδα στο πίσω μέρος, στο σημείο της κεραίας NFC (συνήθως στη μέση ή κάτω από την κάμερα).\n" +
            "• Μην την κουνάτε μέχρι να εμφανιστούν τα στοιχεία (1–3 δευτ. για κάρτες, 5–15 για διαβατήρια).\n" +
            "• Βγάλτε τη θήκη του κινητού αν είναι χοντρή ή έχει μέταλλο/μαγνήτη.\n\nΜπορείτε να ακουμπήσετε ξανά τώρα – η ανάγνωση ξεκινά αυτόματα."
    }

    private fun progress(step: String, p: Float) {
        lastStep = step
        _state.update { it.copy(screen = Screen.Reading(step, p)) }
    }
    private fun show(s: Screen) = _state.update { it.copy(screen = s) }
}
