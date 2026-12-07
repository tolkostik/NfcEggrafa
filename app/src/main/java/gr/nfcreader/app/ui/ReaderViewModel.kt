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
import java.io.IOException

sealed interface Screen {
    data object Home : Screen
    data class Reading(val step: String, val progress: Float) : Screen
    data class Result(val result: ReadResult) : Screen
    data class Error(val message: String, val needsKey: Boolean = false) : Screen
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

    /** Καλείται από το NFC (νήμα παρασκηνίου) μόλις ακουμπήσει έγγραφο/κάρτα. */
    fun onTag(tag: Tag) {
        if (busy) return
        busy = true
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val iso = IsoDep.get(tag)
                if (iso == null) {
                    progress("Ανάγνωση chip…", 0.3f)
                    show(Screen.Result(OtherTagReader.read(tag, null)))
                    return@launch
                }
                iso.timeout = 5_000
                iso.connect()
                progress("Αναγνώριση εγγράφου…", 0.02f)
                when (Detector.detect(iso)) {
                    DocKind.MRTD -> {
                        val key = _state.value.key
                        if (key == null) {
                            show(Screen.Error("Βρέθηκε ηλεκτρονικό έγγραφο (ταυτότητα/διαβατήριο). Για να ανοίξει το chip χρειάζεται ο αριθμός CAN ή τα στοιχεία MRZ. Συμπληρώστε τα και ακουμπήστε ξανά.", needsKey = true))
                        } else {
                            val r = MrtdReader(getApplication()) { step, p -> progress(step, p) }.read(iso, key)
                            show(Screen.Result(r))
                        }
                    }
                    DocKind.PAYMENT -> {
                        progress("Ανάγνωση κάρτας πληρωμών – κρατήστε την ακίνητη…", 0.3f)
                        show(Screen.Result(EmvReader.read(iso) { step, p -> progress(step, p) }))
                    }
                    DocKind.UNKNOWN -> {
                        progress("Ανάγνωση chip…", 0.3f)
                        show(Screen.Result(OtherTagReader.read(tag, iso)))
                    }
                }
                runCatching { iso.close() }
            } catch (e: MrtdReader.AccessDenied) {
                show(Screen.Error(e.message ?: "", needsKey = true))
            } catch (e: TagLostException) {
                show(Screen.Error(LOST_HELP))
            } catch (e: IOException) {
                if (e.message?.contains("lost", ignoreCase = true) == true) { show(Screen.Error(LOST_HELP)); return@launch }
                show(Screen.Error("Πρόβλημα επικοινωνίας με το chip (${e.message ?: e.javaClass.simpleName}). Δοκιμάστε ξανά, χωρίς θήκη και πιο σταθερά."))
            } catch (e: Exception) {
                if (e.message?.contains("lost", ignoreCase = true) == true) { show(Screen.Error(LOST_HELP)); return@launch }
                show(Screen.Error("Η ανάγνωση απέτυχε: ${e.message ?: e.javaClass.simpleName}"))
            } finally {
                busy = false
            }
        }
    }

    private companion object {
        const val LOST_HELP = "Η επαφή με το chip χάθηκε πριν ολοκληρωθεί η ανάγνωση. Δοκιμάστε ξανά:\n" +
            "• Βγάλτε την κάρτα από το πορτοφόλι/θήκη – δύο κάρτες μαζί μπερδεύουν το NFC.\n" +
            "• Ακουμπήστε την επίπεδα στο πίσω μέρος, στο σημείο της κεραίας NFC (συνήθως στη μέση ή κάτω από την κάμερα).\n" +
            "• Μην την κουνάτε μέχρι να εμφανιστούν τα στοιχεία (1–3 δευτ. για κάρτες, 5–15 για διαβατήρια).\n" +
            "• Βγάλτε τη θήκη του κινητού αν είναι χοντρή ή έχει μέταλλο/μαγνήτη."
    }

    private fun progress(step: String, p: Float) = _state.update { it.copy(screen = Screen.Reading(step, p)) }
    private fun show(s: Screen) = _state.update { it.copy(screen = s) }
}
