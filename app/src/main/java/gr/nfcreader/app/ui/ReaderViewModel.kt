package gr.nfcreader.app.ui

import android.app.Application
import android.nfc.Tag
import android.nfc.TagLostException
import android.nfc.tech.IsoDep
import android.nfc.tech.NfcA
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import gr.nfcreader.app.nfc.AccessKey
import gr.nfcreader.app.nfc.DocKind
import gr.nfcreader.app.nfc.Detector
import gr.nfcreader.app.nfc.EmvReader
import gr.nfcreader.app.nfc.Field
import gr.nfcreader.app.nfc.MrtdReader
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
                    show(Screen.Result(unsupported(tag, null, "Το chip δεν χρησιμοποιεί το πρότυπο ISO 14443-4 (IsoDep) των εγγράφων και καρτών πληρωμών.")))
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
                        progress("Ανάγνωση κάρτας πληρωμών…", 0.3f)
                        show(Screen.Result(EmvReader.read(iso)))
                    }
                    DocKind.UNKNOWN -> show(Screen.Result(unsupported(tag, iso,
                        "Το chip δεν απάντησε ως ηλεκτρονικό έγγραφο ICAO ούτε ως κάρτα πληρωμών. Μπορεί να χρησιμοποιεί ειδικό ή μη δημοσιευμένο πρωτόκολλο. Δεν εμφανίζονται προσωπικά δεδομένα που δεν επιβεβαιώθηκαν.")))
                }
                runCatching { iso.close() }
            } catch (e: MrtdReader.AccessDenied) {
                show(Screen.Error(e.message ?: "", needsKey = true))
            } catch (e: TagLostException) {
                show(Screen.Error("Η επαφή με το chip χάθηκε. Κρατήστε το έγγραφο ακίνητο στο πίσω μέρος του κινητού μέχρι να ολοκληρωθεί η ανάγνωση και δοκιμάστε ξανά."))
            } catch (e: IOException) {
                show(Screen.Error("Πρόβλημα επικοινωνίας με το chip (${e.message ?: e.javaClass.simpleName}). Δοκιμάστε ξανά, χωρίς θήκη και πιο σταθερά."))
            } catch (e: Exception) {
                show(Screen.Error("Η ανάγνωση απέτυχε: ${e.message ?: e.javaClass.simpleName}"))
            } finally {
                busy = false
            }
        }
    }

    private fun progress(step: String, p: Float) = _state.update { it.copy(screen = Screen.Reading(step, p)) }
    private fun show(s: Screen) = _state.update { it.copy(screen = s) }

    private fun unsupported(tag: Tag, iso: IsoDep?, reason: String): ReadResult.Unsupported {
        val tech = mutableListOf<Field>()
        NfcA.get(tag)?.let {
            tech += Field("ATQA", Detector.toHex(it.atqa), "NFC-A")
            tech += Field("SAK", "%02X".format(it.sak.toInt() and 0xFF), "NFC-A")
        }
        iso?.historicalBytes?.let { tech += Field("Historical bytes", Detector.toHex(it), "ISO-DEP") }
        iso?.hiLayerResponse?.let { tech += Field("Hi-layer response", Detector.toHex(it), "ISO-DEP") }
        return ReadResult.Unsupported(Detector.techs(tag), Detector.toHex(tag.id), tech, reason)
    }
}
