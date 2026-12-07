package gr.nfcreader.app

import android.content.Intent
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.os.Bundle
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.runtime.mutableStateOf
import androidx.core.content.IntentCompat
import gr.nfcreader.app.ui.AppUi
import gr.nfcreader.app.ui.ReaderViewModel

class MainActivity : ComponentActivity() {
    private val vm: ReaderViewModel by viewModels()
    private var nfc: NfcAdapter? = null
    private val nfcState = mutableStateOf(NfcStatus.UNKNOWN)

    enum class NfcStatus { UNKNOWN, MISSING, OFF, ON }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        nfc = NfcAdapter.getDefaultAdapter(this)
        setContent {
            AppUi(vm, nfcState.value, onOpenNfcSettings = {
                runCatching { startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }
                    .onFailure { startActivity(Intent(Settings.ACTION_WIRELESS_SETTINGS)) }
            })
        }
        handleIntent(intent)
    }

    override fun onResume() {
        super.onResume()
        val a = nfc
        nfcState.value = when {
            a == null -> NfcStatus.MISSING
            !a.isEnabled -> NfcStatus.OFF
            else -> NfcStatus.ON
        }
        // Ο έλεγχος παρουσίας κάθε 5 δευτ. (αντί για 1): σε ορισμένα κινητά διέκοπτε την επικοινωνία με κάρτες.
        // Reader mode: η εφαρμογή «ακούει» έγγραφα/κάρτες όσο είναι ανοιχτή, χωρίς άλλες εφαρμογές να παρεμβαίνουν
        if (a != null && a.isEnabled) {
            val extras = Bundle().apply { putInt(NfcAdapter.EXTRA_READER_PRESENCE_CHECK_DELAY, 10000) }
            a.enableReaderMode(
                this,
                { tag: Tag -> vm.onTag(tag, blocking = true) },
                NfcAdapter.FLAG_READER_NFC_A or NfcAdapter.FLAG_READER_NFC_B or NfcAdapter.FLAG_READER_NFC_F or
                    NfcAdapter.FLAG_READER_NFC_V or NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                extras,
            )
        }
    }

    override fun onPause() {
        super.onPause()
        runCatching { nfc?.disableReaderMode(this) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handleIntent(intent)
    }

    /** Άνοιγμα της εφαρμογής από το σύστημα όταν ακούμπησε έγγραφο (TECH_DISCOVERED). */
    private fun handleIntent(intent: Intent?) {
        if (intent?.action != NfcAdapter.ACTION_TECH_DISCOVERED) return
        val tag = IntentCompat.getParcelableExtra(intent, NfcAdapter.EXTRA_TAG, Tag::class.java)
        if (tag != null) vm.onTag(tag)
    }
}
