package gr.nfcreader.app.nfc

import android.nfc.tech.IsoDep
import com.github.devnied.emvnfccard.exception.CommunicationException
import com.github.devnied.emvnfccard.parser.EmvTemplate
import com.github.devnied.emvnfccard.parser.IProvider
import java.io.IOException
import java.text.SimpleDateFormat
import java.util.Locale

/**
 * Ανάγνωση κάρτας πληρωμών (EMV contactless) – μόνο τα δημόσια στοιχεία που δίνει η ίδια η κάρτα
 * σε κάθε τερματικό. Ο αριθμός κάρτας εμφανίζεται ΚΑΛΥΜΜΕΝΟΣ (πρώτα 6 και τελευταία 4 ψηφία),
 * όπως στις αποδείξεις. CVV και PIN δεν υπάρχουν στο chip και δεν διαβάζονται.
 */
object EmvReader {
    private class Provider(private val iso: IsoDep) : IProvider {
        override fun transceive(pCommand: ByteArray): ByteArray = try {
            iso.transceive(pCommand)
        } catch (e: IOException) {
            throw CommunicationException(e.message)
        }

        override fun getAt(): ByteArray = iso.historicalBytes ?: iso.hiLayerResponse ?: ByteArray(0)
    }

    fun read(iso: IsoDep): ReadResult.PaymentCard {
        iso.timeout = 5_000
        val config = EmvTemplate.Config()
            .setContactLess(true)
            .setReadAllAids(true)
            .setReadTransactions(true)
            .setRemoveDefaultParsers(false)
            .setReadAt(true)
        val parser = EmvTemplate.Builder().setProvider(Provider(iso)).setConfig(config).build()
        val card = parser.readEmvCard() ?: throw IOException("Η κάρτα δεν απάντησε")

        val pan = card.cardNumber?.filter { it.isDigit() }.orEmpty()
        val masked = when {
            pan.length >= 12 -> pan.take(6).chunked(4).joinToString(" ") + "•• •••• " + pan.takeLast(4)
            pan.isNotEmpty() -> "•••• " + pan.takeLast(4)
            else -> "Δεν δόθηκε από την κάρτα"
        }
        val holder = listOfNotNull(card.holderFirstname, card.holderLastname)
            .map { it.trim() }.filter { it.isNotEmpty() }.joinToString(" ").ifEmpty { null }
        val fmt = SimpleDateFormat("dd/MM/yyyy", Locale.ROOT)
        val apps = card.applications.orEmpty().map { a ->
            val aid = a.aid?.joinToString("") { "%02X".format(it) }.orEmpty()
            listOfNotNull(a.applicationLabel?.trim()?.ifEmpty { null }, aid.ifEmpty { null }).joinToString(" · ")
        }.filter { it.isNotBlank() }
        val tx = card.applications.orEmpty().flatMap { it.listTransactions.orEmpty() }.take(20).map { t ->
            val date = t.date?.let { fmt.format(it) } ?: "—"
            val amount = t.amount?.let { "%.2f".format(Locale.ROOT, it) } ?: "—"
            val cur = t.currency?.toString()?.takeIf { it != "null" } ?: ""
            "$date   $amount $cur".trim()
        }
        val pinTries = card.applications.orEmpty().map { it.leftPinTry }.firstOrNull { it > 0 }
        val notes = mutableListOf<String>()
        if (holder == null) notes += "Οι περισσότερες contactless κάρτες δεν αποθηκεύουν το όνομα του κατόχου στο chip."
        notes += "CVV και PIN δεν υπάρχουν στο chip· ο πλήρης αριθμός δεν εμφανίζεται για λόγους ασφαλείας."
        card.state?.let { if (it.name == "LOCKED") notes += "Η κάρτα αναφέρει ότι είναι κλειδωμένη." }

        return ReadResult.PaymentCard(
            scheme = card.type?.getName() ?: "Κάρτα πληρωμών (EMV)",
            maskedPan = masked,
            expiry = card.expireDate?.let { SimpleDateFormat("MM/yyyy", Locale.ROOT).format(it) },
            holder = holder,
            applications = apps,
            transactions = tx,
            pinTriesLeft = pinTries,
            notes = notes,
        )
    }
}
