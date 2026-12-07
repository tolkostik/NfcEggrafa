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
        /** Όλες οι απαντήσεις της κάρτας (για την ενότητα «Όλα τα δεδομένα»). */
        val responses = ArrayList<ByteArray>()

        override fun transceive(pCommand: ByteArray): ByteArray = try {
            iso.transceive(pCommand).also { if (it.size > 2) responses += it.copyOf(it.size - 2) }
        } catch (e: IOException) {
            throw CommunicationException(e.message)
        }

        override fun getAt(): ByteArray = iso.historicalBytes ?: iso.hiLayerResponse ?: ByteArray(0)
    }

    private fun config(full: Boolean) = EmvTemplate.Config()
        .setContactLess(true)
        .setReadAllAids(full)
        .setReadTransactions(full)
        .setRemoveDefaultParsers(false)
        .setReadAt(!full)

    /**
     * Ανάγνωση σε δύο φάσεις, ώστε μια σύντομη επαφή να αρκεί:
     *  1. Γρήγορη: μόνο η κύρια εφαρμογή (αριθμός, λήξη) – λίγες εντολές, λιγότερο από 1 δευτ.
     *  2. Πλήρης: όλες οι εφαρμογές και το ιστορικό συναλλαγών. Αν χαθεί η επαφή εδώ, κρατάμε τα στοιχεία της φάσης 1.
     * Αν χαθεί η επαφή ακόμα και στη φάση 1, εμφανίζονται όσα πρόλαβαν να διαβαστούν.
     */
    fun read(iso: IsoDep, onPhase: (String, Float) -> Unit = { _, _ -> }): ReadResult.PaymentCard {
        iso.timeout = 10_000
        val provider = Provider(iso)
        val quick = try {
            EmvTemplate.Builder().setProvider(provider).setConfig(config(false)).build().readEmvCard()
        } catch (e: Exception) {
            return partialFromTlv(provider.responses, iso) ?: throw e
        }
        if (quick == null || (quick.cardNumber == null && provider.responses.isEmpty())) {
            return partialFromTlv(provider.responses, iso) ?: throw IOException("Η κάρτα δεν απάντησε")
        }
        onPhase("Ανάγνωση συναλλαγών και λοιπών εφαρμογών…", 0.6f)
        var lostLate = false
        val card = try {
            EmvTemplate.Builder().setProvider(provider).setConfig(config(true)).build().readEmvCard()
                ?.takeIf { it.cardNumber != null } ?: quick
        } catch (e: Exception) {
            lostLate = true
            quick
        }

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
        if (lostLate) notes += "Η επαφή με την κάρτα χάθηκε πριν διαβαστούν οι συναλλαγές και οι υπόλοιπες εφαρμογές. Τα βασικά στοιχεία είναι πλήρη. Για τα υπόλοιπα, ακουμπήστε ξανά και κρατήστε την κάρτα ακίνητη 2–3 δευτερόλεπτα."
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
            sections = sections(provider.responses, iso),
        )
    }

    /** Όταν χαθεί η επαφή νωρίς: βασικά στοιχεία απευθείας από τις απαντήσεις που πρόλαβαν να έρθουν. */
    private fun partialFromTlv(responses: List<ByteArray>, iso: IsoDep): ReadResult.PaymentCard? {
        val tags = LinkedHashMap<Int, ByteArray>()
        responses.forEach { r -> Tlv.flatten(Tlv.parse(r)).filter { !it.constructed }.forEach { n -> tags.putIfAbsent(n.tag, n.value) } }
        val panHex = tags[0x5A]?.let { Tlv.hex(it, "") }
            ?: tags[0x57]?.let { Tlv.hex(it, "").substringBefore('D') }
            ?: return null
        val pan = panHex.trimEnd('F').filter { it.isDigit() }
        if (pan.length < 12) return null
        val expiry = tags[0x5F24]?.let { Tlv.hex(it, "") }?.takeIf { it.length == 6 }?.let { "${it.substring(2, 4)}/20${it.substring(0, 2)}" }
            ?: tags[0x57]?.let { Tlv.hex(it, "").substringAfter('D', "") }?.takeIf { it.length >= 4 }?.let { "${it.substring(2, 4)}/20${it.substring(0, 2)}" }
        val label = (tags[0x9F12] ?: tags[0x50])?.let { Tlv.printable(it) }
        return ReadResult.PaymentCard(
            scheme = label ?: schemeFromPan(pan),
            maskedPan = pan.take(6).chunked(4).joinToString(" ") + "•• •••• " + pan.takeLast(4),
            expiry = expiry,
            holder = tags[0x5F20]?.let { Tlv.printable(it) }?.replace('/', ' ')?.trim()?.ifEmpty { null },
            applications = listOfNotNull(tags[0x4F]?.let { (label?.let { l -> "$l · " } ?: "") + Tlv.hex(it, "") }),
            transactions = emptyList(),
            pinTriesLeft = null,
            notes = listOf(
                "Η επαφή με την κάρτα χάθηκε νωρίς· εμφανίζονται όσα πρόλαβαν να διαβαστούν. Ακουμπήστε ξανά και κρατήστε την ακίνητη για πλήρη στοιχεία.",
                "CVV και PIN δεν υπάρχουν στο chip· ο πλήρης αριθμός δεν εμφανίζεται για λόγους ασφαλείας.",
            ),
            sections = sections(responses, iso),
        )
    }

    private fun schemeFromPan(pan: String): String = when {
        pan.startsWith("4") -> "Visa"
        (pan.take(2).toIntOrNull() ?: 0) in 51..55 || (pan.take(4).toIntOrNull() ?: 0) in 2221..2720 -> "Mastercard"
        pan.startsWith("34") || pan.startsWith("37") -> "American Express"
        pan.startsWith("50") || (pan.take(2).toIntOrNull() ?: 0) in 56..69 -> "Maestro"
        else -> "Κάρτα πληρωμών (EMV)"
    }

    /** Ετικέτες που περιέχουν τον πλήρη αριθμό κάρτας ή δεδομένα μαγνητικής ταινίας: ΔΕΝ εμφανίζονται. */
    private val HIDDEN = setOf(0x5A, 0x57, 0x56, 0x9F6B, 0x9F1F, 0x9F20, 0x9F4B, 0x9F26, 0x9F10, 0x9F69, 0x9F4C)

    private val NAMES = mapOf(
        0x4F to "AID εφαρμογής", 0x50 to "Όνομα εφαρμογής", 0x87 to "Προτεραιότητα εφαρμογής",
        0x9F12 to "Προτιμώμενο όνομα εφαρμογής", 0x9F11 to "Πίνακας χαρακτήρων εκδότη", 0x5F2D to "Γλώσσες κάρτας",
        0x5F20 to "Όνομα κατόχου", 0x9F0B to "Εκτεταμένο όνομα κατόχου", 0x5F24 to "Ημερομηνία λήξης (YYMMDD)",
        0x5F25 to "Ημερομηνία έναρξης ισχύος (YYMMDD)", 0x5F28 to "Χώρα εκδότη", 0x9F57 to "Χώρα εκδότη (εναλλ.)",
        0x5F30 to "Service code", 0x5F34 to "Αύξων αριθμός κάρτας (PAN sequence)", 0x42 to "Αναγνωριστικό εκδότη (IIN/BIN)",
        0x5F50 to "Διεύθυνση web εκδότη", 0x5F53 to "IBAN", 0x5F54 to "BIC", 0x5F55 to "Χώρα εκδότη (alpha-2)",
        0x5F56 to "Χώρα εκδότη (alpha-3)", 0x9F08 to "Έκδοση εφαρμογής κάρτας", 0x9F09 to "Έκδοση εφαρμογής τερματικού",
        0x82 to "Δυνατότητες εφαρμογής (AIP)", 0x94 to "Αρχεία εφαρμογής (AFL)", 0x9F07 to "Έλεγχος χρήσης (AUC)",
        0x8E to "Μέθοδοι επαλήθευσης κατόχου (CVM)", 0x8C to "CDOL1", 0x8D to "CDOL2", 0x9F38 to "PDOL",
        0x9F36 to "Μετρητής συναλλαγών (ATC)", 0x9F13 to "Τελευταίος ATC online", 0x9F17 to "Υπόλοιπες προσπάθειες PIN",
        0x9F42 to "Νόμισμα λογαριασμού", 0x9F44 to "Δεκαδικά νομίσματος", 0x9F4D to "Αρχείο συναλλαγών (SFI/πλήθος)",
        0x9F4F to "Μορφή αρχείου συναλλαγών", 0x8F to "Δείκτης δημόσιου κλειδιού CA", 0x90 to "Πιστοποιητικό εκδότη",
        0x92 to "Υπόλοιπο κλειδιού εκδότη", 0x9F32 to "Εκθέτης κλειδιού εκδότη", 0x9F46 to "Πιστοποιητικό κλειδιού κάρτας",
        0x9F47 to "Εκθέτης κλειδιού κάρτας", 0x9F48 to "Υπόλοιπο κλειδιού κάρτας", 0x93 to "Υπογεγραμμένα στατικά δεδομένα",
        0x9F4A to "Λίστα ετικετών SDA", 0x9F6E to "Contactless χαρακτηριστικά", 0x9F66 to "TTQ", 0x9F6C to "Ποιότητα συναλλαγής κάρτας (CTQ)",
        0x9F5D to "Διαθέσιμο υπόλοιπο offline", 0x9F51 to "Νόμισμα εφαρμογής", 0x9F0D to "IAC – προεπιλογή", 0x9F0E to "IAC – άρνηση",
        0x9F0F to "IAC – online", 0x9F14 to "Κάτω όριο offline", 0x9F23 to "Άνω όριο offline", 0x9F27 to "Κρυπτογραφικός τύπος",
        0x9F7C to "Δεδομένα εκδότη (customer exclusive)", 0xBF0C to "Πρόσθετα δεδομένα εκδότη (FCI)", 0x84 to "Όνομα DF",
        0x9F0A to "Προσδιοριστικά εφαρμογής", 0x9F6D to "Έκδοση Mag-stripe", 0x9F67 to "NATC",
        0x9F5B to "Αποτελέσματα script", 0x9F54 to "Όριο συσσωρευτικού ποσού", 0x5F2A to "Νόμισμα συναλλαγής",
    )

    private fun sections(responses: List<ByteArray>, iso: IsoDep): List<Section> {
        val seen = LinkedHashMap<Int, ByteArray>()
        responses.forEach { r -> Tlv.flatten(Tlv.parse(r)).filter { !it.constructed }.forEach { n -> seen.putIfAbsent(n.tag, n.value) } }
        val all = mutableListOf<Field>()
        var hidden = 0
        for ((tag, v) in seen) {
            if (tag in HIDDEN) { hidden++; continue }
            val name = NAMES[tag] ?: "Ετικέτα " + "%X".format(tag)
            all += Field(name, describe(tag, v), "EMV " + "%X".format(tag))
        }
        val tech = mutableListOf<Field>()
        tech += Field("Historical bytes / ATS", Tlv.hex(iso.historicalBytes ?: iso.hiLayerResponse), "ISO-DEP")
        tech += Field("UID", Tlv.hex(iso.tag.id, ":") + " (συνήθως τυχαίο σε κάθε ανάγνωση)", "NFC")
        tech += Field("Τεχνολογίες", Detector.techs(iso.tag).joinToString(", "), "NFC")
        tech += Field("Απαντήσεις κάρτας που αναλύθηκαν", responses.size.toString(), "EMV")
        return listOf(
            Section("Όλα τα δεδομένα της κάρτας (EMV)", all,
                "Δεν εμφανίζονται $hidden πεδία που περιέχουν τον πλήρη αριθμό κάρτας, δεδομένα μαγνητικής ταινίας ή κρυπτογράμματα."),
            Section("Τεχνικά στοιχεία", tech),
        )
    }

    private fun describe(tag: Int, v: ByteArray): String {
        val h = Tlv.hex(v, "")
        return when (tag) {
            0x5F28, 0x9F57 -> h.trimStart('0').let { code -> numericCountry(code) ?: code }
            0x9F42, 0x5F2A, 0x9F51 -> h.trimStart('0').let { code -> currencyName(code) ?: code }
            0x5F24, 0x5F25 -> if (h.length == 6) "${h.substring(4, 6)}/${h.substring(2, 4)}/20${h.substring(0, 2)}" else h
            0x9F36, 0x9F13 -> runCatching { h.toInt(16).toString() }.getOrDefault(h)
            0x9F17 -> runCatching { h.toInt(16).toString() }.getOrDefault(h)
            0x5F53 -> Tlv.printable(v)?.let { if (it.length > 8) it.take(4) + " •••• " + it.takeLast(4) else it } ?: h
            0x87 -> runCatching { (h.toInt(16) and 0x0F).toString() }.getOrDefault(h)
            else -> {
                val txt = if (tag in TEXT_TAGS) Tlv.printable(v) else null
                txt ?: (Tlv.hex(v.copyOf(minOf(v.size, 48))) + if (v.size > 48) " … (${v.size} bytes)" else "")
            }
        }
    }

    private val TEXT_TAGS = setOf(0x50, 0x9F12, 0x5F2D, 0x5F20, 0x9F0B, 0x5F50, 0x5F54, 0x5F55, 0x5F56, 0x84)

    private fun currencyName(numeric: String): String? {
        val n = numeric.toIntOrNull() ?: return null
        val c = java.util.Currency.getAvailableCurrencies().firstOrNull { it.numericCode == n } ?: return null
        return "${c.currencyCode} – ${c.getDisplayName(Locale("el"))}"
    }

    private fun numericCountry(numeric: String): String? {
        val map = mapOf(
            300 to "GRC", 196 to "CYP", 276 to "DEU", 250 to "FRA", 380 to "ITA", 724 to "ESP", 826 to "GBR", 840 to "USA",
            528 to "NLD", 56 to "BEL", 40 to "AUT", 642 to "ROU", 100 to "BGR", 8 to "ALB", 792 to "TUR", 620 to "PRT",
            372 to "IRL", 752 to "SWE", 208 to "DNK", 246 to "FIN", 578 to "NOR", 616 to "POL", 203 to "CZE", 348 to "HUN",
            756 to "CHE", 442 to "LUX", 470 to "MLT", 191 to "HRV", 705 to "SVN", 703 to "SVK", 233 to "EST", 428 to "LVA",
            440 to "LTU", 688 to "SRB", 807 to "MKD", 643 to "RUS", 804 to "UKR", 124 to "CAN", 36 to "AUS", 784 to "ARE",
        )
        val a3 = map[numeric.toIntOrNull() ?: return null] ?: return null
        return (Countries.nameGr(a3) ?: a3) + " ($numeric)"
    }
}
