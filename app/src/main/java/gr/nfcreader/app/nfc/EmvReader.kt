package gr.nfcreader.app.nfc

import android.nfc.tech.IsoDep
import java.io.IOException
import java.security.SecureRandom
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Κάρτες πληρωμών EMV (Visa, Mastercard, Maestro, Amex κ.ά.) – δική μας υλοποίηση, εντολή-εντολή:
 * SELECT PPSE → SELECT AID → GET PROCESSING OPTIONS → READ RECORD (AFL) → GET DATA → ιστορικό συναλλαγών.
 * Κάθε εντολή καταγράφεται (όνομα, απάντηση, χρόνος – ΟΧΙ δεδομένα), ώστε αν μια κάρτα σταματήσει να απαντά
 * να φαίνεται ακριβώς σε ποια εντολή. Αν χαθεί η επαφή αφού έχει διαβαστεί ο αριθμός, εμφανίζονται όσα διαβάστηκαν.
 */
object EmvReader {
    /** Καταγραφή εντολών της τελευταίας ανάγνωσης (για τα διαγνωστικά). */
    @Volatile var lastLog: List<String> = emptyList()

    private class Session(val iso: IsoDep) {
        val log = ArrayList<String>()
        val responses = ArrayList<ByteArray>()
        val named = ArrayList<Pair<String, ByteArray>>()
        val tags = LinkedHashMap<Int, ByteArray>()

        fun tx(name: String, apdu: ByteArray): ByteArray {
            val t0 = System.currentTimeMillis()
            try {
                val r = iso.transceive(apdu)
                val sw = if (r.size >= 2) "%02X%02X".format(r[r.size - 2], r[r.size - 1]) else "??"
                log += "$name → $sw (${r.size - 2} B, ${System.currentTimeMillis() - t0} ms)"
                lastLog = log.toList()
                if (r.size > 2) {
                    val body = r.copyOf(r.size - 2)
                    responses += body
                    named += name to body
                    Tlv.flatten(Tlv.parse(body)).filter { !it.constructed }.forEach { n -> tags.putIfAbsent(n.tag, n.value) }
                }
                // 61xx: η κάρτα έχει κι άλλα δεδομένα → GET RESPONSE
                if (r.size == 2 && r[0] == 0x61.toByte()) return tx("GET RESPONSE", byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, r[1]))
                // 6Cxx: λάθος Le → επανάληψη με το σωστό
                if (r.size == 2 && r[0] == 0x6C.toByte()) return tx("$name (Le)", apdu.copyOf(apdu.size - 1) + r[1])
                return r
            } catch (e: IOException) {
                log += "$name → ΧΩΡΙΣ ΑΠΑΝΤΗΣΗ μετά από ${System.currentTimeMillis() - t0} ms (${e.javaClass.simpleName})"
                lastLog = log.toList()
                throw e
            }
        }
    }

    private fun ok(r: ByteArray) = r.size >= 2 && r[r.size - 2] == 0x90.toByte() && r[r.size - 1] == 0x00.toByte()
    private fun body(r: ByteArray) = r.copyOf(r.size - 2)
    private fun select(aid: ByteArray) = byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid + byteArrayOf(0x00)

    private val KNOWN_AIDS = listOf(
        "A0000000031010" to "Visa", "A0000000032010" to "Visa Electron", "A0000000033010" to "Visa Interlink", "A0000000038010" to "Visa Plus",
        "A0000000041010" to "Mastercard", "A0000000043060" to "Maestro", "A0000000042203" to "Mastercard (US Debit)",
        "A00000002501" to "American Express", "A0000001523010" to "Discover/Diners", "A0000000651010" to "JCB",
        "A000000333010101" to "UnionPay", "A000000333010102" to "UnionPay", "A0000000291010" to "Link (UK)",
        "A0000006581010" to "MIR", "A0000002771010" to "Interac", "A0000005241010" to "RuPay", "D27600002547410100" to "girocard",
    )

    private data class App(val aid: ByteArray, val label: String?, val priority: Int)

    fun read(iso: IsoDep, onPhase: (String, Float) -> Unit = { _, _ -> }): ReadResult.PaymentCard {
        // Μικρότερο όριο αναμονής ανά εντολή: αν η κάρτα δεν απαντά σε 4 δευτ., δεν θα απαντήσει.
        iso.timeout = 4_000
        val s = Session(iso)
        lastLog = emptyList()
        val notes = mutableListOf<String>()
        val apps = mutableListOf<String>()
        var lostLate = false

        // ---------------------------------------------------------------- 1. Εφαρμογές (PPSE)
        val candidates = mutableListOf<App>()
        val ppse = s.tx("SELECT PPSE", select("2PAY.SYS.DDF01".toByteArray(Charsets.US_ASCII)))
        if (ok(ppse)) {
            Tlv.flatten(Tlv.parse(body(ppse))).filter { it.tag == 0x61 }.forEach { e ->
                val aid = e.children.firstOrNull { it.tag == 0x4F }?.value ?: return@forEach
                val label = e.children.firstOrNull { it.tag == 0x50 }?.value?.let { Tlv.printable(it) }
                val prio = e.children.firstOrNull { it.tag == 0x87 }?.value?.firstOrNull()?.toInt()?.and(0x0F) ?: 15
                candidates += App(aid, label, prio)
            }
        }
        if (candidates.isEmpty()) {
            // Χωρίς PPSE: δοκιμή γνωστών AID
            for ((aid, name) in KNOWN_AIDS) {
                val r = s.tx("SELECT $name", select(Detector.hex(aid)))
                if (ok(r)) { candidates += App(Detector.hex(aid), name, 1); break }
            }
        }
        if (candidates.isEmpty()) throw IOException("Η κάρτα δεν δήλωσε καμία εφαρμογή πληρωμών")
        candidates.sortBy { it.priority }

        // ---------------------------------------------------------------- 2. Κύρια εφαρμογή: SELECT → GPO → εγγραφές
        val main = candidates.first()
        var pinTries: Int? = null
        val transactions = mutableListOf<String>()
        try {
            onPhase("Επιλογή εφαρμογής ${main.label ?: ""}…", 0.35f)
            readApplication(s, main, first = true, onPhase)
            apps += listOfNotNull(main.label, Tlv.hex(main.aid, "")).joinToString(" · ")
        } catch (e: IOException) {
            if (!hasPan(s)) throw e
            lostLate = true
        }

        // ---------------------------------------------------------------- 3. Πρόσθετα (μετρητές, συναλλαγές, άλλες εφαρμογές)
        if (!lostLate) {
            try {
                onPhase("Μετρητές και ιστορικό συναλλαγών…", 0.7f)
                pinTries = getData(s, 0x9F17)?.let { b -> b.firstOrNull()?.toInt()?.and(0xFF) }
                for (t in listOf(0x9F36, 0x9F13, 0x9F4F, 0x9F5D, 0x9F50, 0x9F51, 0x9F52, 0x9F53, 0x9F54, 0x9F58, 0x9F59, 0x9F5C)) getData(s, t)
                transactions += readLog(s)
                // Άλλες εφαρμογές της κάρτας (μόνο επιλογή, για να φανούν)
                for (a in candidates.drop(1).take(4)) {
                    val r = s.tx("SELECT ${a.label ?: "AID"}", select(a.aid))
                    if (ok(r)) apps += listOfNotNull(a.label, Tlv.hex(a.aid, "")).joinToString(" · ")
                }
            } catch (e: IOException) {
                lostLate = true
            }
        }
        val cplc = if (!lostLate) runCatching { CardExtras.cplc(iso) }.getOrNull() else null

        // ---------------------------------------------------------------- αποτέλεσμα
        val pan = panOf(s) ?: throw IOException("Η κάρτα δεν έδωσε αριθμό (PAN). " + (s.log.lastOrNull() ?: ""))
        val expiry = s.tags[0x5F24]?.let { Tlv.hex(it, "") }?.takeIf { it.length == 6 }?.let { "${it.substring(2, 4)}/20${it.substring(0, 2)}" }
            ?: s.tags[0x57]?.let { Tlv.hex(it, "").substringAfter('D', "") }?.takeIf { it.length >= 4 }?.let { "${it.substring(2, 4)}/20${it.substring(0, 2)}" }
        val holder = (s.tags[0x5F20] ?: s.tags[0x9F0B])?.let { Tlv.printable(it) }?.replace('/', ' ')?.trim()?.ifEmpty { null }
        val label = (s.tags[0x9F12] ?: s.tags[0x50])?.let { Tlv.printable(it) } ?: main.label
        if (lostLate) notes += "Η επαφή χάθηκε πριν ολοκληρωθούν οι πρόσθετες πληροφορίες. Τα βασικά στοιχεία είναι πλήρη· για τα υπόλοιπα ακουμπήστε ξανά και κρατήστε την κάρτα ακίνητη 2–3 δευτερόλεπτα."
        if (holder == null) notes += "Πολλές τράπεζες δεν γράφουν πλέον το όνομα του κατόχου στο chip (για ασφάλεια)."
        notes += "Το CVV και το PIN δεν υπάρχουν στο chip (το CVV είναι μόνο τυπωμένο στην κάρτα). Ο πλήρης αριθμός εμφανίζεται μόνο με το κουμπί «Εμφάνιση πλήρους αριθμού» και δεν μπαίνει σε PDF ή αντιγραφή."
        if (pinTries == 0) notes += "Το PIN είναι κλειδωμένο (0 προσπάθειες) – επικοινωνήστε με την τράπεζα."
        return ReadResult.PaymentCard(
            scheme = label ?: schemeFromPan(pan),
            maskedPan = pan.take(6).chunked(4).joinToString(" ") + "•• •••• " + pan.takeLast(4),
            expiry = expiry,
            holder = holder,
            applications = apps.ifEmpty { listOf(Tlv.hex(main.aid, "")) },
            transactions = transactions,
            pinTriesLeft = pinTries,
            notes = notes,
            fullPan = pan.chunked(4).joinToString(" "),
            sections = listOfNotNull(serviceCodeSection(s)) + sections(s.responses, iso) + listOfNotNull(cplc) +
                Section("Όλες οι απαντήσεις της κάρτας (αναλυτικά)", s.named.map { (n, b) ->
                    Field(n, if (TagNames.isTlv(b)) TagNames.tree(b, EMV_TEMPLATES + NAMES, HIDDEN) else Tlv.hex(b.copyOf(minOf(b.size, 64))), "APDU")
                }, "Κάθε απάντηση αναλυμένη σε πεδία. Κρυφά μένουν μόνο ο αριθμός (δείτε το κουμπί «Εμφάνιση») και τα δεδομένα ταινίας/κρυπτογράμματα.") +
                Section("Καταγραφή επικοινωνίας με την κάρτα", s.log.mapIndexed { i, l -> Field("Εντολή ${i + 1}", l, "APDU") },
                    "Μόνο ονόματα εντολών, κωδικοί απάντησης και χρόνοι – όχι δεδομένα."),
        )
    }

    private val EMV_TEMPLATES = mapOf(
        0x6F to "FCI (περιγραφή εφαρμογής)", 0xA5 to "FCI – ιδιοκτησιακά", 0xBF0C to "FCI – δεδομένα εκδότη", 0x61 to "Εφαρμογή",
        0x70 to "Εγγραφή (record)", 0x77 to "Απάντηση GPO", 0x80 to "Απάντηση GPO (μορφή 1)", 0x5A to "Αριθμός κάρτας (PAN)", 0x57 to "Δεδομένα ταινίας 2",
        0x9F26 to "Κρυπτόγραμμα εφαρμογής", 0x9F10 to "Δεδομένα εκδότη (IAD)", 0x9F4B to "Υπογεγραμμένα δυναμικά δεδομένα",
    )

    /** Service code (3 ψηφία): από την ετικέτα 5F30 ή από τα δεδομένα ταινίας μετά τη λήξη. */
    private fun serviceCodeSection(s: Session): Section? {
        val code = s.tags[0x5F30]?.let { Tlv.hex(it, "").takeLast(3) }
            ?: s.tags[0x57]?.let { Tlv.hex(it, "").substringAfter('D', "") }?.takeIf { it.length >= 7 }?.substring(4, 7)
            ?: return null
        if (code.length != 3 || !code.all { it.isDigit() }) return null
        val d1 = when (code[0]) {
            '1' -> "Διεθνής χρήση"
            '2' -> "Διεθνής χρήση, με chip (το chip προτιμάται από την ταινία)"
            '5' -> "Μόνο εγχώρια χρήση (εκτός ειδικών συμφωνιών)"
            '6' -> "Μόνο εγχώρια χρήση, με chip"
            '7' -> "Ιδιωτική κάρτα (π.χ. καταστήματος), χωρίς διεθνή χρήση"
            '9' -> "Δοκιμαστική κάρτα"
            else -> "Κωδικός ${code[0]}"
        }
        val d2 = when (code[1]) {
            '0' -> "Κανονική έγκριση συναλλαγών"
            '2' -> "Έγκριση πάντα online από την τράπεζα"
            '4' -> "Έγκριση online από την τράπεζα (εκτός ειδικών συμφωνιών)"
            else -> "Κωδικός ${code[1]}"
        }
        val d3 = when (code[2]) {
            '0' -> "Χωρίς περιορισμούς – απαιτείται PIN"
            '1' -> "Χωρίς περιορισμούς"
            '2' -> "Μόνο αγορές (όχι ανάληψη μετρητών)"
            '3' -> "Μόνο ATM – απαιτείται PIN"
            '4' -> "Μόνο ανάληψη μετρητών"
            '5' -> "Μόνο αγορές – απαιτείται PIN"
            '6' -> "Χωρίς περιορισμούς – PIN όπου υπάρχει πληκτρολόγιο"
            '7' -> "Μόνο αγορές – PIN όπου υπάρχει πληκτρολόγιο"
            else -> "Κωδικός ${code[2]}"
        }
        return Section("Κανόνες χρήσης κάρτας (service code $code)", listOf(
            Field("1ο ψηφίο (${code[0]}) – περιοχή χρήσης", d1, "Service code"),
            Field("2ο ψηφίο (${code[1]}) – έγκριση", d2, "Service code"),
            Field("3ο ψηφίο (${code[2]}) – επιτρεπόμενες χρήσεις / PIN", d3, "Service code"),
        ), "Ο κωδικός ορίζει πού και πώς επιτρέπεται να χρησιμοποιηθεί η κάρτα. Δεν είναι μυστικός και δεν επιτρέπει χρήση της κάρτας.")
    }

    private fun hasPan(s: Session) = panOf(s) != null
    private fun panOf(s: Session): String? {
        val raw = s.tags[0x5A]?.let { Tlv.hex(it, "") } ?: s.tags[0x57]?.let { Tlv.hex(it, "").substringBefore('D') } ?: return null
        return raw.trimEnd('F').filter { it.isDigit() }.takeIf { it.length >= 12 }
    }

    private fun readApplication(s: Session, app: App, first: Boolean, onPhase: (String, Float) -> Unit) {
        val sel = s.tx("SELECT ${app.label ?: "AID"}", select(app.aid))
        if (!ok(sel)) throw IOException("Η εφαρμογή ${app.label ?: ""} απέρριψε την επιλογή")
        val fci = Tlv.flatten(Tlv.parse(body(sel)))
        val pdol = fci.firstOrNull { it.tag == 0x9F38 }?.value

        onPhase("Ανάγνωση στοιχείων κάρτας…", 0.5f)
        val pdolData = if (pdol != null) buildDol(pdol) else ByteArray(0)
        val gpoCmd = byteArrayOf(0x80.toByte(), 0xA8.toByte(), 0x00, 0x00, (pdolData.size + 2).toByte(), 0x83.toByte(), pdolData.size.toByte()) + pdolData + byteArrayOf(0x00)
        val gpo = s.tx("GET PROCESSING OPTIONS", gpoCmd)
        var afl: ByteArray? = null
        if (ok(gpo)) {
            val b = body(gpo)
            val top = Tlv.parse(b).firstOrNull()
            afl = when (top?.tag) {
                0x80 -> if (top.value.size > 2) top.value.copyOfRange(2, top.value.size) else null // μορφή 1: AIP(2) + AFL
                0x77 -> top.children.firstOrNull { it.tag == 0x94 }?.value
                else -> null
            }
        }
        if (afl != null && afl.size >= 4) {
            for (i in 0 until afl.size / 4) {
                val sfi = (afl[i * 4].toInt() and 0xFF) shr 3
                val firstRec = afl[i * 4 + 1].toInt() and 0xFF
                val lastRec = afl[i * 4 + 2].toInt() and 0xFF
                for (rec in firstRec..lastRec) {
                    s.tx("READ RECORD SFI $sfi/$rec", byteArrayOf(0x00, 0xB2.toByte(), rec.toByte(), ((sfi shl 3) or 4).toByte(), 0x00))
                }
            }
        }
        if (!hasPan(s)) {
            // Χωρίς AFL (ή απέρριψε το GPO): δοκιμή συνηθισμένων εγγραφών
            loop@ for (sfi in 1..4) for (rec in 1..4) {
                val r = s.tx("READ RECORD SFI $sfi/$rec", byteArrayOf(0x00, 0xB2.toByte(), rec.toByte(), ((sfi shl 3) or 4).toByte(), 0x00))
                if (hasPan(s)) break@loop
                if (!ok(r) && rec == 1) break
            }
        }
    }

    /** Δεδομένα τερματικού για το PDOL/DOL (ουδέτερες, συνηθισμένες τιμές – ποσό 0). */
    private fun buildDol(dol: ByteArray): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        var i = 0
        val today = SimpleDateFormat("yyMMdd", Locale.ROOT).format(Date())
        while (i < dol.size) {
            var tag = dol[i++].toInt() and 0xFF
            if ((tag and 0x1F) == 0x1F && i < dol.size) tag = (tag shl 8) or (dol[i++].toInt() and 0xFF)
            if (i >= dol.size) break
            val len = dol[i++].toInt() and 0xFF
            val v: ByteArray = when (tag) {
                0x9F66 -> byteArrayOf(0x36, 0x00, 0x40, 0x00)                     // TTQ: qVSDC, EMV, online PIN, υπογραφή, CDCVM
                0x9F02, 0x9F03 -> ByteArray(6)                                     // ποσό 0
                0x9F1A -> byteArrayOf(0x03, 0x00)                                  // χώρα τερματικού: Ελλάδα (300)
                0x5F2A -> byteArrayOf(0x09, 0x78)                                  // νόμισμα: EUR (978)
                0x9A -> Detector.hex(today)                                        // σημερινή ημερομηνία
                0x9C -> byteArrayOf(0x00)                                          // αγορά
                0x9F37 -> ByteArray(4).also { SecureRandom().nextBytes(it) }       // τυχαίος αριθμός
                0x9F35 -> byteArrayOf(0x22)                                        // τερματικό εμπόρου
                0x9F33 -> byteArrayOf(0xE0.toByte(), 0xF0.toByte(), 0xC8.toByte())
                0x9F40 -> byteArrayOf(0x60, 0x00, 0xF0.toByte(), 0xA0.toByte(), 0x01)
                0x9F4E -> ByteArray(len) { 0x20 }
                else -> ByteArray(len)
            }
            out.write(fit(v, len))
        }
        return out.toByteArray()
    }

    private fun fit(v: ByteArray, len: Int): ByteArray = when {
        v.size == len -> v
        v.size > len -> v.copyOfRange(v.size - len, v.size)
        else -> ByteArray(len - v.size) + v
    }

    private fun getData(s: Session, tag: Int): ByteArray? {
        val r = s.tx("GET DATA %X".format(tag), byteArrayOf(0x80.toByte(), 0xCA.toByte(), (tag shr 8).toByte(), tag.toByte(), 0x00))
        if (!ok(r)) return null
        return Tlv.parse(body(r)).firstOrNull { it.tag == tag }?.value
    }

    /** Ιστορικό συναλλαγών (αν το επιτρέπει η κάρτα): 9F4D = (SFI, πλήθος), 9F4F = μορφή εγγραφής. */
    private fun readLog(s: Session): List<String> {
        val entry = s.tags[0x9F4D] ?: return emptyList()
        if (entry.size < 2) return emptyList()
        val sfi = entry[0].toInt() and 0xFF
        val count = minOf(entry[1].toInt() and 0xFF, 30)
        val format = s.tags[0x9F4F] ?: getData(s, 0x9F4F) ?: return emptyList()
        // Ανάλυση της μορφής (DOL: ετικέτα + μήκος)
        val fields = ArrayList<Pair<Int, Int>>()
        var i = 0
        while (i < format.size) {
            var tag = format[i++].toInt() and 0xFF
            if ((tag and 0x1F) == 0x1F && i < format.size) tag = (tag shl 8) or (format[i++].toInt() and 0xFF)
            if (i >= format.size) break
            fields += tag to (format[i++].toInt() and 0xFF)
        }
        val out = mutableListOf<String>()
        for (rec in 1..count) {
            val r = s.tx("READ LOG $rec", byteArrayOf(0x00, 0xB2.toByte(), rec.toByte(), ((sfi shl 3) or 4).toByte(), 0x00))
            if (!ok(r)) break
            val b = body(r)
            var o = 0
            val m = HashMap<Int, ByteArray>()
            for ((t, l) in fields) { if (o + l > b.size) break; m[t] = b.copyOfRange(o, o + l); o += l }
            val date = m[0x9A]?.let { Tlv.hex(it, "") }?.takeIf { it.length == 6 }?.let { "${it.substring(4)}/${it.substring(2, 4)}/20${it.substring(0, 2)}" } ?: "—"
            val time = m[0x9F21]?.let { Tlv.hex(it, "") }?.takeIf { it.length == 6 }?.let { " ${it.substring(0, 2)}:${it.substring(2, 4)}" } ?: ""
            val amount = m[0x9F02]?.let { Tlv.hex(it, "").toLongOrNull() }?.let { "%,.2f".format(it / 100.0) } ?: "?"
            val cur = m[0x5F2A]?.let { Tlv.hex(it, "").trimStart('0') }?.let { currencyName(it)?.substringBefore(" –") ?: it } ?: ""
            val merchant = m[0x9F4E]?.let { Tlv.printable(it) }?.let { " · $it" } ?: ""
            val country = m[0x9F1A]?.let { Tlv.hex(it, "").trimStart('0') }?.let { c -> numericCountry(c)?.substringBefore(" (")?.let { " · $it" } } ?: ""
            if (amount == "0.00" && date == "—") continue
            out += "$date$time · $amount $cur$merchant$country".trim()
        }
        return out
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
        0x9F5B to "Αποτελέσματα script", 0x9F50 to "Διαθέσιμο όριο offline", 0x9F52 to "Προεπιλεγμένη ενέργεια εφαρμογής (ADA)",
        0x9F53 to "Όριο διαδοχικών συναλλαγών (διεθνές)", 0x9F56 to "Δείκτης αυθεντικοποίησης εκδότη", 0x9F58 to "Κάτω όριο διαδοχικών offline",
        0x9F59 to "Άνω όριο διαδοχικών offline", 0x9F5C to "Ανώτατο συσσωρευτικό offline", 0x9F72 to "Όριο διαδοχικών (διεθνές)",
        0x9F75 to "Συσσωρευτικό όριο (διπλό νόμισμα)", 0x9F77 to "Ανώτατο όριο VLP", 0x9F78 to "Όριο μίας συναλλαγής VLP",
        0x9F79 to "Υπόλοιπο VLP", 0x9F4E to "Όνομα/τοποθεσία εμπόρου", 0x9F02 to "Ποσό συναλλαγής", 0x9A to "Ημερομηνία συναλλαγής",
        0x9C to "Τύπος συναλλαγής", 0x9F21 to "Ώρα συναλλαγής", 0x9F1A to "Χώρα τερματικού", 0x9F03 to "Άλλο ποσό",
        0x9F45 to "Κωδικός αυθεντικοποίησης δεδομένων", 0x9F4C to "ICC dynamic number", 0x9F24 to "Αναφορά λογαριασμού πληρωμών (PAR)",
        0x9F19 to "Token requestor ID", 0x9F25 to "Τελευταία 4 ψηφία PAN", 0x9F63 to "PUNATC", 0x9F64 to "NATC (Track1)", 0x9F54 to "Όριο συσσωρευτικού ποσού", 0x5F2A to "Νόμισμα συναλλαγής",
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
