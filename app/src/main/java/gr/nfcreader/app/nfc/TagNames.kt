package gr.nfcreader.app.nfc

/**
 * Αναλυτική εμφάνιση δεδομένων chip: δέντρο TLV/ASN.1 με ελληνικά ονόματα πεδίων (ICAO 9303, ISO 7816, X.509/CMS),
 * αποκωδικοποίηση OID, ημερομηνιών και κειμένων.
 */
object TagNames {
    val ICAO = mapOf(
        0x60 to "EF.COM", 0x61 to "DG1 – ζώνη MRZ", 0x75 to "DG2 – πρόσωπο", 0x63 to "DG3 – δακτυλικά", 0x76 to "DG4 – ίριδα",
        0x65 to "DG5 – τυπωμένο πορτρέτο", 0x66 to "DG6", 0x67 to "DG7 – υπογραφή", 0x68 to "DG8", 0x69 to "DG9", 0x6A to "DG10",
        0x6B to "DG11 – πρόσθετα προσωπικά", 0x6C to "DG12 – πρόσθετα εγγράφου", 0x6D to "DG13 – εθνικά", 0x6E to "DG14 – ασφάλεια",
        0x6F to "DG15 – κλειδί AA", 0x70 to "DG16 – πρόσωπα επικοινωνίας", 0x77 to "EF.SOD",
        0x5F01 to "Έκδοση LDS", 0x5F36 to "Έκδοση Unicode", 0x5C to "Λίστα ετικετών", 0x5F1F to "Ζώνη MRZ",
        0x7F61 to "Ομάδα βιομετρικών", 0x02 to "Ακέραιος", 0x7F60 to "Βιομετρικό πρότυπο", 0xA1 to "Κεφαλίδα βιομετρικού",
        0x80 to "Έκδοση κεφαλίδας", 0x81 to "Είδος βιομετρικού", 0x82 to "Υπο-είδος", 0x83 to "Ημ. δημιουργίας", 0x85 to "Περίοδος ισχύος",
        0x86 to "Δημιουργός", 0x87 to "Ιδιοκτήτης μορφής", 0x88 to "Τύπος μορφής", 0x5F2E to "Βιομετρικά δεδομένα (εικόνα)", 0x7F2E to "Βιομετρικά δεδομένα (κρυπτ.)",
        0x5F0E to "Ονοματεπώνυμο", 0xA0 to "Ομάδα / πλαίσιο [0]", 0x5F0F to "Άλλα ονόματα", 0x5F10 to "Προσωπικός αριθμός",
        0x5F2B to "Πλήρης ημ. γέννησης", 0x5F11 to "Τόπος γέννησης", 0x5F42 to "Διεύθυνση", 0x5F12 to "Τηλέφωνο", 0x5F13 to "Επάγγελμα",
        0x5F14 to "Τίτλος", 0x5F15 to "Προσωπική περίληψη", 0x5F16 to "Απόδειξη ιθαγένειας", 0x5F17 to "Άλλα έγγραφα", 0x5F18 to "Επιμέλεια",
        0x5F19 to "Αρχή έκδοσης", 0x5F26 to "Ημ. έκδοσης", 0x5F1A to "Άλλο πρόσωπο", 0x5F1B to "Παρατηρήσεις", 0x5F1C to "Φορολογικές/εξόδου",
        0x5F1D to "Εικόνα μπροστινής όψης", 0x5F1E to "Εικόνα πίσω όψης", 0x5F55 to "Ημ./ώρα προσωποποίησης", 0x5F56 to "Σύστημα προσωποποίησης",
        0x5F43 to "Εικόνα υπογραφής", 0x5F40 to "Εικόνα πορτρέτου", 0x5F50 to "Ημ. καταχώρισης", 0x5F51 to "Όνομα", 0x5F52 to "Τηλέφωνο", 0x5F53 to "Διεύθυνση",
        // ISO 7816 / EF.DIR / FCI
        0x4F to "AID εφαρμογής", 0x50 to "Ετικέτα εφαρμογής", 0x84 to "Όνομα DF",
    )

    private val ASN1 = mapOf(
        0x30 to "SEQUENCE", 0x31 to "SET", 0x06 to "OID", 0x02 to "INTEGER", 0x04 to "OCTET STRING", 0x03 to "BIT STRING",
        0x05 to "NULL", 0x01 to "BOOLEAN", 0x13 to "PrintableString", 0x0C to "UTF8String", 0x16 to "IA5String",
        0x17 to "UTCTime", 0x18 to "GeneralizedTime", 0x0A to "ENUMERATED",
        0xA0 to "[0]", 0xA1 to "[1]", 0xA2 to "[2]", 0xA3 to "[3]",
    )

    val OIDS = mapOf(
        "1.2.840.113549.1.7.2" to "CMS SignedData", "1.2.840.113549.1.7.1" to "data", "2.23.136.1.1.1" to "ICAO LDS Security Object",
        "2.23.136.1.1.2" to "ICAO CSCA Master List", "2.23.136.1.1.5" to "Active Authentication info",
        "2.16.840.1.101.3.4.2.1" to "SHA-256", "2.16.840.1.101.3.4.2.2" to "SHA-384", "2.16.840.1.101.3.4.2.3" to "SHA-512",
        "2.16.840.1.101.3.4.2.4" to "SHA-224", "1.3.14.3.2.26" to "SHA-1",
        "1.2.840.113549.1.1.1" to "RSA", "1.2.840.113549.1.1.5" to "SHA1 με RSA", "1.2.840.113549.1.1.10" to "RSASSA-PSS",
        "1.2.840.113549.1.1.11" to "SHA256 με RSA", "1.2.840.113549.1.1.12" to "SHA384 με RSA", "1.2.840.113549.1.1.13" to "SHA512 με RSA",
        "1.2.840.10045.2.1" to "Δημόσιο κλειδί EC", "1.2.840.10045.4.3.2" to "ECDSA με SHA256", "1.2.840.10045.4.3.3" to "ECDSA με SHA384",
        "1.2.840.10045.4.3.4" to "ECDSA με SHA512", "1.2.840.10045.4.1" to "ECDSA με SHA1",
        "1.2.840.10045.3.1.7" to "NIST P-256", "1.3.132.0.34" to "NIST P-384", "1.3.132.0.35" to "NIST P-521",
        "1.3.36.3.3.2.8.1.1.7" to "brainpoolP256r1", "1.3.36.3.3.2.8.1.1.11" to "brainpoolP384r1", "1.3.36.3.3.2.8.1.1.13" to "brainpoolP512r1",
        "1.2.840.113549.1.9.3" to "Τύπος περιεχομένου", "1.2.840.113549.1.9.4" to "Αποτύπωμα μηνύματος", "1.2.840.113549.1.9.5" to "Χρόνος υπογραφής",
        "2.5.4.3" to "Όνομα (CN)", "2.5.4.6" to "Χώρα (C)", "2.5.4.10" to "Οργανισμός (O)", "2.5.4.11" to "Μονάδα (OU)",
        "2.5.4.5" to "Σειριακός (serialNumber)", "2.5.4.7" to "Πόλη (L)", "2.5.4.8" to "Περιοχή (ST)",
        "2.5.29.14" to "Αναγνωριστικό κλειδιού κατόχου", "2.5.29.35" to "Αναγνωριστικό κλειδιού εκδότη", "2.5.29.15" to "Χρήση κλειδιού",
        "2.5.29.16" to "Περίοδος ιδιωτικού κλειδιού", "2.5.29.17" to "Εναλλακτικό όνομα", "2.5.29.18" to "Εναλλακτικό όνομα εκδότη",
        "2.5.29.31" to "Σημεία CRL", "2.5.29.32" to "Πολιτικές πιστοποιητικού", "2.5.29.19" to "Βασικοί περιορισμοί",
        "2.23.136.1.1.6.2" to "Τύποι εγγράφου (ICAO)",
        "0.4.0.127.0.7.2.2.4.2.2" to "PACE ECDH-GM AES-128", "0.4.0.127.0.7.2.2.4.2.3" to "PACE ECDH-GM AES-192",
        "0.4.0.127.0.7.2.2.4.2.4" to "PACE ECDH-GM AES-256", "0.4.0.127.0.7.2.2.4.4.2" to "PACE ECDH-IM AES-128",
        "0.4.0.127.0.7.2.2.4.6.2" to "PACE ECDH-CAM AES-128", "0.4.0.127.0.7.2.2.4.6.4" to "PACE ECDH-CAM AES-256",
        "0.4.0.127.0.7.2.2.4.1.2" to "PACE DH-GM AES-128", "0.4.0.127.0.7.2.2.3.2.1" to "Chip Auth ECDH 3DES",
        "0.4.0.127.0.7.2.2.3.2.2" to "Chip Auth ECDH AES-128", "0.4.0.127.0.7.2.2.3.2.4" to "Chip Auth ECDH AES-256",
        "0.4.0.127.0.7.2.2.3.1.1" to "Chip Auth DH 3DES", "0.4.0.127.0.7.2.2.1.2" to "Κλειδί Chip Auth (ECDH)", "0.4.0.127.0.7.2.2.1.1" to "Κλειδί Chip Auth (DH)",
        "0.4.0.127.0.7.2.2.2" to "Terminal Authentication (EAC)", "0.4.0.127.0.7.1.1" to "BSI ecdsa-plain",
    )

    fun oid(b: ByteArray): String {
        if (b.isEmpty()) return ""
        val parts = ArrayList<Long>()
        val first = b[0].toInt() and 0xFF
        parts += (first / 40).toLong(); parts += (first % 40).toLong()
        var v = 0L
        for (i in 1 until b.size) {
            val x = b[i].toInt() and 0xFF
            v = (v shl 7) or (x and 0x7F).toLong()
            if (x and 0x80 == 0) { parts += v; v = 0 }
        }
        return parts.joinToString(".")
    }

    /** Ελέγχει ότι τα δεδομένα είναι ολόκληρα έγκυρο TLV (ώστε να μην εμφανίζεται «δέντρο» από τυχαία bytes). */
    fun isTlv(data: ByteArray): Boolean {
        var i = 0
        if (data.isEmpty()) return false
        while (i < data.size) {
            val b0 = data[i].toInt() and 0xFF
            if (b0 == 0x00 || b0 == 0xFF) { i++; continue }
            i++
            if ((b0 and 0x1F) == 0x1F) { do { if (i >= data.size) return false; val b = data[i++].toInt() and 0xFF; if (b and 0x80 == 0) break } while (true) }
            if (i >= data.size) return false
            var len = data[i++].toInt() and 0xFF
            if (len == 0x80) return false
            if (len > 0x80) { val n = len and 0x7F; if (n > 3 || i + n > data.size) return false; len = 0; repeat(n) { len = (len shl 8) or (data[i++].toInt() and 0xFF) } }
            if (i + len > data.size) return false
            i += len
        }
        return true
    }

    /**
     * Δέντρο σε μορφή κειμένου. redact: ετικέτες που δεν εμφανίζονται (π.χ. δεδομένα ταινίας κάρτας),
     * extraNames: πρόσθετο λεξικό (π.χ. ονόματα EMV).
     */
    fun tree(data: ByteArray, extraNames: Map<Int, String> = emptyMap(), redact: Set<Int> = emptySet(), maxLines: Int = 400): String {
        val sb = StringBuilder()
        var lines = 0
        fun walk(nodes: List<Tlv.Node>, depth: Int) {
            for (n in nodes) {
                if (lines >= maxLines) return
                val pad = "  ".repeat(depth)
                val name = extraNames[n.tag] ?: ICAO[n.tag] ?: ASN1[n.tag] ?: ""
                sb.append(pad).append(n.tagHex).append(if (name.isNotEmpty()) " $name" else "").append(" [${n.value.size}]")
                val inner: ByteArray? = when {
                    n.constructed -> null
                    n.tag == 0x04 && n.value.size > 2 && n.tag !in redact && isTlv(n.value) -> n.value
                    n.tag == 0x03 && n.value.size > 3 && n.value[0].toInt() == 0 && isTlv(n.value.copyOfRange(1, n.value.size)) -> n.value.copyOfRange(1, n.value.size)
                    else -> null
                }
                if (n.constructed) {
                    sb.append('\n'); lines++
                    walk(n.children, depth + 1)
                } else if (inner != null) {
                    sb.append(" (περιέχει δομή)\n"); lines++
                    walk(Tlv.parse(inner), depth + 1)
                } else {
                    sb.append(": ").append(value(n, redact)).append('\n'); lines++
                }
            }
        }
        walk(Tlv.parse(data), 0)
        if (lines >= maxLines) sb.append("… (περικόπηκε)")
        return sb.toString().trimEnd()
    }

    private fun value(n: Tlv.Node, redact: Set<Int>): String {
        val v = n.value
        if (n.tag in redact) return "•••• (κρυφό για ασφάλεια)"
        if (v.isEmpty()) return "—"
        return when (n.tag) {
            0x06 -> oid(v).let { o -> OIDS[o]?.let { "$it ($o)" } ?: o }
            0x17, 0x18 -> String(v, Charsets.US_ASCII).let { t ->
                Regex(if (n.tag == 0x17) "^(\\d{2})(\\d{2})(\\d{2})(\\d{2})(\\d{2})" else "^(\\d{4})(\\d{2})(\\d{2})(\\d{2})(\\d{2})").find(t)?.let { m ->
                    val y = m.groupValues[1].let { if (it.length == 2) (if (it.toInt() < 50) "20$it" else "19$it") else it }
                    "${m.groupValues[3]}/${m.groupValues[2]}/$y ${m.groupValues[4]}:${m.groupValues[5]}"
                } ?: t
            }
            0x5F1D, 0x5F1E, 0x5F2E, 0x7F2E, 0x5F40, 0x5F43 -> "εικόνα/βιομετρικά, ${v.size} bytes"
            0x01 -> if (v[0].toInt() == 0) "false" else "true"
            0x02 -> if (v.size <= 8) java.math.BigInteger(v).toString() + " (0x" + Tlv.hex(v, "") + ")" else Tlv.hex(v.copyOf(minOf(32, v.size)), "") + if (v.size > 32) "… (${v.size * 8} bit)" else ""
            else -> Tlv.printable(v)?.takeIf { v.size >= 2 || it.all { c -> c.isLetterOrDigit() } }?.let { "«$it»" }
                ?: (Tlv.hex(v.copyOf(minOf(v.size, 48))) + if (v.size > 48) " … (${v.size} bytes)" else "")
        }
    }
}
