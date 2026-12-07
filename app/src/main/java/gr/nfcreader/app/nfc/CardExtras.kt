package gr.nfcreader.app.nfc

import android.nfc.tech.IsoDep

/**
 * Πρόσθετα δημόσια στοιχεία έξυπνων καρτών ISO 7816 (χωρίς κλειδιά, μόνο ανάγνωση):
 *  - CPLC: στοιχεία κατασκευής του chip (κατασκευαστής, λειτουργικό, ημερομηνίες παραγωγής/προσωποποίησης)
 *  - Ανίχνευση γνωστών εφαρμογών (AID) και ανάγνωση της δημόσιας περιγραφής τους (FCI)
 */
object CardExtras {

    fun ok(r: ByteArray?) = r != null && r.size >= 2 && r[r.size - 2] == 0x90.toByte() && r[r.size - 1] == 0x00.toByte()
    private fun body(r: ByteArray) = r.copyOf(r.size - 2)

    fun select(iso: IsoDep, aid: ByteArray): ByteArray? = runCatching {
        iso.transceive(byteArrayOf(0x00, 0xA4.toByte(), 0x04, 0x00, aid.size.toByte()) + aid + byteArrayOf(0x00))
    }.getOrNull()

    // ------------------------------------------------------------------------------------ CPLC
    private val ISD_AIDS = listOf("A000000003000000", "A000000151000000", "A0000001510000", "A000000018434D00")

    fun cplc(iso: IsoDep): Section? {
        val cmd = byteArrayOf(0x80.toByte(), 0xCA.toByte(), 0x9F.toByte(), 0x7F, 0x00)
        var r = runCatching { iso.transceive(cmd) }.getOrNull()
        if (!ok(r)) {
            for (aid in ISD_AIDS) {
                if (!ok(select(iso, Detector.hex(aid)))) continue
                r = runCatching { iso.transceive(cmd) }.getOrNull()
                if (ok(r)) break
            }
        }
        if (!ok(r)) return null
        var d = body(r!!)
        Tlv.parse(d).firstOrNull { it.tag == 0x9F7F }?.let { d = it.value }
        if (d.size < 42) return null
        fun h(o: Int, n: Int) = Tlv.hex(d.copyOfRange(o, o + n), "")
        val f = mutableListOf<Field>()
        f += Field("Κατασκευαστής chip", fabricator(h(0, 2)), "CPLC")
        f += Field("Τύπος chip", h(2, 2), "CPLC")
        f += Field("Λειτουργικό σύστημα (ID / έκδοση)", "${h(4, 2)} / ${h(8, 2)}", "CPLC")
        f += Field("Ημ. έκδοσης λειτουργικού", ydddDate(h(6, 2)), "CPLC")
        f += Field("Ημ. κατασκευής chip", ydddDate(h(10, 2)), "CPLC")
        f += Field("Σειριακός αριθμός chip", h(12, 4), "CPLC")
        f += Field("Παρτίδα chip", h(16, 2), "CPLC")
        f += Field("Κατασκευαστής module / ημ. συσκευασίας", "${h(18, 2)} / ${ydddDate(h(20, 2))}", "CPLC")
        f += Field("Κατασκευαστής κάρτας / ημ. ενσωμάτωσης", "${h(22, 2)} / ${ydddDate(h(24, 2))}", "CPLC")
        f += Field("Προ-προσωποποίηση (φορέας / ημ.)", "${h(26, 2)} / ${ydddDate(h(28, 2))}", "CPLC")
        f += Field("Προσωποποίηση (φορέας / ημ.)", "${h(34, 2)} / ${ydddDate(h(36, 2))}", "CPLC")
        return Section("Στοιχεία κατασκευής chip (CPLC)", f,
            "Δημόσια στοιχεία παραγωγής του chip. Οι ημερομηνίες είναι στη μορφή του προτύπου (τελευταίο ψηφίο έτους + ημέρα του έτους).")
    }

    private fun fabricator(code: String) = when (code) {
        "4090" -> "Infineon ($code)"; "4790" -> "NXP ($code)"; "4180" -> "Atmel/Microchip ($code)"
        "3060" -> "Renesas ($code)"; "4250" -> "Samsung ($code)"; else -> code
    }

    /** Μορφή YDDD: τελευταίο ψηφίο έτους + ημέρα έτους. Η δεκαετία δεν είναι γνωστή, γι' αυτό δείχνουμε και την ακατέργαστη τιμή. */
    private fun ydddDate(v: String): String {
        if (v.length != 4 || v == "0000" || !v.all { it.isDigit() }) return v
        val day = v.substring(1).toInt()
        if (day !in 1..366) return v
        val c = java.util.Calendar.getInstance().apply { set(java.util.Calendar.DAY_OF_YEAR, day) }
        return "%02d/%02d, έτος …%s (%s)".format(c.get(java.util.Calendar.DAY_OF_MONTH), c.get(java.util.Calendar.MONTH) + 1, v[0], v)
    }

    // ------------------------------------------------------------------------------------ γνωστές εφαρμογές
    private val KNOWN = listOf(
        "A0000002471001" to "Ηλεκτρονικό διαβατήριο/ταυτότητα (ICAO eMRTD)",
        "A0000002480400" to "Ψηφιακό δίπλωμα οδήγησης (ISO 18013-5 mDL)",
        "A0000004564544 4C2D3031" to "Ηλεκτρονικό δίπλωμα οδήγησης ΕΕ (eDL)",
        "E80704007F00070302" to "Γερμανική ηλεκτρονική ταυτότητα (eID)",
        "A000000167455349474E" to "Ψηφιακή υπογραφή (eSign)",
        "A000000177504B43532D3135" to "Βελγική eID (PKCS#15)",
        "A000000063504B43532D3135" to "Πιστοποιητικά PKCS#15",
        "A000000308000010000100" to "PIV (ταυτότητα δημοσίων υπαλλήλων ΗΠΑ / κάρτες εταιρειών)",
        "D27600012401" to "OpenPGP (κρυπτογράφηση/υπογραφή)",
        "A0000006472F0001" to "FIDO U2F (κλειδί ασφαλείας)",
        "A0000006472F000101" to "FIDO2 / passkey",
        "D2760000850101" to "Ετικέτα NFC Type 4 (NDEF)",
        "D2760000850100" to "MIFARE DESFire",
        "315449432E494341" to "Calypso (κάρτες συγκοινωνιών)",
        "4F53452E5641532E3031" to "Κάρτα πιστότητας / pass κινητού (VAS)",
        "A000000003000000" to "GlobalPlatform Card Manager",
        "A000000151000000" to "GlobalPlatform Card Manager",
    )

    fun probeApplications(iso: IsoDep): Section? {
        val f = mutableListOf<Field>()
        for ((aidStr, name) in KNOWN) {
            val aid = Detector.hex(aidStr.replace(" ", ""))
            val r = select(iso, aid) ?: continue
            val sw1 = r[r.size - 2].toInt() and 0xFF
            if (!ok(r) && sw1 != 0x61 && sw1 != 0x62 && sw1 != 0x63) continue
            val fci = if (r.size > 2) describeFci(body(r)) else ""
            f += Field(name, "AID ${aidStr.replace(" ", "")}" + if (fci.isNotEmpty()) "\n$fci" else "", "SELECT")
        }
        return if (f.isEmpty()) null else Section("Εφαρμογές που εντοπίστηκαν στο chip", f,
            "Η κάρτα απάντησε σε αυτές τις γνωστές εφαρμογές. Το περιεχόμενό τους συνήθως απαιτεί κωδικό ή εξουσιοδότηση και δεν διαβάζεται.")
    }

    /** Δημόσια περιγραφή εφαρμογής (FCI): όνομα, ετικέτα, γλώσσα κ.λπ. */
    fun describeFci(b: ByteArray): String {
        val names = mapOf(0x84 to "Όνομα", 0x50 to "Ετικέτα", 0x9F12 to "Όνομα", 0x5F2D to "Γλώσσα", 0x87 to "Προτεραιότητα",
            0x83 to "Αρχείο", 0x80 to "Μέγεθος", 0x82 to "Περιγραφή αρχείου", 0x8A to "Κατάσταση")
        return Tlv.flatten(Tlv.parse(b)).filter { !it.constructed && it.value.isNotEmpty() }.take(12).joinToString("\n") { n ->
            val v = if (n.tag in setOf(0x50, 0x9F12, 0x5F2D)) Tlv.printable(n.value) ?: Tlv.hex(n.value, "") else Tlv.hex(n.value, "")
            (names[n.tag] ?: "Ετικέτα ${n.tagHex}") + ": " + v
        }
    }
}
