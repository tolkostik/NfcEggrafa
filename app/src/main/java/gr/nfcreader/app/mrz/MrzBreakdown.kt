package gr.nfcreader.app.mrz

import gr.nfcreader.app.nfc.Field
import gr.nfcreader.app.nfc.Section

/**
 * Ανάλυση της ζώνης MRZ θέση-προς-θέση (ICAO 9303): κάθε πεδίο, οι θέσεις του και ο έλεγχος κάθε ψηφίου ελέγχου.
 * Υποστηρίζει TD1 (ταυτότητες, 3×30), TD2 (2×36) και TD3 (διαβατήρια, 2×44).
 */
object MrzBreakdown {
    private fun cd(data: String, check: Char): String {
        if (check == '<' && data.all { it == '<' }) return "— (κενό πεδίο)"
        val ok = check.isDigit() && MrzParser.checkDigit(data) == check - '0'
        return if (ok) "✓ σωστό ($check)" else "✗ ΛΑΘΟΣ (γράφει $check, έπρεπε ${MrzParser.checkDigit(data)})"
    }

    private fun clean(s: String) = s.replace('<', ' ').trim().replace(Regex(" +"), " ")

    private fun docType(code: String): String {
        val a = code.getOrElse(0) { ' ' }; val b = code.getOrElse(1) { '<' }
        val base = when (a) {
            'P' -> "Διαβατήριο"
            'I' -> "Δελτίο ταυτότητας / ταξιδιωτικό έγγραφο"
            'A', 'C' -> "Ταξιδιωτικό έγγραφο (τύπου ταυτότητας)"
            'V' -> "Θεώρηση (visa)"
            else -> "Έγγραφο τύπου $a"
        }
        val sub = when (b) {
            '<' -> ""; 'D' -> " – διπλωματικό"; 'S' -> " – υπηρεσιακό"; 'O' -> " – επίσημο"; 'R' -> " – προσφύγων / άδεια διαμονής"
            'T' -> " – προσωρινό"; 'E' -> " – έκτακτο"; else -> " (υπο-τύπος $b)"
        }
        return base + sub + " («$code»)"
    }

    private fun name(field: String): String {
        val parts = field.split("<<", limit = 2)
        return "Επώνυμο: ${clean(parts[0])} · Όνομα: ${clean(parts.getOrElse(1) { "" })}"
    }

    private fun date(s: String) = if (s.length == 6 && s.all { it.isDigit() }) "${s.substring(4)}/${s.substring(2, 4)}/${s.substring(0, 2)} (ΕΕΜΜΗΗ: $s)" else s
    private fun sex(c: Char) = when (c) { 'M' -> "Άνδρας (M)"; 'F' -> "Γυναίκα (F)"; else -> "Δεν δηλώνεται ($c)" }

    fun section(mrz: String): Section? {
        val lines = mrz.uppercase().split('\n', '\r').map { it.trim().replace(" ", "") }.filter { it.isNotEmpty() }
        val f = mutableListOf<Field>()
        val src = "MRZ"
        fun add(label: String, value: String) { f += Field(label, value, src) }
        when {
            lines.size >= 3 && lines[0].length == 30 && lines[1].length == 30 -> { // TD1
                val (l1, l2, l3) = lines
                add("Μορφή", "TD1 – κάρτα (3 γραμμές × 30 χαρακτήρες)")
                add("Γρ.1 θέσεις 1–2: Τύπος εγγράφου", docType(l1.substring(0, 2)))
                add("Γρ.1 θέσεις 3–5: Κράτος έκδοσης", l1.substring(2, 5).replace("<", ""))
                add("Γρ.1 θέσεις 6–14: Αριθμός εγγράφου", l1.substring(5, 14).replace("<", ""))
                add("Γρ.1 θέση 15: Ψηφίο ελέγχου αριθμού", if (l1[14] == '<') "«<»: ο αριθμός είναι μεγάλος και συνεχίζει στα προαιρετικά δεδομένα" else cd(l1.substring(5, 14), l1[14]))
                add("Γρ.1 θέσεις 16–30: Προαιρετικά δεδομένα 1", clean(l1.substring(15, 30)).ifEmpty { "—" })
                add("Γρ.2 θέσεις 1–6: Ημερομηνία γέννησης", date(l2.substring(0, 6)))
                add("Γρ.2 θέση 7: Ψηφίο ελέγχου γέννησης", cd(l2.substring(0, 6), l2[6]))
                add("Γρ.2 θέση 8: Φύλο", sex(l2[7]))
                add("Γρ.2 θέσεις 9–14: Ημερομηνία λήξης", date(l2.substring(8, 14)))
                add("Γρ.2 θέση 15: Ψηφίο ελέγχου λήξης", cd(l2.substring(8, 14), l2[14]))
                add("Γρ.2 θέσεις 16–18: Ιθαγένεια", l2.substring(15, 18).replace("<", ""))
                add("Γρ.2 θέσεις 19–29: Προαιρετικά δεδομένα 2", clean(l2.substring(18, 29)).ifEmpty { "—" })
                add("Γρ.2 θέση 30: Συνολικό ψηφίο ελέγχου", cd(l1.substring(5, 30) + l2.substring(0, 7) + l2.substring(8, 15) + l2.substring(18, 29), l2[29]))
                add("Γρ.3: Ονοματεπώνυμο", name(l3))
            }
            lines.size >= 2 && (lines[0].length == 44 || lines[0].length == 36) && lines[1].length == lines[0].length -> { // TD3 / TD2
                val (l1, l2) = lines
                val td3 = l1.length == 44
                val optEnd = if (td3) 42 else 35
                add("Μορφή", if (td3) "TD3 – βιβλιάριο διαβατηρίου (2 γραμμές × 44)" else "TD2 (2 γραμμές × 36)")
                add("Γρ.1 θέσεις 1–2: Τύπος εγγράφου", docType(l1.substring(0, 2)))
                add("Γρ.1 θέσεις 3–5: Κράτος έκδοσης", l1.substring(2, 5).replace("<", ""))
                add("Γρ.1 θέσεις 6–${l1.length}: Ονοματεπώνυμο", name(l1.substring(5)))
                add("Γρ.2 θέσεις 1–9: Αριθμός εγγράφου", l2.substring(0, 9).replace("<", ""))
                add("Γρ.2 θέση 10: Ψηφίο ελέγχου αριθμού", cd(l2.substring(0, 9), l2[9]))
                add("Γρ.2 θέσεις 11–13: Ιθαγένεια", l2.substring(10, 13).replace("<", ""))
                add("Γρ.2 θέσεις 14–19: Ημερομηνία γέννησης", date(l2.substring(13, 19)))
                add("Γρ.2 θέση 20: Ψηφίο ελέγχου γέννησης", cd(l2.substring(13, 19), l2[19]))
                add("Γρ.2 θέση 21: Φύλο", sex(l2[20]))
                add("Γρ.2 θέσεις 22–27: Ημερομηνία λήξης", date(l2.substring(21, 27)))
                add("Γρ.2 θέση 28: Ψηφίο ελέγχου λήξης", cd(l2.substring(21, 27), l2[27]))
                if (td3) {
                    add("Γρ.2 θέσεις 29–42: Προσωπικός αριθμός / προαιρετικά", clean(l2.substring(28, 42)).ifEmpty { "—" })
                    add("Γρ.2 θέση 43: Ψηφίο ελέγχου προσωπικού αριθμού", cd(l2.substring(28, 42), l2[42]))
                } else {
                    add("Γρ.2 θέσεις 29–35: Προαιρετικά δεδομένα", clean(l2.substring(28, 35)).ifEmpty { "—" })
                }
                add("Γρ.2 θέση ${l2.length}: Συνολικό ψηφίο ελέγχου",
                    cd(l2.substring(0, 10) + l2.substring(13, 20) + l2.substring(21, optEnd + if (td3) 1 else 0), l2[l2.length - 1]))
            }
            else -> return null
        }
        return Section("Ανάλυση ζώνης MRZ (θέση προς θέση)", f,
            "Τα ψηφία ελέγχου επιβεβαιώνουν ότι κάθε πεδίο γράφτηκε σωστά. Λάθος ψηφίο σε έγγραφο που διαβάστηκε από το chip είναι ασυνήθιστο και αξίζει έλεγχο.")
    }
}
