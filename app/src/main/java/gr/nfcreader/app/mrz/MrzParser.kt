package gr.nfcreader.app.mrz

/**
 * Εξαγωγή των στοιχείων πρόσβασης (αριθμός εγγράφου, γέννηση, λήξη) από τη ζώνη MRZ
 * που διάβασε η κάμερα. Υποστηρίζει TD1 (ταυτότητες, 3×30), TD2 (2×36) και TD3 (διαβατήρια, 2×44).
 * Επιστρέφει αποτέλεσμα ΜΟΝΟ όταν ταιριάζουν τα ψηφία ελέγχου (ICAO 9303), ώστε να μη δίνονται λάθος στοιχεία.
 */
object MrzParser {

    data class Mrz(
        val format: String,
        val documentNumber: String,
        val birthDate: String,   // yyMMdd
        val expiryDate: String,  // yyMMdd
        val nationality: String,
        val sex: String,
    )

    private val WEIGHTS = intArrayOf(7, 3, 1)

    fun checkDigit(s: String): Int {
        var sum = 0
        s.forEachIndexed { i, c ->
            val v = when (c) {
                in '0'..'9' -> c - '0'
                in 'A'..'Z' -> c - 'A' + 10
                else -> 0 // '<'
            }
            sum += v * WEIGHTS[i % 3]
        }
        return sum % 10
    }

    private fun digitOk(field: String, check: Char): Boolean =
        check.isDigit() && checkDigit(field) == check - '0'

    /** Συνήθη λάθη OCR σε πεδία που πρέπει να είναι αριθμοί. */
    private fun numeric(s: String) = s.map {
        when (it) {
            'O', 'Q', 'D' -> '0'; 'I', 'L' -> '1'; 'Z' -> '2'; 'S' -> '5'; 'B' -> '8'; 'G' -> '6'; 'T' -> '7'
            else -> it
        }
    }.joinToString("")

    private fun clean(line: String): String =
        line.uppercase()
            .replace('«', '<').replace('‹', '<').replace('(', '<').replace('[', '<').replace('{', '<')
            .filter { it.isLetterOrDigit() || it == '<' }
            .map { if (it.code > 127) '<' else it }.joinToString("")

    /** Δέχεται όλο το κείμενο της κάμερας και ψάχνει γραμμές MRZ. */
    fun parse(text: String): Mrz? {
        val lines = text.split('\n').map { clean(it) }.filter { it.length >= 28 && it.count { c -> c == '<' } >= 1 }
        // TD3 / TD2: δύο διαδοχικές γραμμές
        for (i in 0 until lines.size - 1) {
            val l2 = fit(lines[i + 1], 44) ?: fit(lines[i + 1], 36) ?: continue
            parseLine2Td3Td2(l2)?.let { return it.copy(format = if (l2.length == 44) "TD3" else "TD2") }
        }
        // TD1: τρεις γραμμές – στοιχεία στις δύο πρώτες
        for (i in 0 until lines.size - 1) {
            val l1 = fit(lines[i], 30) ?: continue
            val l2 = fit(lines[i + 1], 30) ?: continue
            parseTd1(l1, l2)?.let { return it }
        }
        return null
    }

    /** Γραμμή σχεδόν σωστού μήκους: συμπληρώνει/κόβει τα '<' στο τέλος. */
    private fun fit(line: String, len: Int): String? = when {
        line.length == len -> line
        line.length in (len - 3) until len -> line.padEnd(len, '<')
        line.length in (len + 1)..(len + 2) && line.drop(len).all { it == '<' } -> line.take(len)
        else -> null
    }

    private fun parseLine2Td3Td2(l: String): Mrz? {
        val docRaw = l.substring(0, 9)
        val docCheck = numeric(l.substring(9, 10))[0]
        val nat = l.substring(10, 13)
        val dob = numeric(l.substring(13, 19))
        val dobCheck = numeric(l.substring(19, 20))[0]
        val sex = l.substring(20, 21)
        val exp = numeric(l.substring(21, 27))
        val expCheck = numeric(l.substring(27, 28))[0]
        if (!digitOk(dob, dobCheck) || !digitOk(exp, expCheck)) return null
        val doc = listOf(docRaw, docRaw.replace('O', '0'), docRaw.replace('0', 'O')).firstOrNull { digitOk(it, docCheck) } ?: return null
        return Mrz("TD3", doc.trimEnd('<'), dob, exp, nat.replace("<", ""), sex)
    }

    private fun parseTd1(l1: String, l2: String): Mrz? {
        val dob = numeric(l2.substring(0, 6))
        val dobCheck = numeric(l2.substring(6, 7))[0]
        val sex = l2.substring(7, 8)
        val exp = numeric(l2.substring(8, 14))
        val expCheck = numeric(l2.substring(14, 15))[0]
        val nat = l2.substring(15, 18)
        if (!digitOk(dob, dobCheck) || !digitOk(exp, expCheck)) return null
        var docField = l1.substring(5, 14)
        var docCheck = l1[14]
        if (docCheck == '<') {
            // Μεγάλος αριθμός εγγράφου: συνεχίζει στα προαιρετικά δεδομένα, τελευταίος χαρακτήρας = ψηφίο ελέγχου
            val opt = l1.substring(15).trimEnd('<').substringBefore('<')
            if (opt.length < 2) return null
            docField += opt.dropLast(1)
            docCheck = opt.last()
        }
        docCheck = numeric(docCheck.toString())[0]
        val doc = listOf(docField, docField.replace('O', '0'), docField.replace('0', 'O')).firstOrNull { digitOk(it, docCheck) } ?: return null
        return Mrz("TD1", doc.trimEnd('<'), dob, exp, nat.replace("<", ""), sex)
    }
}
