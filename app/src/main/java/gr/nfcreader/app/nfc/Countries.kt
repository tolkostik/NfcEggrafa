package gr.nfcreader.app.nfc

import java.util.Locale

/** Κωδικοί χωρών ICAO (3 γράμματα) → όνομα στα ελληνικά. */
object Countries {
    private val SPECIAL = mapOf(
        "D" to "Γερμανία", "GRC" to "Ελλάδα", "EUE" to "Ευρωπαϊκή Ένωση", "UNO" to "Οργανισμός Ηνωμένων Εθνών",
        "UNA" to "Υπηρεσία ΟΗΕ", "XXA" to "Ανιθαγενής", "XXB" to "Πρόσφυγας", "XXC" to "Πρόσφυγας (άλλο)",
        "XXX" to "Αδιευκρίνιστη εθνικότητα", "RKS" to "Κόσοβο", "UTO" to "Utopia (δείγμα ICAO)",
        "GBD" to "Βρετανικά υπερπόντια εδάφη", "GBN" to "Βρετανός υπήκοος (εξωτερικού)", "GBO" to "Βρετανός πολίτης εξωτερικού",
    )
    private val greek = Locale("el", "GR")
    private val iso3to2: Map<String, String> by lazy {
        Locale.getISOCountries().mapNotNull { a2 ->
            runCatching { Locale("", a2).isO3Country.uppercase() to a2 }.getOrNull()
        }.toMap()
    }

    fun nameGr(code: String): String? {
        val c = code.uppercase().trim()
        SPECIAL[c]?.let { return it }
        val a2 = iso3to2[c] ?: return null
        return Locale("", a2).getDisplayCountry(greek).takeIf { it.isNotBlank() }
    }
}
