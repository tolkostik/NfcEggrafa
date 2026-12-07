package gr.nfcreader.app.nfc

import java.util.Calendar

object DateUtil {
    /** yyMMdd → ΗΗ/ΜΜ/ΕΕΕΕ. Γέννηση: όχι στο μέλλον. Λήξη: θεωρείται 20xx (εκτός αν βγαίνει πολύ μακριά). */
    fun yyMMddToDisplay(s: String?, isExpiry: Boolean, nowYear: Int = Calendar.getInstance().get(Calendar.YEAR)): String? {
        if (s == null || s.length != 6 || !s.all { it.isDigit() }) return s?.takeIf { it.isNotBlank() }
        val yy = s.substring(0, 2).toInt()
        val century = nowYear / 100 * 100
        var year = century + yy
        if (isExpiry) {
            if (year > nowYear + 50) year -= 100
        } else {
            if (year > nowYear) year -= 100
        }
        return "${s.substring(4, 6)}/${s.substring(2, 4)}/$year"
    }

    /** yyyyMMdd (π.χ. DG11/DG12) → ΗΗ/ΜΜ/ΕΕΕΕ */
    fun yyyyMMddToDisplay(s: String?): String? {
        if (s == null) return null
        val d = s.filter { it.isDigit() }
        return if (d.length == 8) "${d.substring(6, 8)}/${d.substring(4, 6)}/${d.substring(0, 4)}" else s.takeIf { it.isNotBlank() }
    }

    /** «ΗΗ/ΜΜ/ΕΕΕΕ» (ή με . ή -) → yyMMdd, με έλεγχο εγκυρότητας. */
    fun displayToYyMMdd(input: String): String? {
        val parts = input.trim().split('/', '.', '-', ' ').filter { it.isNotEmpty() }
        if (parts.size != 3) return null
        val d = parts[0].toIntOrNull() ?: return null
        val m = parts[1].toIntOrNull() ?: return null
        var y = parts[2].toIntOrNull() ?: return null
        if (y < 100) y += 2000
        if (m !in 1..12 || d !in 1..31) return null
        val cal = Calendar.getInstance().apply { isLenient = false; set(y, m - 1, d) }
        if (runCatching { cal.time }.isFailure) return null
        return "%02d%02d%02d".format(y % 100, m, d)
    }
}
