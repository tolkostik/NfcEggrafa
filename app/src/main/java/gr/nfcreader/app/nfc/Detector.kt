package gr.nfcreader.app.nfc

import android.nfc.Tag
import android.nfc.tech.IsoDep

enum class DocKind { MRTD, PAYMENT, UNKNOWN }

/**
 * Αυτόματη αναγνώριση του είδους του chip με «αθώες» εντολές SELECT (χωρίς κλειδιά, χωρίς αλλαγές στην κάρτα):
 *  - εφαρμογή eMRTD της ICAO (διαβατήρια, ηλεκτρονικές ταυτότητες, άδειες διαμονής)
 *  - αρχείο EF.CardAccess (έγγραφα που απαιτούν PACE, π.χ. νέες ταυτότητες)
 *  - κατάλογος πληρωμών PPSE ή γνωστές εφαρμογές EMV (Visa, Mastercard, Maestro, Amex, …)
 */
object Detector {
    private val MRTD_AID = hex("A0000002471001")
    private val PPSE = "2PAY.SYS.DDF01".toByteArray(Charsets.US_ASCII)
    private val EMV_AIDS = listOf(
        "A0000000031010", "A0000000032010", "A0000000041010", "A0000000043060", "A0000000042203",
        "A00000002501", "A0000001523010", "A0000000651010", "A0000003330101", "A0000002771010",
    ).map { hex(it) }

    fun detect(isoDep: IsoDep): DocKind {
        // 1) EF.CardAccess (FID 011C) στο κύριο αρχείο → έγγραφο ICAO με PACE (π.χ. νέες ταυτότητες).
        //    Πρώτος έλεγχος, ώστε το chip να μένει στο κύριο αρχείο, όπου το διαβάζει μετά το PACE.
        if (ok(isoDep.transceive(byteArrayOf(0x00, 0xA4.toByte(), 0x02, 0x0C, 0x02, 0x01, 0x1C)))) return DocKind.MRTD
        // 2) Εφαρμογή eMRTD (διαβατήρια μόνο με BAC)
        if (ok(isoDep.transceive(select(MRTD_AID, p2 = 0x0C)))) return DocKind.MRTD
        // 3) Κάρτες πληρωμών
        if (ok(isoDep.transceive(select(PPSE, p2 = 0x00, le = true)))) return DocKind.PAYMENT
        for (aid in EMV_AIDS) {
            if (ok(isoDep.transceive(select(aid, p2 = 0x00, le = true)))) return DocKind.PAYMENT
        }
        return DocKind.UNKNOWN
    }

    fun techs(tag: Tag): List<String> = tag.techList.map { it.substringAfterLast('.') }

    private fun select(aid: ByteArray, p2: Int, le: Boolean = false): ByteArray {
        val head = byteArrayOf(0x00, 0xA4.toByte(), 0x04, p2.toByte(), aid.size.toByte())
        return if (le) head + aid + byteArrayOf(0x00) else head + aid
    }

    /** 9000, ή 61xx (υπάρχουν κι άλλα δεδομένα) = επιτυχία. */
    private fun ok(r: ByteArray?): Boolean {
        if (r == null || r.size < 2) return false
        val sw1 = r[r.size - 2].toInt() and 0xFF
        val sw2 = r[r.size - 1].toInt() and 0xFF
        return (sw1 == 0x90 && sw2 == 0x00) || sw1 == 0x61
    }

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    fun toHex(b: ByteArray?): String = b?.joinToString(":") { "%02X".format(it) } ?: ""
}
