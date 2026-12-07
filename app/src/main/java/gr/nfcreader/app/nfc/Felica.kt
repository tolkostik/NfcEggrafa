package gr.nfcreader.app.nfc

import android.nfc.Tag
import android.nfc.tech.NfcF
import java.io.ByteArrayOutputStream

/**
 * FeliCa (NFC-F): λίστα συστημάτων και υπηρεσιών, και ανάγνωση ΜΟΝΟ των υπηρεσιών που επιτρέπουν
 * ανάγνωση χωρίς κρυπτογράφηση/κλειδί (π.χ. ιστορικό σε ορισμένες ιαπωνικές κάρτες συγκοινωνιών).
 */
object Felica {
    private fun tx(f: NfcF, cmd: Int, idm: ByteArray, payload: ByteArray = ByteArray(0)): ByteArray? {
        val body = byteArrayOf(cmd.toByte()) + idm + payload
        val r = runCatching { f.transceive(byteArrayOf((body.size + 1).toByte()) + body) }.getOrNull() ?: return null
        return if (r.size >= 10 && (r[1].toInt() and 0xFF) == cmd + 1) r else null
    }

    fun read(tag: Tag): Pair<List<Section>, List<RawFile>>? {
        val f = NfcF.get(tag) ?: return null
        val idm = tag.id
        f.connect()
        try {
            f.timeout = 1000
            val fields = mutableListOf<Field>()
            val raws = mutableListOf<RawFile>()
            fields += Field("IDm", Tlv.hex(idm, ""), "FeliCa")

            // Request System Code (0x0C)
            tx(f, 0x0C, idm)?.let { r ->
                val n = r[10].toInt() and 0xFF
                val codes = (0 until n).mapNotNull { i -> if (11 + 2 * i + 1 < r.size) Tlv.hex(r.copyOfRange(11 + 2 * i, 13 + 2 * i), "") else null }
                fields += Field("Συστήματα", codes.joinToString(", ") { it + systemName(it) }, "FeliCa")
            }

            // Search Service Code (0x0A): υπηρεσίες του τρέχοντος συστήματος
            val services = mutableListOf<Int>()
            for (idx in 0 until 128) {
                val r = tx(f, 0x0A, idm, byteArrayOf(idx.toByte(), (idx shr 8).toByte())) ?: break
                if (r.size < 12) break
                val code = (r[10].toInt() and 0xFF) or ((r[11].toInt() and 0xFF) shl 8)
                if (code == 0xFFFF) break
                if (r.size == 12) services += code // 2 bytes = υπηρεσία, 4 bytes = περιοχή (area)
            }
            if (services.isNotEmpty()) fields += Field("Υπηρεσίες", services.joinToString(", ") { "%04X".format(it) + if (it and 1 == 1) " (ανοιχτή)" else "" }, "FeliCa")

            // Read Without Encryption (0x06) για υπηρεσίες χωρίς αυθεντικοποίηση (bit 0 = 1)
            for (svc in services.filter { it and 1 == 1 }.take(16)) {
                val data = ByteArrayOutputStream()
                for (block in 0 until 32) {
                    val p = byteArrayOf(1, svc.toByte(), (svc shr 8).toByte(), 1, 0x80.toByte(), block.toByte())
                    val r = tx(f, 0x06, idm, p) ?: break
                    if (r.size < 13 || r[10].toInt() != 0 || r[11].toInt() != 0) break
                    data.write(r, 13, minOf(16, r.size - 13))
                }
                if (data.size() > 0) raws += RawFile("FeliCa %04X".format(svc), "Υπηρεσία χωρίς κλειδί · ${data.size() / 16} μπλοκ", data.toByteArray())
            }
            if (raws.isNotEmpty()) fields += Field("Αναγνώσιμα δεδομένα", "${raws.size} υπηρεσίες (δείτε «Ακατέργαστα δεδομένα»)", "FeliCa")
            return listOf(Section("FeliCa", fields, "Υπηρεσίες με κλειδί δεν διαβάζονται.")) to raws
        } finally {
            runCatching { f.close() }
        }
    }

    private fun systemName(code: String) = when (code.uppercase()) {
        "0003" -> " (κάρτα συγκοινωνιών Ιαπωνίας – Suica/PASMO κ.ά.)"
        "FE00" -> " (κοινή περιοχή – Edy/nanaco/WAON κ.ά.)"
        "12FC" -> " (NFC Forum Type 3 / NDEF)"
        "88B4" -> " (FeliCa Lite)"
        else -> ""
    }
}
