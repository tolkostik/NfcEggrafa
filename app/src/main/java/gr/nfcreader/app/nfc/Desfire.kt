package gr.nfcreader.app.nfc

import android.nfc.tech.IsoDep
import java.io.ByteArrayOutputStream

/**
 * MIFARE DESFire (EV1/EV2/EV3): έκδοση chip, ελεύθερη μνήμη, λίστα εφαρμογών και αρχείων,
 * και ανάγνωση ΜΟΝΟ των αρχείων με ελεύθερη πρόσβαση (χωρίς κλειδί). Τίποτα δεν γράφεται.
 * Πολλές κάρτες (συγκοινωνίες, πρόσβαση, φοιτητικές) κρατούν λίστες εφαρμογών/αρχείων ανοιχτές, αλλά τα δεδομένα κλειδωμένα.
 */
object Desfire {
    private const val OK = 0x00
    private const val MORE = 0xAF

    private class Resp(val status: Int, val data: ByteArray)

    /** Εντολή DESFire μέσα σε APDU ISO 7816 (CLA 90), με αυτόματη συνέχεια για απαντήσεις 91AF. */
    private fun cmd(iso: IsoDep, ins: Int, data: ByteArray = ByteArray(0)): Resp {
        val out = ByteArrayOutputStream()
        var c = ins
        var d = data
        repeat(16) {
            val apdu = if (d.isEmpty()) byteArrayOf(0x90.toByte(), c.toByte(), 0, 0, 0)
            else byteArrayOf(0x90.toByte(), c.toByte(), 0, 0, d.size.toByte()) + d + byteArrayOf(0)
            val r = iso.transceive(apdu)
            if (r.size < 2 || r[r.size - 2] != 0x91.toByte()) return Resp(-1, out.toByteArray())
            out.write(r, 0, r.size - 2)
            val st = r[r.size - 1].toInt() and 0xFF
            if (st != MORE) return Resp(st, out.toByteArray())
            c = MORE; d = ByteArray(0)
        }
        return Resp(-1, out.toByteArray())
    }

    private fun le(b: ByteArray, o: Int, n: Int): Int { var v = 0; for (i in n - 1 downTo 0) v = (v shl 8) or (b[o + i].toInt() and 0xFF); return v }
    private fun bcd(b: Byte) = "%02X".format(b)

    fun read(iso: IsoDep): Pair<List<Section>, List<RawFile>>? {
        val ver = cmd(iso, 0x60)
        if (ver.status != OK || ver.data.size < 28) return null
        val v = ver.data
        val secs = mutableListOf<Section>()
        val raws = mutableListOf<RawFile>()

        val f = mutableListOf<Field>()
        val gen = when (v[3].toInt()) { 0 -> "EV0"; 1 -> "EV1"; 0x12 -> "EV2"; 0x22 -> "EV2 XL"; 0x33 -> "EV3"; else -> "έκδοση ${v[3]}" }
        val sz = v[5].toInt() and 0xFF
        val bytes = 1 shl (sz shr 1)
        f += Field("Chip", "MIFARE DESFire $gen" + if (v[0] == 0x04.toByte()) " (NXP)" else "", "GetVersion")
        f += Field("Χωρητικότητα", (if (sz and 1 == 1) "μεταξύ $bytes και ${bytes * 2}" else "$bytes") + " bytes", "GetVersion")
        f += Field("Hardware / Software", "${v[3]}.${v[4]} / ${v[10]}.${v[11]}", "GetVersion")
        f += Field("UID", Tlv.hex(v.copyOfRange(14, 21), ":"), "GetVersion")
        f += Field("Παρτίδα παραγωγής", Tlv.hex(v.copyOfRange(21, 26), ""), "GetVersion")
        f += Field("Εβδομάδα / έτος παραγωγής", "${bcd(v[26])} / 20${bcd(v[27])}", "GetVersion")
        cmd(iso, 0x6E).takeIf { it.status == OK && it.data.size >= 3 }?.let { f += Field("Ελεύθερη μνήμη", "${le(it.data, 0, 3)} bytes", "GetFreeMemory") }

        // Εφαρμογές (από το επίπεδο της κάρτας, AID 000000)
        cmd(iso, 0x5A, byteArrayOf(0, 0, 0))
        val apps = cmd(iso, 0x6A)
        val aids = if (apps.status == OK) apps.data.toList().chunked(3).filter { it.size == 3 }.map { it.toByteArray() } else emptyList()
        f += Field("Εφαρμογές", when {
            apps.status == 0xAE -> "Η λίστα είναι κλειδωμένη (χρειάζεται κλειδί)"
            aids.isEmpty() -> "Καμία"
            else -> aids.joinToString(", ") { "%06X".format(le(it, 0, 3)) }
        }, "GetApplicationIDs")
        secs += Section("MIFARE DESFire", f)

        for (aid in aids.take(12)) {
            val aidStr = "%06X".format(le(aid, 0, 3))
            if (cmd(iso, 0x5A, aid).status != OK) continue
            val af = mutableListOf<Field>()
            val files = cmd(iso, 0x6F)
            if (files.status != OK) {
                af += Field("Αρχεία", if (files.status == 0xAE) "Κλειδωμένα" else "Δεν δόθηκαν", "GetFileIDs")
                secs += Section("Εφαρμογή $aidStr", af); continue
            }
            for (fid in files.data.take(24)) {
                val fs = cmd(iso, 0xF5, byteArrayOf(fid))
                if (fs.status != OK || fs.data.size < 4) { af += Field("Αρχείο %02X".format(fid), "ρυθμίσεις κλειδωμένες", "GetFileSettings"); continue }
                val type = fs.data[0].toInt()
                val ar = le(fs.data, 2, 2)
                val readKey = (ar shr 12) and 0xF
                val rwKey = (ar shr 4) and 0xF
                val free = readKey == 0xE || rwKey == 0xE
                val typeName = when (type) { 0 -> "Δεδομένα"; 1 -> "Δεδομένα (backup)"; 2 -> "Τιμή (πορτοφόλι)"; 3 -> "Εγγραφές (γραμμικό)"; 4 -> "Εγγραφές (κυκλικό)"; else -> "τύπος $type" }
                val sizeInfo = when (type) {
                    0, 1 -> if (fs.data.size >= 7) "${le(fs.data, 4, 3)} bytes" else ""
                    3, 4 -> if (fs.data.size >= 13) "${le(fs.data, 10, 3)}/${le(fs.data, 7, 3)} εγγραφές × ${le(fs.data, 4, 3)} bytes" else ""
                    else -> ""
                }
                var content = if (free) "ελεύθερη ανάγνωση" else "κλειδωμένο (κλειδί ${"%X".format(readKey)})"
                if (free) {
                    val data = when (type) {
                        0, 1 -> cmd(iso, 0xBD, byteArrayOf(fid, 0, 0, 0, 0, 0, 0))
                        2 -> cmd(iso, 0x6C, byteArrayOf(fid))
                        3, 4 -> cmd(iso, 0xBB, byteArrayOf(fid, 0, 0, 0, 0, 0, 0))
                        else -> null
                    }
                    if (data != null && data.status == OK && data.data.isNotEmpty()) {
                        content = if (type == 2 && data.data.size >= 4) "τιμή ${le(data.data, 0, 4)}"
                        else (Tlv.printable(data.data) ?: "${data.data.size} bytes (δείτε «Ακατέργαστα δεδομένα»)")
                        raws += RawFile("DESFire $aidStr/%02X".format(fid), "$typeName, ελεύθερη ανάγνωση", data.data)
                    } else if (data != null) content = "ελεύθερο, αλλά δεν διαβάστηκε (κατάσταση %02X)".format(data.status)
                }
                af += Field("Αρχείο %02X · $typeName".format(fid) + if (sizeInfo.isNotEmpty()) " · $sizeInfo" else "", content, "DESFire")
            }
            secs += Section("Εφαρμογή DESFire $aidStr", af)
        }
        runCatching { cmd(iso, 0x5A, byteArrayOf(0, 0, 0)) }
        return secs to raws
    }
}
