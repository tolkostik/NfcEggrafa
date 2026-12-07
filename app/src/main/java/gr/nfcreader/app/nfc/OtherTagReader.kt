package gr.nfcreader.app.nfc

import android.nfc.NdefRecord
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.nfc.tech.MifareClassic
import android.nfc.tech.MifareUltralight
import android.nfc.tech.Ndef
import android.nfc.tech.NfcA
import android.nfc.tech.NfcB
import android.nfc.tech.NfcF
import android.nfc.tech.NfcV
import java.io.ByteArrayOutputStream

/**
 * Ό,τι άλλο έχει chip NFC: ετικέτες NDEF (URL, κείμενο, επαφές), MIFARE Ultralight/NTAG, MIFARE Classic
 * (μόνο τομείς με δημόσια, προεπιλεγμένα κλειδιά), ISO 15693 (NfcV), FeliCa (NfcF), και έξυπνες κάρτες
 * ISO 7816 (κατάλογος εφαρμογών EF.DIR). Δεν δοκιμάζονται «σπασίματα» κλειδιών: ό,τι είναι κλειδωμένο αναφέρεται ως κλειδωμένο.
 */
object OtherTagReader {

    fun read(tag: Tag, iso: IsoDep?): ReadResult.Unsupported {
        val sections = mutableListOf<Section>()
        val raws = mutableListOf<RawFile>()
        var title = "Chip NFC"
        var reason = ""

        // ---------------------------------------------------------- βασικά τεχνικά
        val tech = mutableListOf<Field>()
        NfcA.get(tag)?.let {
            tech += Field("ATQA", Tlv.hex(it.atqa), "NFC-A")
            tech += Field("SAK", "%02X".format(it.sak.toInt() and 0xFF), "NFC-A")
            tech += Field("Πιθανός τύπος", guessNfcA(it.sak.toInt() and 0xFF, it.atqa), "NFC-A")
        }
        NfcB.get(tag)?.let {
            tech += Field("Application data", Tlv.hex(it.applicationData), "NFC-B")
            tech += Field("Protocol info", Tlv.hex(it.protocolInfo), "NFC-B")
        }
        NfcF.get(tag)?.let {
            title = "FeliCa (NFC-F)"
            tech += Field("System code", Tlv.hex(it.systemCode, ""), "NFC-F")
            tech += Field("Manufacturer (PMm)", Tlv.hex(it.manufacturer), "NFC-F")
        }
        NfcV.get(tag)?.let {
            tech += Field("DSF ID", "%02X".format(it.dsfId.toInt() and 0xFF), "NFC-V")
            tech += Field("Response flags", "%02X".format(it.responseFlags.toInt() and 0xFF), "NFC-V")
            tech += Field("Κατασκευαστής", icManufacturer(tag.id), "NFC-V")
        }
        iso?.let {
            it.historicalBytes?.let { b -> tech += Field("Historical bytes", Tlv.hex(b), "ISO-DEP") }
            it.hiLayerResponse?.let { b -> tech += Field("Hi-layer response", Tlv.hex(b), "ISO-DEP") }
        }

        // Μόνο μία τεχνολογία μπορεί να είναι συνδεδεμένη κάθε φορά
        runCatching { iso?.close() }

        // ---------------------------------------------------------- NDEF (URL, κείμενο, κ.λπ.)
        runCatching { readNdef(tag) }.getOrNull()?.let { (fields, rawMsg) ->
            title = "Ετικέτα NFC (NDEF)"
            sections += Section("Περιεχόμενο ετικέτας (NDEF)", fields)
            rawMsg?.let { raws += RawFile("NDEF", "Μήνυμα NDEF", it) }
        }

        // ---------------------------------------------------------- μνήμη
        if (MifareUltralight.get(tag) != null) {
            runCatching { readUltralight(tag) }.getOrNull()?.let { (f, mem) ->
                if (title == "Chip NFC") title = "MIFARE Ultralight / NTAG"
                sections += Section("Μνήμη MIFARE Ultralight / NTAG", f)
                raws += RawFile("Μνήμη", "Σελίδες 4 bytes, όπως διαβάστηκαν", mem)
            }
        }
        if (MifareClassic.get(tag) != null) {
            runCatching { readClassic(tag) }.getOrNull()?.let { (f, mem) ->
                if (title == "Chip NFC") title = "MIFARE Classic"
                sections += Section("Μνήμη MIFARE Classic", f,
                    "Διαβάζονται μόνο τομείς με δημόσια προεπιλεγμένα κλειδιά. Κάρτες συγκοινωνιών, πρόσβασης κ.λπ. έχουν ιδιωτικά κλειδιά και μένουν κλειδωμένες.")
                if (mem.isNotEmpty()) raws += RawFile("Μνήμη", "Μπλοκ 16 bytes από τους ανοιχτούς τομείς", mem)
            }.also { if (it == null) reason += "Η συσκευή σας ίσως δεν υποστηρίζει MIFARE Classic (χρειάζεται chip NFC της NXP). " }
        }
        if (NfcV.get(tag) != null) {
            runCatching { readNfcV(tag) }.getOrNull()?.let { (f, mem) ->
                if (title == "Chip NFC") title = "Ετικέτα ISO 15693 (NFC-V)"
                sections += Section("Μνήμη ISO 15693", f)
                if (mem.isNotEmpty()) raws += RawFile("Μνήμη", "Μπλοκ μνήμης", mem)
            }
        }

        if (NfcF.get(tag) != null) {
            runCatching { Felica.read(tag) }.getOrNull()?.let { (secs, rs) -> sections += secs; raws += rs }
        }

        // ---------------------------------------------------------- έξυπνη κάρτα ISO 7816
        if (iso != null) {
            runCatching { if (!iso.isConnected) iso.connect() }
            runCatching { Desfire.read(iso) }.getOrNull()?.let { (secs, rs) ->
                title = "MIFARE DESFire"
                sections += secs; raws += rs
            }
            runCatching { readSmartCard(iso) }.getOrNull()?.let { (f, rs) ->
                if (f.isNotEmpty()) sections += Section("Εφαρμογές έξυπνης κάρτας (EF.DIR)", f,
                    "Η κάρτα δηλώνει αυτές τις εφαρμογές. Το περιεχόμενό τους προστατεύεται με ειδικό ή μη δημοσιευμένο πρωτόκολλο και δεν διαβάζεται.")
                raws += rs
            }
            runCatching { CardExtras.probeApplications(iso) }.getOrNull()?.let {
                sections += it
                if (title == "Chip NFC") title = "Έξυπνη κάρτα ISO 7816"
            }
            runCatching { CardExtras.cplc(iso) }.getOrNull()?.let { sections += it }
        }

        if (reason.isEmpty()) reason = when {
            sections.isNotEmpty() -> "Διαβάστηκαν όσα δεδομένα είναι ανοιχτά σε αυτό το chip. Δεν πρόκειται για ταυτότητα, διαβατήριο ή κάρτα πληρωμών."
            else -> "Το chip δεν απάντησε ως ταυτότητα/διαβατήριο ICAO, ως κάρτα πληρωμών ή ως ανοιχτή ετικέτα. Μάλλον χρησιμοποιεί ειδικό ή μη δημοσιευμένο πρωτόκολλο. Δεν εμφανίζονται δεδομένα που δεν επιβεβαιώθηκαν."
        }
        return ReadResult.Unsupported(Detector.techs(tag), Tlv.hex(tag.id, ":"), tech, reason.trim(), title, sections, raws)
    }

    // ---------------------------------------------------------- NDEF
    private fun readNdef(tag: Tag): Pair<List<Field>, ByteArray?>? {
        val ndef = Ndef.get(tag) ?: return null
        ndef.connect()
        try {
            val f = mutableListOf<Field>()
            f += Field("Τύπος ετικέτας", ndef.type.substringAfterLast('.'), "NDEF")
            f += Field("Χωρητικότητα", "${ndef.maxSize} bytes", "NDEF")
            f += Field("Εγγράψιμη", if (ndef.isWritable) "Ναι" else "Όχι (κλειδωμένη)", "NDEF")
            val msg = ndef.ndefMessage ?: return f to null
            msg.records.forEachIndexed { i, r -> f += Field("Εγγραφή ${i + 1}: ${recordKind(r)}", recordValue(r), "NDEF") }
            return f to msg.toByteArray()
        } finally {
            runCatching { ndef.close() }
        }
    }

    private fun recordKind(r: NdefRecord): String = when (r.tnf) {
        NdefRecord.TNF_WELL_KNOWN -> when {
            r.type.contentEquals(NdefRecord.RTD_TEXT) -> "Κείμενο"
            r.type.contentEquals(NdefRecord.RTD_URI) -> "Διεύθυνση (URI)"
            r.type.contentEquals(NdefRecord.RTD_SMART_POSTER) -> "Smart poster"
            else -> "Well-known " + String(r.type, Charsets.US_ASCII)
        }
        NdefRecord.TNF_MIME_MEDIA -> "MIME " + String(r.type, Charsets.US_ASCII)
        NdefRecord.TNF_ABSOLUTE_URI -> "URI"
        NdefRecord.TNF_EXTERNAL_TYPE -> "Εξωτερικός τύπος " + String(r.type, Charsets.US_ASCII)
        NdefRecord.TNF_EMPTY -> "Κενή"
        else -> "Άγνωστος τύπος"
    }

    private fun recordValue(r: NdefRecord): String {
        r.toUri()?.let { return it.toString() }
        val p = r.payload ?: return ""
        if (r.tnf == NdefRecord.TNF_WELL_KNOWN && r.type.contentEquals(NdefRecord.RTD_TEXT) && p.isNotEmpty()) {
            val status = p[0].toInt() and 0xFF
            val langLen = status and 0x3F
            val cs = if ((status and 0x80) != 0) Charsets.UTF_16 else Charsets.UTF_8
            if (1 + langLen <= p.size) {
                val lang = String(p, 1, langLen, Charsets.US_ASCII)
                return String(p, 1 + langLen, p.size - 1 - langLen, cs) + " [$lang]"
            }
        }
        return Tlv.printable(p) ?: (Tlv.hex(p.copyOf(minOf(p.size, 64))) + if (p.size > 64) " … (${p.size} bytes)" else "")
    }

    // ---------------------------------------------------------- MIFARE Ultralight / NTAG
    private fun readUltralight(tag: Tag): Pair<List<Field>, ByteArray> {
        val ul = MifareUltralight.get(tag)
        ul.connect()
        val mem = ByteArrayOutputStream()
        val info = mutableListOf<Field>()
        try {
            // Πρώτα η έκδοση: μετά από αποτυχημένη ανάγνωση σελίδας το chip «κοιμάται» και δεν απαντά σε άλλες εντολές
            readNtagInfo(ul, info)
            var page = 0
            while (page < 256) {
                val b = try { ul.readPages(page) } catch (e: Exception) { null } ?: break
                // Το readPages επιστρέφει 4 σελίδες· σε μικρές ετικέτες γυρίζει από την αρχή (wrap-around)
                if (page > 0 && mem.size() >= 16 && b.contentEquals(mem.toByteArray().copyOfRange(0, 16))) break
                mem.write(b)
                page += 4
            }
        } finally {
            runCatching { ul.close() }
        }
        val bytes = mem.toByteArray()
        val f = mutableListOf<Field>()
        f += info
        f += Field("Τύπος", when (ul.type) { MifareUltralight.TYPE_ULTRALIGHT -> "Ultralight"; MifareUltralight.TYPE_ULTRALIGHT_C -> "Ultralight C"; else -> "Ultralight/NTAG" }, "MIFARE")
        f += Field("Αναγνώσιμη μνήμη", "${bytes.size} bytes (${bytes.size / 4} σελίδες)", "MIFARE")
        if (bytes.size >= 16) f += Field("Capability container (σελίδα 3)", Tlv.hex(bytes.copyOfRange(12, 16)), "MIFARE")
        return f to bytes
    }

    /** NTAG / Ultralight EV1: έκδοση chip, υπογραφή γνησιότητας NXP, μετρητής αναγνώσεων. */
    private fun readNtagInfo(ul: MifareUltralight, f: MutableList<Field>) {
        val v = runCatching { ul.transceive(byteArrayOf(0x60)) }.getOrNull()
        if (v != null && v.size >= 8) {
            val vendor = if (v[1] == 0x04.toByte()) "NXP" else "κωδικός %02X".format(v[1])
            val product = when (v[2].toInt() to (v[6].toInt() and 0xFF)) {
                4 to 0x0F -> "NTAG213 (144 bytes)"; 4 to 0x11 -> "NTAG215 (504 bytes)"; 4 to 0x13 -> "NTAG216 (888 bytes)"
                4 to 0x0B -> "NTAG210"; 4 to 0x0E -> "NTAG212"; 3 to 0x0B -> "Ultralight EV1 (48 bytes)"; 3 to 0x0E -> "Ultralight EV1 (128 bytes)"
                else -> "τύπος %02X/%02X, μνήμη %02X".format(v[2], v[3], v[6])
            }
            f += Field("Chip", "$vendor $product", "GET_VERSION")
            f += Field("Έκδοση", "${v[4]}.${v[5]}", "GET_VERSION")
            runCatching { ul.transceive(byteArrayOf(0x3C, 0x00)) }.getOrNull()?.takeIf { it.size >= 32 }?.let {
                f += Field("Υπογραφή γνησιότητας (ECC)", Tlv.hex(it.copyOf(32), ""), "READ_SIG")
            }
            runCatching { ul.transceive(byteArrayOf(0x39, 0x02)) }.getOrNull()?.takeIf { it.size >= 3 }?.let {
                val n = (it[0].toInt() and 0xFF) or ((it[1].toInt() and 0xFF) shl 8) or ((it[2].toInt() and 0xFF) shl 16)
                f += Field("Μετρητής αναγνώσεων NFC", n.toString(), "READ_CNT")
            }
        }
        // Επανασύνδεση: αν κάποια εντολή δεν υποστηρίζεται, το chip χρειάζεται νέα ενεργοποίηση για τη συνέχεια
        runCatching { ul.close(); ul.connect() }
    }

    // ---------------------------------------------------------- MIFARE Classic
    private val PUBLIC_KEYS = listOf(
        MifareClassic.KEY_DEFAULT, MifareClassic.KEY_MIFARE_APPLICATION_DIRECTORY, MifareClassic.KEY_NFC_FORUM,
        ByteArray(6),
    )

    private fun readClassic(tag: Tag): Pair<List<Field>, ByteArray> {
        val mc = MifareClassic.get(tag)
        mc.connect()
        val mem = ByteArrayOutputStream()
        var open = 0
        val locked = mutableListOf<Int>()
        try {
            for (s in 0 until mc.sectorCount) {
                val ok = PUBLIC_KEYS.any { k -> runCatching { mc.authenticateSectorWithKeyA(s, k) }.getOrDefault(false) } ||
                    PUBLIC_KEYS.any { k -> runCatching { mc.authenticateSectorWithKeyB(s, k) }.getOrDefault(false) }
                if (!ok) { locked += s; continue }
                open++
                val first = mc.sectorToBlock(s)
                for (b in first until first + mc.getBlockCountInSector(s)) {
                    runCatching { mem.write(mc.readBlock(b)) }
                }
            }
        } finally {
            runCatching { mc.close() }
        }
        val f = mutableListOf<Field>()
        f += Field("Τύπος", when (mc.type) { MifareClassic.TYPE_CLASSIC -> "Classic"; MifareClassic.TYPE_PLUS -> "Plus"; MifareClassic.TYPE_PRO -> "Pro"; else -> "Άγνωστος" } + " · ${mc.size} bytes", "MIFARE")
        f += Field("Τομείς", "${mc.sectorCount} συνολικά · $open ανοιχτοί · ${locked.size} κλειδωμένοι", "MIFARE")
        if (locked.isNotEmpty()) f += Field("Κλειδωμένοι τομείς", locked.joinToString(", "), "MIFARE")
        return f to mem.toByteArray()
    }

    // ---------------------------------------------------------- ISO 15693
    private fun readNfcV(tag: Tag): Pair<List<Field>, ByteArray> {
        val v = NfcV.get(tag)
        v.connect()
        val f = mutableListOf<Field>()
        val mem = ByteArrayOutputStream()
        try {
            val id = tag.id
            // Get System Information (addressed)
            runCatching {
                val r = v.transceive(byteArrayOf(0x22, 0x2B) + id)
                if (r.isNotEmpty() && r[0].toInt() == 0) {
                    val info = r[1].toInt()
                    var i = 10
                    if (info and 0x01 != 0) { f += Field("DSFID", "%02X".format(r[i].toInt() and 0xFF), "NFC-V"); i++ }
                    if (info and 0x02 != 0) { f += Field("AFI", "%02X".format(r[i].toInt() and 0xFF), "NFC-V"); i++ }
                    if (info and 0x04 != 0) {
                        val blocks = (r[i].toInt() and 0xFF) + 1
                        val size = (r[i + 1].toInt() and 0x1F) + 1
                        f += Field("Μνήμη", "$blocks μπλοκ × $size bytes", "NFC-V"); i += 2
                    }
                    if (info and 0x08 != 0) f += Field("IC reference", "%02X".format(r[i].toInt() and 0xFF), "NFC-V")
                }
            }
            for (b in 0 until 256) {
                val r = try { v.transceive(byteArrayOf(0x22, 0x20) + id + byteArrayOf(b.toByte())) } catch (e: Exception) { null } ?: break
                if (r.isEmpty() || r[0].toInt() != 0) break
                mem.write(r, 1, r.size - 1)
            }
        } finally {
            runCatching { v.close() }
        }
        f += Field("Αναγνώσιμη μνήμη", "${mem.size()} bytes", "NFC-V")
        return f to mem.toByteArray()
    }

    // ---------------------------------------------------------- έξυπνη κάρτα: EF.DIR (2F00) και EF.ATR (2F01)
    private fun readSmartCard(iso: IsoDep): Pair<List<Field>, List<RawFile>> {
        if (!iso.isConnected) iso.connect()
        val f = mutableListOf<Field>()
        val raws = mutableListOf<RawFile>()
        fun ok(r: ByteArray) = r.size >= 2 && r[r.size - 2] == 0x90.toByte() && r[r.size - 1] == 0x00.toByte()
        // Επιστροφή στο κύριο αρχείο (MF)
        runCatching { iso.transceive(byteArrayOf(0x00, 0xA4.toByte(), 0x00, 0x0C, 0x02, 0x3F, 0x00)) }
        for ((fid, name) in listOf(0x2F00 to "EF.DIR", 0x2F01 to "EF.ATR/INFO")) {
            val sel = runCatching {
                iso.transceive(byteArrayOf(0x00, 0xA4.toByte(), 0x02, 0x0C, 0x02, (fid shr 8).toByte(), fid.toByte()))
            }.getOrNull() ?: continue
            if (!ok(sel)) continue
            val data = ByteArrayOutputStream()
            // Πρώτα ως εγγραφές (EF.DIR συνήθως linear record), αλλιώς ως binary
            for (rec in 1..20) {
                val r = runCatching { iso.transceive(byteArrayOf(0x00, 0xB2.toByte(), rec.toByte(), 0x04, 0x00)) }.getOrNull() ?: break
                if (!ok(r)) break
                data.write(r, 0, r.size - 2)
            }
            if (data.size() == 0) {
                val r = runCatching { iso.transceive(byteArrayOf(0x00, 0xB0.toByte(), 0x00, 0x00, 0x00)) }.getOrNull()
                if (r != null && ok(r)) data.write(r, 0, r.size - 2)
            }
            val bytes = data.toByteArray()
            if (bytes.isEmpty()) continue
            raws += RawFile(name, "Δημόσιο αρχείο της κάρτας", bytes)
            if (fid == 0x2F00) {
                Tlv.parse(bytes).filter { it.tag == 0x61 }.forEachIndexed { i, app ->
                    val aid = app.children.firstOrNull { it.tag == 0x4F }?.value
                    val label = app.children.firstOrNull { it.tag == 0x50 }?.value?.let { Tlv.printable(it) }
                    f += Field("Εφαρμογή ${i + 1}", listOfNotNull(label, aid?.let { "AID " + Tlv.hex(it, "") + knownAid(Tlv.hex(it, "")) }).joinToString(" · "), "EF.DIR")
                }
            }
        }
        return f to raws
    }

    private fun knownAid(aid: String): String = when {
        aid.startsWith("E80704007F00070302") -> " (γερμανική eID)"
        aid.startsWith("A000000247") -> " (ICAO eMRTD)"
        aid.startsWith("A000000063") -> " (PKCS#15)"
        aid.startsWith("A0000000") -> " (εφαρμογή πληρωμών/διεθνής)"
        aid.startsWith("D276000085") -> " (NFC Forum Type 4)"
        aid.startsWith("A000000397") -> " (Microsoft PIV)"
        aid.startsWith("A000000308") -> " (PIV)"
        aid.startsWith("D27600012401") -> " (OpenPGP)"
        aid.startsWith("A0000006472F0001") -> " (FIDO U2F)"
        else -> ""
    }

    private fun guessNfcA(sak: Int, atqa: ByteArray): String = when (sak) {
        0x00 -> "MIFARE Ultralight / NTAG"
        0x08, 0x88 -> "MIFARE Classic 1K"
        0x09 -> "MIFARE Mini"
        0x18 -> "MIFARE Classic 4K"
        0x10, 0x11 -> "MIFARE Plus"
        0x20 -> if (atqa.firstOrNull() == 0x44.toByte() || atqa.firstOrNull() == 0x04.toByte()) "ISO 14443-4 (π.χ. DESFire, έξυπνη κάρτα)" else "ISO 14443-4"
        0x28, 0x38 -> "Κάρτα ISO 14443-4 με εξομοίωση MIFARE Classic"
        else -> "Άγνωστο (SAK %02X)".format(sak)
    }

    private fun icManufacturer(id: ByteArray): String {
        // ISO 15693 UID: byte 6 (από το τέλος) = κωδικός κατασκευαστή (ISO 7816-6)
        val code = if (id.size >= 2) id[id.size - 2].toInt() and 0xFF else -1
        return when (code) {
            0x04 -> "NXP"; 0x07 -> "Texas Instruments"; 0x02 -> "STMicroelectronics"; 0x16 -> "EM Microelectronic"
            0x05 -> "Infineon"; 0x08 -> "Fujitsu"; 0x1F -> "Melexis"; else -> if (code >= 0) "Κωδικός %02X".format(code) else "—"
        }
    }
}
