package gr.nfcreader.app.ui

import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Paint
import android.graphics.Rect
import android.graphics.Typeface
import android.graphics.pdf.PdfDocument
import android.net.Uri
import gr.nfcreader.app.nfc.Check
import gr.nfcreader.app.nfc.CheckResult
import gr.nfcreader.app.nfc.Field
import gr.nfcreader.app.nfc.ReadResult
import gr.nfcreader.app.nfc.Section
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * Εξαγωγή αποτελέσματος σε κείμενο ή PDF. Γίνεται ΜΟΝΟ όταν το ζητήσει ο χρήστης· το αρχείο αποθηκεύεται
 * όπου επιλέξει εκείνος (Storage Access Framework), η εφαρμογή δεν κρατά αντίγραφο.
 */
object Export {
    private sealed interface Line {
        data class Title(val text: String) : Line
        data class Heading(val text: String) : Line
        data class Kv(val label: String, val value: String) : Line
        data class Plain(val text: String) : Line
        data class Mono(val text: String) : Line
        data class Img(val title: String, val bitmap: Bitmap) : Line
    }

    private fun checkWord(c: CheckResult) = when (c.status) {
        Check.PASSED -> "Επιτυχία"; Check.FAILED -> "Αποτυχία"
        Check.NOT_AVAILABLE -> "Δεν υποστηρίζεται"; Check.NOT_CHECKED -> "Δεν ελέγχθηκε"
    }

    private fun lines(r: ReadResult, includeRaw: Boolean): List<Line> {
        val out = mutableListOf<Line>()
        fun fields(fs: List<Field>) = fs.forEach { out += Line.Kv(it.label + " [" + it.source + "]", it.value) }
        fun sections(ss: List<Section>) = ss.forEach { s ->
            out += Line.Heading(s.title); fields(s.fields); if (s.note.isNotBlank()) out += Line.Plain(s.note)
        }
        val stamp = SimpleDateFormat("dd/MM/yyyy HH:mm", Locale.ROOT).format(Date())
        when (r) {
            is ReadResult.Mrtd -> {
                out += Line.Title(r.documentType)
                out += Line.Plain("Ανάγνωση: $stamp · Πρόσβαση: ${r.accessProtocol}")
                r.photo?.let { out += Line.Img("Φωτογραφία κατόχου", it) }
                out += Line.Heading("Στοιχεία από το chip"); fields(r.fields)
                r.signatureImage?.let { out += Line.Img("Υπογραφή κατόχου", it) }
                r.images.forEach { out += Line.Img(it.title, it.bitmap) }
                out += Line.Heading("Αυθεντικότητα")
                listOf("Ακεραιότητα δεδομένων" to r.integrity, "Ψηφιακή υπογραφή (SOD)" to r.sodSignature,
                    "Αρχή πιστοποίησης χώρας (CSCA)" to r.cscaChain, "Chip Authentication" to r.chipAuth,
                    "Active Authentication" to r.activeAuth).forEach { (t, c) -> out += Line.Kv(t, checkWord(c) + if (c.detail.isNotBlank()) " – " + c.detail else "") }
                if (r.mrzText.isNotBlank()) { out += Line.Heading("Ζώνη MRZ"); out += Line.Mono(r.mrzText) }
                sections(r.sections)
                out += Line.Heading("Ομάδες δεδομένων"); r.dataGroups.forEach { out += Line.Plain("• $it") }
                r.warnings.forEach { out += Line.Plain("• $it") }
                if (includeRaw) r.rawFiles.forEach { out += Line.Heading("${it.name} – ${it.description} (${it.bytes.size} bytes)"); out += Line.Mono(if (gr.nfcreader.app.nfc.TagNames.isTlv(it.bytes)) gr.nfcreader.app.nfc.TagNames.tree(it.bytes, maxLines = 150) else gr.nfcreader.app.nfc.Tlv.dump(it.bytes, 2048)) }
            }
            is ReadResult.PaymentCard -> {
                out += Line.Title(r.scheme)
                out += Line.Plain("Ανάγνωση: $stamp")
                out += Line.Kv("Αριθμός κάρτας (καλυμμένος)", r.maskedPan)
                out += Line.Kv("Λήξη", r.expiry ?: "—")
                out += Line.Kv("Κάτοχος", r.holder ?: "Δεν είναι αποθηκευμένος στο chip")
                r.applications.forEach { out += Line.Kv("Εφαρμογή", it) }
                r.pinTriesLeft?.let { out += Line.Kv("Υπόλοιπες προσπάθειες PIN", it.toString()) }
                if (r.transactions.isNotEmpty()) { out += Line.Heading("Συναλλαγές"); r.transactions.forEach { out += Line.Plain(it) } }
                sections(r.sections)
                r.notes.forEach { out += Line.Plain("• $it") }
            }
            is ReadResult.Unsupported -> {
                out += Line.Title(r.title)
                out += Line.Plain("Ανάγνωση: $stamp")
                out += Line.Plain(r.reason)
                out += Line.Kv("Τεχνολογίες", r.techs.joinToString(", "))
                r.uid?.let { out += Line.Kv("UID", it) }
                fields(r.technical)
                sections(r.sections)
                if (includeRaw) r.rawFiles.forEach { out += Line.Heading("${it.name} – ${it.description} (${it.bytes.size} bytes)"); out += Line.Mono(if (gr.nfcreader.app.nfc.TagNames.isTlv(it.bytes)) gr.nfcreader.app.nfc.TagNames.tree(it.bytes, maxLines = 150) else gr.nfcreader.app.nfc.Tlv.dump(it.bytes, 2048)) }
            }
        }
        out += Line.Plain("Δημιουργήθηκε από την εφαρμογή «Έγγραφα NFC» (τοπική ανάγνωση, χωρίς internet).")
        return out
    }

    fun toText(r: ReadResult): String = buildString {
        lines(r, includeRaw = false).forEach { l ->
            when (l) {
                is Line.Title -> append(l.text.uppercase()).append("\n\n")
                is Line.Heading -> append("\n== ").append(l.text).append(" ==\n")
                is Line.Kv -> append(l.label).append(": ").append(l.value).append('\n')
                is Line.Plain -> append(l.text).append('\n')
                is Line.Mono -> append(l.text).append('\n')
                is Line.Img -> append("[").append(l.title).append("]\n")
            }
        }
    }

    /** Γράφει PDF A4 στο uri που επέλεξε ο χρήστης. */
    fun writePdf(context: Context, uri: Uri, r: ReadResult) {
        val pageW = 595; val pageH = 842; val margin = 40f
        val width = pageW - 2 * margin
        val doc = PdfDocument()
        val title = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 18f; typeface = Typeface.DEFAULT_BOLD; color = Color.rgb(13, 71, 161) }
        val heading = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 13f; typeface = Typeface.DEFAULT_BOLD; color = Color.rgb(13, 71, 161) }
        val label = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 8.5f; color = Color.GRAY }
        val body = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 10.5f; color = Color.BLACK }
        val mono = Paint(Paint.ANTI_ALIAS_FLAG).apply { textSize = 7f; typeface = Typeface.MONOSPACE; color = Color.DKGRAY }

        var pageNo = 0
        var page: PdfDocument.Page? = null
        var y = 0f
        fun newPage() {
            page?.let { doc.finishPage(it) }
            pageNo++
            page = doc.startPage(PdfDocument.PageInfo.Builder(pageW, pageH, pageNo).create())
            y = margin
        }
        fun ensure(h: Float) { if (page == null || y + h > pageH - margin) newPage() }
        fun text(t: String, p: Paint, gapAfter: Float = 2f) {
            for (para in t.split('\n')) {
                var rest = para
                if (rest.isEmpty()) { ensure(p.textSize); y += p.textSize; continue }
                while (rest.isNotEmpty()) {
                    val n = p.breakText(rest, true, width, null).coerceAtLeast(1)
                    var cut = n
                    if (n < rest.length) { val sp = rest.lastIndexOf(' ', n); if (sp > n / 2) cut = sp + 1 }
                    ensure(p.textSize * 1.3f)
                    y += p.textSize
                    page!!.canvas.drawText(rest.substring(0, cut).trimEnd(), margin, y, p)
                    y += p.textSize * 0.3f
                    rest = rest.substring(cut)
                }
            }
            y += gapAfter
        }
        newPage()
        for (l in lines(r, includeRaw = true)) {
            when (l) {
                is Line.Title -> text(l.text, title, 6f)
                is Line.Heading -> { y += 8f; text(l.text, heading, 3f) }
                is Line.Kv -> { text(l.label, label, 0f); text(l.value, body, 4f) }
                is Line.Plain -> text(l.text, body, 3f)
                is Line.Mono -> text(l.text, mono, 4f)
                is Line.Img -> {
                    val maxW = 180f; val maxH = 220f
                    val s = minOf(maxW / l.bitmap.width, maxH / l.bitmap.height)
                    val w = l.bitmap.width * s; val h = l.bitmap.height * s
                    text(l.title, label, 2f)
                    ensure(h + 6f)
                    page!!.canvas.drawBitmap(l.bitmap, null, Rect(margin.toInt(), y.toInt(), (margin + w).toInt(), (y + h).toInt()), null)
                    y += h + 8f
                }
            }
        }
        page?.let { doc.finishPage(it) }
        try {
            context.contentResolver.openOutputStream(uri)?.use { doc.writeTo(it) } ?: error("Δεν άνοιξε το αρχείο")
        } finally {
            doc.close()
        }
    }
}
