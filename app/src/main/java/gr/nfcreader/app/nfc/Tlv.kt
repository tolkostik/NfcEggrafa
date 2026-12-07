package gr.nfcreader.app.nfc

/** Απλός αναλυτής BER-TLV (ISO 7816-4 / EMV / ICAO) και βοηθητικά για hex. */
object Tlv {
    class Node(val tag: Int, val value: ByteArray, val children: List<Node>) {
        val tagHex: String get() = if (tag > 0xFFFF) "%06X".format(tag) else if (tag > 0xFF) "%04X".format(tag) else "%02X".format(tag)
        val constructed: Boolean get() = children.isNotEmpty()
    }

    fun parse(data: ByteArray, from: Int = 0, to: Int = data.size, depth: Int = 0): List<Node> {
        val out = ArrayList<Node>()
        var i = from
        while (i < to) {
            val b0 = data[i].toInt() and 0xFF
            if (b0 == 0x00 || b0 == 0xFF) { i++; continue } // padding
            var tag = b0
            val constructed = (b0 and 0x20) != 0
            i++
            if ((b0 and 0x1F) == 0x1F) {
                do {
                    if (i >= to) return out
                    val b = data[i++].toInt() and 0xFF
                    tag = (tag shl 8) or b
                } while ((b and 0x80) != 0 && tag <= 0xFFFFFF)
            }
            if (i >= to) return out
            var len = data[i++].toInt() and 0xFF
            if (len == 0x80) return out // αόριστο μήκος: δεν υποστηρίζεται
            if (len > 0x80) {
                val n = len and 0x7F
                if (n > 3 || i + n > to) return out
                len = 0
                repeat(n) { len = (len shl 8) or (data[i++].toInt() and 0xFF) }
            }
            if (len < 0 || i + len > to) return out
            val value = data.copyOfRange(i, i + len)
            val kids = if (constructed && depth < 12) parse(data, i, i + len, depth + 1) else emptyList()
            out += Node(tag, value, kids)
            i += len
        }
        return out
    }

    /** Όλοι οι κόμβοι (με αναδρομή), με τη σειρά που εμφανίζονται. */
    fun flatten(nodes: List<Node>): List<Node> = nodes.flatMap { listOf(it) + flatten(it.children) }

    fun hex(b: ByteArray?, sep: String = " "): String = b?.joinToString(sep) { "%02X".format(it) } ?: ""

    /** Κείμενο αν όλα τα bytes είναι εκτυπώσιμα (ASCII ή UTF-8), αλλιώς null. */
    fun printable(b: ByteArray): String? {
        if (b.isEmpty()) return null
        val s = runCatching { String(b, Charsets.UTF_8) }.getOrNull() ?: return null
        if (s.contains('�')) return null
        val ok = s.all { it == '\n' || it == '\r' || it == '\t' || (!it.isISOControl()) }
        return if (ok && s.isNotBlank()) s.trim() else null
    }

    /** Hex dump τύπου «0000  00 11 22 …  |..."|», με όριο μεγέθους. */
    fun dump(b: ByteArray, max: Int = 4096): String {
        val sb = StringBuilder()
        val n = minOf(b.size, max)
        var off = 0
        while (off < n) {
            val end = minOf(off + 16, n)
            sb.append("%04X  ".format(off))
            for (k in off until off + 16) sb.append(if (k < end) "%02X ".format(b[k]) else "   ")
            sb.append(" |")
            for (k in off until end) {
                val c = b[k].toInt() and 0xFF
                sb.append(if (c in 0x20..0x7E) c.toChar() else '.')
            }
            sb.append("|\n")
            off = end
        }
        if (b.size > max) sb.append("… (εμφανίζονται ${max} από ${b.size} bytes)")
        return sb.toString().trimEnd()
    }
}
