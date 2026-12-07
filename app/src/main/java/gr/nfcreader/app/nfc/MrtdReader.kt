package gr.nfcreader.app.nfc

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.nfc.tech.IsoDep
import com.gemalto.jp2.JP2Decoder
import net.sf.scuba.smartcards.CardService
import net.sf.scuba.smartcards.CardServiceException
import org.jmrtd.AccessKeySpec
import org.jmrtd.BACKey
import org.jmrtd.PACEKeySpec
import org.jmrtd.PassportService
import org.jmrtd.lds.ActiveAuthenticationInfo
import org.jmrtd.lds.CardAccessFile
import org.jmrtd.lds.ChipAuthenticationInfo
import org.jmrtd.lds.ChipAuthenticationPublicKeyInfo
import org.jmrtd.lds.PACEInfo
import org.jmrtd.lds.SODFile
import org.jmrtd.lds.SecurityInfo
import org.jmrtd.lds.icao.DG11File
import org.jmrtd.lds.icao.DG12File
import org.jmrtd.lds.icao.DG14File
import org.jmrtd.lds.icao.DG15File
import org.jmrtd.lds.icao.DG1File
import org.jmrtd.lds.icao.DG2File
import org.jmrtd.lds.icao.DG7File
import org.jmrtd.lds.icao.MRZInfo
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey

/**
 * Ανάγνωση ηλεκτρονικού διαβατηρίου / ταυτότητας κατά ICAO Doc 9303.
 *
 *  1. Πρόσβαση: PACE (με CAN ή MRZ) όπου υποστηρίζεται, αλλιώς BAC (με MRZ).
 *  2. Ανάγνωση: DG1 (MRZ), DG2 (φωτογραφία), DG7 (υπογραφή), DG11/DG12 (πρόσθετα στοιχεία), DG14/DG15, SOD.
 *  3. Έλεγχοι: Passive Authentication (hash κάθε DG + υπογραφή SOD + αλυσίδα έως CSCA χώρας),
 *     Chip Authentication (DG14, κατά κλωνοποίησης), Active Authentication (DG15).
 *
 * Τα DG3/DG4 (δακτυλικά αποτυπώματα/ίριδα) προστατεύονται με EAC και ΔΕΝ διαβάζονται: χρειάζονται
 * πιστοποιητικό από κρατική αρχή.
 */
class MrtdReader(
    private val context: Context,
    private val progress: (String, Float) -> Unit,
) {
    private val warnings = mutableListOf<String>()

    fun read(isoDep: IsoDep, key: AccessKey): ReadResult.Mrtd {
        isoDep.timeout = 15_000
        val cardService = CardService.getInstance(isoDep)
        cardService.open()
        val service = PassportService(
            cardService, PassportService.NORMAL_MAX_TRANCEIVE_LENGTH, PassportService.DEFAULT_MAX_BLOCKSIZE, false, false,
        )
        service.open()

        // ---------------------------------------------------------------- 1. πρόσβαση
        progress("Ασφαλής σύνδεση με το chip…", 0.05f)
        var protocol = ""
        var paceOk = false
        val paceKey: AccessKeySpec = when (key) {
            is AccessKey.Can -> PACEKeySpec.createCANKey(key.can)
            is AccessKey.Mrz -> BACKey(key.documentNumber, key.birthDate, key.expiryDate)
        }
        var paceError: Exception? = null
        try {
            val cardAccess = CardAccessFile(service.getInputStream(PassportService.EF_CARD_ACCESS))
            val paceInfos = cardAccess.securityInfos.filterIsInstance<PACEInfo>()
            for (info in paceInfos) {
                try {
                    service.doPACE(paceKey, info.objectIdentifier, PACEInfo.toParameterSpec(info.parameterId), null)
                    paceOk = true
                    protocol = "PACE (" + (if (key is AccessKey.Can) "CAN" else "MRZ") + ")"
                    break
                } catch (e: Exception) {
                    paceError = e
                }
            }
        } catch (e: Exception) {
            // Χωρίς EF.CardAccess: το έγγραφο δεν υποστηρίζει PACE → BAC
        }
        service.sendSelectApplet(paceOk)
        if (!paceOk) {
            if (key !is AccessKey.Mrz) {
                throw AccessDenied(
                    if (paceError != null) "Το chip απέρριψε το CAN. Ελέγξτε τον 6ψήφιο αριθμό στην κάρτα."
                    else "Αυτό το έγγραφο δεν δέχεται CAN. Δώστε τα στοιχεία MRZ (αριθμός, γέννηση, λήξη) ή σαρώστε τη ζώνη MRZ."
                )
            }
            try {
                service.doBAC(BACKey(key.documentNumber, key.birthDate, key.expiryDate))
                protocol = "BAC (MRZ)"
            } catch (e: CardServiceException) {
                throw AccessDenied("Το chip απέρριψε τα στοιχεία MRZ. Ελέγξτε αριθμό εγγράφου, ημερομηνία γέννησης και λήξης.")
            }
        }

        // ---------------------------------------------------------------- 2. ανάγνωση
        progress("Ανάγνωση στοιχείων (DG1)…", 0.15f)
        val sodBytes = readFile(service, PassportService.EF_SOD) ?: throw IllegalStateException("Δεν διαβάστηκε το SOD")
        val sod = SODFile(ByteArrayInputStream(sodBytes))
        val hashes = sod.dataGroupHashes
        val present = hashes.keys.sorted()

        val raw = HashMap<Int, ByteArray>()
        fun dg(n: Int, fid: Short, label: String, p: Float): ByteArray? {
            if (n !in present) return null
            progress(label, p)
            return readFile(service, fid)?.also { raw[n] = it }
        }
        val dg1 = dg(1, PassportService.EF_DG1, "Ανάγνωση στοιχείων (DG1)…", 0.2f) ?: throw IllegalStateException("Δεν διαβάστηκε το DG1")
        val dg11 = dg(11, PassportService.EF_DG11, "Πρόσθετα στοιχεία (DG11)…", 0.3f)
        val dg12 = dg(12, PassportService.EF_DG12, "Στοιχεία έκδοσης (DG12)…", 0.35f)
        val dg14 = dg(14, PassportService.EF_DG14, "Πληροφορίες ασφαλείας (DG14)…", 0.4f)
        val dg15 = dg(15, PassportService.EF_DG15, "Κλειδί Active Authentication (DG15)…", 0.42f)
        val dg2 = dg(2, PassportService.EF_DG2, "Φωτογραφία (DG2) – κρατήστε ακίνητο…", 0.5f)
        val dg7 = dg(7, PassportService.EF_DG7, "Υπογραφή (DG7)…", 0.8f)

        val mrz = DG1File(ByteArrayInputStream(dg1)).mrzInfo
        val fields = mutableListOf<Field>()
        addMrzFields(mrz, fields)
        dg11?.let { runCatching { addDg11(DG11File(ByteArrayInputStream(it)), fields) }.onFailure { warnings += "Το DG11 δεν αναλύθηκε." } }
        dg12?.let { runCatching { addDg12(DG12File(ByteArrayInputStream(it)), fields) }.onFailure { warnings += "Το DG12 δεν αναλύθηκε." } }

        var photo: Bitmap? = null
        var photoNote: String? = null
        dg2?.let {
            runCatching {
                val infos = DG2File(ByteArrayInputStream(it)).faceInfos.flatMap { f -> f.faceImageInfos }
                val img = infos.firstOrNull()
                if (img != null) {
                    val bytes = readAll(img.imageInputStream, img.imageLength)
                    photo = decodeImage(img.mimeType, bytes)
                    if (photo == null) photoNote = "Η φωτογραφία είναι σε μορφή ${img.mimeType} που δεν μπορεί να εμφανιστεί."
                }
            }.onFailure { photoNote = "Η φωτογραφία δεν αναλύθηκε." }
        }
        var signature: Bitmap? = null
        dg7?.let {
            runCatching {
                val img = DG7File(ByteArrayInputStream(it)).images.firstOrNull()
                if (img != null) signature = decodeImage(img.mimeType, readAll(img.imageInputStream, img.imageLength))
            }
        }
        if (3 in present || 4 in present) {
            warnings += "Το chip περιέχει βιομετρικά (δακτυλικά αποτυπώματα/ίριδα, DG3/DG4). Προστατεύονται με EAC και διαβάζονται μόνο από εξουσιοδοτημένες αρχές."
        }

        // ---------------------------------------------------------------- 3. έλεγχοι
        progress("Έλεγχος Chip Authentication…", 0.88f)
        val chipAuth = chipAuthentication(service, dg14)
        progress("Έλεγχος Active Authentication…", 0.92f)
        val activeAuth = activeAuthentication(service, dg15, dg14)
        progress("Έλεγχος ψηφιακής υπογραφής…", 0.95f)
        val integrity = checkHashes(sod, raw)
        val (sodSig, chain) = Authenticity.verifySod(context, sod, sodBytes)

        val docType = when {
            mrz.documentCode.startsWith("P") -> "Διαβατήριο"
            mrz.documentCode.startsWith("I") || mrz.documentCode.startsWith("A") || mrz.documentCode.startsWith("C") ->
                if (mrz.documentCode.startsWith("I")) "Δελτίο ταυτότητας" else "Έγγραφο ταυτοποίησης / άδεια"
            else -> "Έγγραφο ICAO (${mrz.documentCode.trim()})"
        }
        progress("Ολοκληρώθηκε", 1f)
        return ReadResult.Mrtd(
            documentType = docType,
            fields = fields,
            photo = photo,
            photoNote = photoNote,
            signatureImage = signature,
            accessProtocol = protocol,
            dataGroups = present.map { "DG$it" + if (it in raw) " ✓" else if (it == 3 || it == 4) " (προστατευμένο)" else "" },
            integrity = integrity,
            sodSignature = sodSig,
            cscaChain = chain,
            chipAuth = chipAuth,
            activeAuth = activeAuth,
            warnings = warnings,
        )
    }

    // ---------------------------------------------------------------- πεδία
    private fun addMrzFields(m: MRZInfo, f: MutableList<Field>) {
        val surname = m.primaryIdentifier.replace('<', ' ').trim()
        val given = m.secondaryIdentifier.replace('<', ' ').trim().replace(Regex("\\s+"), " ")
        f += Field("Επώνυμο", surname, "DG1")
        f += Field("Όνομα", given, "DG1")
        f += Field("Ημερομηνία γέννησης", DateUtil.yyMMddToDisplay(m.dateOfBirth, false) ?: "—", "DG1")
        f += Field("Φύλο", when (m.gender?.toString()) { "MALE" -> "Άνδρας"; "FEMALE" -> "Γυναίκα"; else -> "Μη καθορισμένο" }, "DG1")
        f += Field("Εθνικότητα", country(m.nationality), "DG1")
        f += Field("Αριθμός εγγράφου", m.documentNumber.replace("<", ""), "DG1")
        f += Field("Ημερομηνία λήξης", DateUtil.yyMMddToDisplay(m.dateOfExpiry, true) ?: "—", "DG1")
        f += Field("Χώρα έκδοσης", country(m.issuingState), "DG1")
        f += Field("Κωδικός εγγράφου", m.documentCode.replace("<", ""), "DG1")
        runCatching { m.personalNumber }.getOrNull()?.replace("<", "")?.takeIf { it.isNotBlank() }?.let {
            f += Field("Προσωπικός αριθμός / προαιρετικά δεδομένα", it, "DG1")
        }
    }

    private fun addDg11(d: DG11File, f: MutableList<Field>) {
        d.nameOfHolder?.takeIf { it.isNotBlank() }?.let { f += Field("Πλήρες όνομα (στο chip)", it.replace("<<", ", ").replace('<', ' '), "DG11") }
        d.otherNames?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { f += Field("Άλλα ονόματα", it.joinToString("; ").replace('<', ' '), "DG11") }
        d.personalNumber?.takeIf { it.isNotBlank() }?.let { f += Field("Προσωπικός αριθμός", it, "DG11") }
        d.fullDateOfBirth?.takeIf { it.isNotBlank() }?.let { f += Field("Πλήρης ημερομηνία γέννησης", DateUtil.yyyyMMddToDisplay(it) ?: it, "DG11") }
        d.placeOfBirth?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { f += Field("Τόπος γέννησης", it.joinToString(", ").replace('<', ' '), "DG11") }
        d.permanentAddress?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { f += Field("Διεύθυνση", it.joinToString(", ").replace('<', ' '), "DG11") }
        d.telephone?.takeIf { it.isNotBlank() }?.let { f += Field("Τηλέφωνο", it, "DG11") }
        d.profession?.takeIf { it.isNotBlank() }?.let { f += Field("Επάγγελμα", it, "DG11") }
        d.title?.takeIf { it.isNotBlank() }?.let { f += Field("Τίτλος", it, "DG11") }
        d.personalSummary?.takeIf { it.isNotBlank() }?.let { f += Field("Σύνοψη", it, "DG11") }
        d.otherValidTDNumbers?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { f += Field("Άλλα έγκυρα έγγραφα", it.joinToString(", "), "DG11") }
        d.custodyInformation?.takeIf { it.isNotBlank() }?.let { f += Field("Πληροφορίες επιμέλειας", it, "DG11") }
    }

    private fun addDg12(d: DG12File, f: MutableList<Field>) {
        d.issuingAuthority?.takeIf { it.isNotBlank() }?.let { f += Field("Εκδούσα αρχή", it, "DG12") }
        d.dateOfIssue?.takeIf { it.isNotBlank() }?.let { f += Field("Ημερομηνία έκδοσης", DateUtil.yyyyMMddToDisplay(it) ?: it, "DG12") }
        d.namesOfOtherPersons?.filter { it.isNotBlank() }?.takeIf { it.isNotEmpty() }?.let { f += Field("Άλλα πρόσωπα", it.joinToString("; "), "DG12") }
        d.endorsementsAndObservations?.takeIf { it.isNotBlank() }?.let { f += Field("Παρατηρήσεις", it, "DG12") }
        d.taxOrExitRequirements?.takeIf { it.isNotBlank() }?.let { f += Field("Φορολογικές απαιτήσεις / έξοδος", it, "DG12") }
        d.dateAndTimeOfPersonalization?.takeIf { it.isNotBlank() }?.let { f += Field("Ημ/νία προσωποποίησης", it, "DG12") }
        d.personalizationSystemSerialNumber?.takeIf { it.isNotBlank() }?.let { f += Field("Σειριακός αριθμός συστήματος", it, "DG12") }
    }

    // ---------------------------------------------------------------- έλεγχοι
    private fun checkHashes(sod: SODFile, raw: Map<Int, ByteArray>): CheckResult {
        return try {
            val md = MessageDigest.getInstance(sod.digestAlgorithm)
            val bad = mutableListOf<Int>()
            raw.forEach { (n, bytes) ->
                val expected = sod.dataGroupHashes[n]
                if (expected == null || !md.digest(bytes).contentEquals(expected)) bad += n
            }
            if (bad.isEmpty()) CheckResult(Check.PASSED, "Τα ${raw.size} αρχεία που διαβάστηκαν ταιριάζουν με τα αποτυπώματα του SOD (${sod.digestAlgorithm}).")
            else CheckResult(Check.FAILED, "Δεν ταιριάζουν: " + bad.joinToString { "DG$it" } + ". Τα δεδομένα μπορεί να έχουν αλλοιωθεί.")
        } catch (e: Exception) {
            CheckResult(Check.FAILED, "Ο έλεγχος δεν ολοκληρώθηκε: ${e.message}")
        }
    }

    private fun chipAuthentication(service: PassportService, dg14: ByteArray?): CheckResult {
        if (dg14 == null) return CheckResult(Check.NOT_AVAILABLE, "Το έγγραφο δεν έχει DG14 (Chip Authentication).")
        return try {
            val infos = DG14File(ByteArrayInputStream(dg14)).securityInfos
            val keys = infos.filterIsInstance<ChipAuthenticationPublicKeyInfo>()
            if (keys.isEmpty()) return CheckResult(Check.NOT_AVAILABLE, "Δεν υπάρχει δημόσιο κλειδί Chip Authentication.")
            val caInfos = infos.filterIsInstance<ChipAuthenticationInfo>()
            var last: Exception? = null
            for (pk in keys) {
                val oid = caInfos.firstOrNull { it.keyId == null || pk.keyId == null || it.keyId == pk.keyId }?.objectIdentifier
                    ?: if (pk.subjectPublicKey is ECPublicKey) SecurityInfo.ID_CA_ECDH_3DES_CBC_CBC else SecurityInfo.ID_CA_DH_3DES_CBC_CBC
                try {
                    service.doEACCA(pk.keyId, oid, pk.objectIdentifier, pk.subjectPublicKey)
                    return CheckResult(Check.PASSED, "Το chip απέδειξε ότι έχει το ιδιωτικό κλειδί του (όχι αντίγραφο).")
                } catch (e: Exception) {
                    last = e
                }
            }
            CheckResult(Check.FAILED, "Το chip δεν πέρασε το Chip Authentication: ${last?.message ?: ""}")
        } catch (e: Exception) {
            CheckResult(Check.FAILED, "Σφάλμα: ${e.message}")
        }
    }

    private fun activeAuthentication(service: PassportService, dg15: ByteArray?, dg14: ByteArray?): CheckResult {
        if (dg15 == null) return CheckResult(Check.NOT_AVAILABLE, "Το έγγραφο δεν έχει DG15 (Active Authentication).")
        return try {
            val publicKey = DG15File(ByteArrayInputStream(dg15)).publicKey
            val aaInfo = dg14?.let { runCatching { DG14File(ByteArrayInputStream(it)).securityInfos.filterIsInstance<ActiveAuthenticationInfo>().firstOrNull() }.getOrNull() }
            val challenge = ByteArray(8).also { SecureRandom().nextBytes(it) }
            val result = service.doAA(publicKey, "SHA-1", "SHA1WithRSA/ISO9796-2", challenge)
            val ok = Authenticity.verifyAA(publicKey, challenge, result.response, aaInfo?.signatureAlgorithmOID)
            if (ok) CheckResult(Check.PASSED, "Το chip υπέγραψε σωστά τυχαία πρόκληση (όχι αντίγραφο).")
            else CheckResult(Check.FAILED, "Η υπογραφή του chip δεν επαληθεύτηκε.")
        } catch (e: Exception) {
            CheckResult(Check.FAILED, "Σφάλμα: ${e.message}")
        }
    }

    // ---------------------------------------------------------------- βοηθητικά
    private fun readFile(service: PassportService, fid: Short): ByteArray? = try {
        service.getInputStream(fid).use { it.readBytes() }
    } catch (e: Exception) {
        warnings += "Το αρχείο 0x%04X δεν διαβάστηκε (${e.message}).".format(fid)
        null
    }

    private fun readAll(input: InputStream, length: Int): ByteArray {
        val out = ByteArrayOutputStream(maxOf(length, 1024))
        val buf = ByteArray(8192)
        while (true) {
            val n = input.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
            if (length > 0 && out.size() >= length) break
        }
        return out.toByteArray()
    }

    private fun decodeImage(mime: String?, bytes: ByteArray): Bitmap? {
        val m = mime?.lowercase().orEmpty()
        return try {
            if (m.contains("jp2") || m.contains("jpeg2000") || isJp2(bytes)) JP2Decoder(bytes).decode()
            else BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
        } catch (e: Throwable) {
            null
        }
    }

    private fun isJp2(b: ByteArray): Boolean =
        (b.size > 12 && b[4] == 'j'.code.toByte() && b[5] == 'P'.code.toByte()) ||
            (b.size > 4 && b[0] == 0xFF.toByte() && b[1] == 0x4F.toByte() && b[2] == 0xFF.toByte() && b[3] == 0x51.toByte())

    private fun country(code: String?): String {
        val c = code?.replace("<", "")?.trim().orEmpty()
        if (c.isEmpty()) return "—"
        val name = Countries.nameGr(c)
        return if (name != null) "$name ($c)" else c
    }

    class AccessDenied(message: String) : Exception(message)
}
