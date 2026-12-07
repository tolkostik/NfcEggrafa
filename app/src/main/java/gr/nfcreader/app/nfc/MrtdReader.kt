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
import org.jmrtd.lds.TerminalAuthenticationInfo
import org.jmrtd.lds.icao.COMFile
import org.jmrtd.lds.icao.DG5File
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
        val cardAccessBytes = runCatching { service.getInputStream(PassportService.EF_CARD_ACCESS).use { it.readBytes() } }.getOrNull()
        var cardAccessInfos: Collection<SecurityInfo> = emptyList()
        try {
            val cardAccess = CardAccessFile(ByteArrayInputStream(cardAccessBytes ?: throw IllegalStateException()))
            cardAccessInfos = cardAccess.securityInfos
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
        // EF.CardSecurity (μόνο μετά από PACE, στο κύριο αρχείο): υπογεγραμμένες πληροφορίες ασφαλείας του chip
        val cardSecurityBytes = if (paceOk) runCatching { service.getInputStream(0x011D.toShort()).use { it.readBytes() } }.getOrNull() else null
        // EF.DIR (κατάλογος εφαρμογών του chip, π.χ. ψηφιακή υπογραφή) και EF.ATR/INFO, μέσα από το ασφαλές κανάλι
        val efDirBytes = if (paceOk) runCatching { service.getInputStream(0x2F00.toShort()).use { it.readBytes() } }.getOrNull() else null
        val efAtrBytes = if (paceOk) runCatching { service.getInputStream(0x2F01.toShort()).use { it.readBytes() } }.getOrNull() else null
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

        val raw = java.util.TreeMap<Int, ByteArray>()
        val comBytes = runCatching { service.getInputStream(PassportService.EF_COM).use { it.readBytes() } }.getOrNull()
        // Όλες οι ομάδες δεδομένων που δηλώνει το SOD, εκτός από DG3/DG4 (κλειδωμένα με EAC).
        // Τα μικρά πρώτα, η φωτογραφία (μεγάλη) προς το τέλος.
        val order = present.filter { it != 3 && it != 4 }.sortedBy { if (it == 2) 100 else if (it == 5 || it == 7) 50 + it else it }
        order.forEachIndexed { idx, n ->
            val p = 0.18f + 0.65f * idx / maxOf(order.size, 1)
            progress(dgTitle(n) + if (n == 2) " – κρατήστε ακίνητο…" else "…", p)
            readFile(service, (0x0100 + n).toShort())?.let { raw[n] = it }
        }
        val dg1 = raw[1] ?: throw IllegalStateException("Δεν διαβάστηκε το DG1")
        val dg2 = raw[2]; val dg5 = raw[5]; val dg7 = raw[7]; val dg11 = raw[11]; val dg12 = raw[12]
        val dg14 = raw[14]; val dg15 = raw[15]

        val mrz = DG1File(ByteArrayInputStream(dg1)).mrzInfo
        val fields = mutableListOf<Field>()
        addMrzFields(mrz, fields)
        dg11?.let { runCatching { addDg11(DG11File(ByteArrayInputStream(it)), fields) }.onFailure { warnings += "Το DG11 δεν αναλύθηκε." } }
        dg12?.let { runCatching { addDg12(DG12File(ByteArrayInputStream(it)), fields) }.onFailure { warnings += "Το DG12 δεν αναλύθηκε." } }

        var photo: Bitmap? = null
        var photoNote: String? = null
        val images = mutableListOf<NamedImage>()
        val sections = mutableListOf<Section>()
        dg2?.let {
            runCatching {
                val infos = DG2File(ByteArrayInputStream(it)).faceInfos.flatMap { f -> f.faceImageInfos }
                val faceFields = mutableListOf<Field>()
                infos.forEachIndexed { i, img ->
                    val bytes = readAll(img.imageInputStream, img.imageLength)
                    val bmp = decodeImage(img.mimeType, bytes)
                    if (i == 0) {
                        photo = bmp
                        if (bmp == null) photoNote = "Η φωτογραφία είναι σε μορφή ${img.mimeType} που δεν μπορεί να εμφανιστεί."
                    } else if (bmp != null) images += NamedImage("Φωτογραφία ${i + 1} (DG2)", bmp)
                    val pre = if (infos.size > 1) "Φωτ. ${i + 1}: " else ""
                    faceFields += Field(pre + "Διαστάσεις", "${img.width} × ${img.height} px", "DG2")
                    faceFields += Field(pre + "Μορφή / μέγεθος", "${img.mimeType} · ${bytes.size / 1024} KB", "DG2")
                    runCatching { faceFields += Field(pre + "Φύλο (βιομετρικό πρότυπο)", img.gender.toString(), "DG2") }
                    runCatching { faceFields += Field(pre + "Χρώμα ματιών", img.eyeColor.toString(), "DG2") }
                    runCatching { faceFields += Field(pre + "Χρώμα μαλλιών (κωδικός)", img.hairColor.toString(), "DG2") }
                    runCatching { faceFields += Field(pre + "Έκφραση (κωδικός)", img.expression.toString(), "DG2") }
                    runCatching { faceFields += Field(pre + "Γωνίες πόζας (yaw/pitch/roll)", img.poseAngle.joinToString(" / "), "DG2") }
                    runCatching { faceFields += Field(pre + "Χαρακτηριστικά σημεία προσώπου", img.featurePoints.size.toString(), "DG2") }
                    runCatching { faceFields += Field(pre + "Ποιότητα (κωδικός)", img.quality.toString(), "DG2") }
                    runCatching { faceFields += Field(pre + "Τύπος εικόνας / πηγή (κωδικοί)", "${img.faceImageType} / ${img.sourceType}", "DG2") }
                }
                if (faceFields.isNotEmpty()) sections += Section("Φωτογραφία προσώπου – τεχνικά", faceFields)
            }.onFailure { photoNote = "Η φωτογραφία δεν αναλύθηκε." }
        }
        dg5?.let {
            runCatching {
                DG5File(ByteArrayInputStream(it)).images.forEachIndexed { i, img ->
                    decodeImage(img.mimeType, readAll(img.imageInputStream, img.imageLength))
                        ?.let { b -> images += NamedImage("Τυπωμένο πορτρέτο ${i + 1} (DG5)", b) }
                }
            }
        }
        var signature: Bitmap? = null
        dg7?.let {
            runCatching {
                val img = DG7File(ByteArrayInputStream(it)).images.firstOrNull()
                if (img != null) signature = decodeImage(img.mimeType, readAll(img.imageInputStream, img.imageLength))
            }
        }
        dg12?.let {
            runCatching {
                val d = DG12File(ByteArrayInputStream(it))
                d.imageOfFront?.let { b -> decodeImage(null, b)?.let { bmp -> images += NamedImage("Μπροστινή όψη εγγράφου (DG12)", bmp) } }
                d.imageOfRear?.let { b -> decodeImage(null, b)?.let { bmp -> images += NamedImage("Πίσω όψη εγγράφου (DG12)", bmp) } }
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
        val sodCheck = Authenticity.verifySod(context, sod, sodBytes)
        val sodSig = sodCheck.signature
        val chain = sodCheck.chain

        val docType = when {
            mrz.documentCode.startsWith("P") -> "Διαβατήριο"
            mrz.documentCode.startsWith("I") || mrz.documentCode.startsWith("A") || mrz.documentCode.startsWith("C") ->
                if (mrz.documentCode.startsWith("I")) "Δελτίο ταυτότητας" else "Έγγραφο ταυτοποίησης / άδεια"
            else -> "Έγγραφο ICAO (${mrz.documentCode.trim()})"
        }
        addDerived(mrz, fields)
        runCatching { gr.nfcreader.app.mrz.MrzBreakdown.section(mrz.toString()) }.getOrNull()?.let { sections.add(0, it) }
        efDirBytes?.let { b ->
            val apps = Tlv.parse(b).filter { it.tag == 0x61 }.map { app ->
                val aid = app.children.firstOrNull { it.tag == 0x4F }?.value?.let { Tlv.hex(it, "") }
                val label = app.children.firstOrNull { it.tag == 0x50 }?.value?.let { Tlv.printable(it) }
                Field(label ?: "Εφαρμογή", "AID " + (aid ?: "—") + aidHint(aid.orEmpty()), "EF.DIR")
            }
            if (apps.isNotEmpty()) sections += Section("Άλλες εφαρμογές στο chip", apps,
                "Το chip δηλώνει και αυτές τις εφαρμογές (π.χ. ψηφιακή υπογραφή, ηλεκτρονική ταυτοποίηση). Χρειάζονται PIN ή κρατική εξουσιοδότηση και δεν διαβάζονται.")
        }
        sections += extraSections(raw, comBytes, cardAccessInfos, cardSecurityBytes, sod, sodCheck.csca, isoDep, protocol)
        val rawFiles = buildList {
            cardAccessBytes?.let { add(RawFile("EF.CardAccess", "Παράμετροι PACE (δημόσιο αρχείο)", it)) }
            cardSecurityBytes?.let { add(RawFile("EF.CardSecurity", "Υπογεγραμμένες πληροφορίες ασφαλείας chip", it)) }
            efDirBytes?.let { add(RawFile("EF.DIR", "Κατάλογος εφαρμογών του chip", it)) }
            efAtrBytes?.let { add(RawFile("EF.ATR/INFO", "Δυνατότητες chip (μέγεθος buffer κ.λπ.)", it)) }
            comBytes?.let { add(RawFile("EF.COM", "Κατάλογος ομάδων δεδομένων", it)) }
            add(RawFile("EF.SOD", "Ψηφιακά υπογεγραμμένα αποτυπώματα (Document Security Object)", sodBytes))
            raw.forEach { (n, b) -> add(RawFile("DG$n", dgTitle(n), b)) }
        }
        progress("Ολοκληρώθηκε", 1f)
        return ReadResult.Mrtd(
            documentType = docType,
            fields = fields,
            photo = photo,
            photoNote = photoNote,
            signatureImage = signature,
            accessProtocol = protocol,
            dataGroups = present.map { "DG$it " + dgTitle(it) + if (it in raw) " ✓" else if (it == 3 || it == 4) " (κλειδωμένο – EAC)" else " (δεν διαβάστηκε)" },
            integrity = integrity,
            sodSignature = sodSig,
            cscaChain = chain,
            chipAuth = chipAuth,
            activeAuth = activeAuth,
            warnings = warnings,
            mrzText = runCatching { mrz.toString().trim() }.getOrDefault(""),
            images = images,
            sections = sections,
            rawFiles = rawFiles,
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
        runCatching { m.optionalData2 }.getOrNull()?.replace("<", "")?.takeIf { it.isNotBlank() }?.let {
            f += Field("Προαιρετικά δεδομένα (γραμμή 2)", it, "DG1")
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

    /** Υπολογισμένα (όχι από το chip): ηλικία και ισχύς εγγράφου. */
    private fun addDerived(m: MRZInfo, f: MutableList<Field>) {
        val df = java.text.SimpleDateFormat("dd/MM/yyyy", java.util.Locale.ROOT).apply { isLenient = false }
        val now = java.util.Calendar.getInstance()
        DateUtil.yyMMddToDisplay(m.dateOfBirth, false)?.let { s ->
            runCatching {
                val b = java.util.Calendar.getInstance().apply { time = df.parse(s)!! }
                var age = now.get(java.util.Calendar.YEAR) - b.get(java.util.Calendar.YEAR)
                if (now.get(java.util.Calendar.DAY_OF_YEAR) < b.get(java.util.Calendar.DAY_OF_YEAR)) age--
                f += Field("Ηλικία", "$age ετών", "υπολογισμός")
            }
        }
        DateUtil.yyMMddToDisplay(m.dateOfExpiry, true)?.let { s ->
            runCatching {
                val days = ((df.parse(s)!!.time - now.timeInMillis) / 86_400_000L)
                f += Field("Ισχύς", if (days >= 0) "Σε ισχύ – λήγει σε $days ημέρες" else "ΕΧΕΙ ΛΗΞΕΙ πριν από ${-days} ημέρες", "υπολογισμός")
            }
        }
    }

    private fun aidHint(aid: String): String = when {
        aid.startsWith("A0000002471001") -> " (ICAO eMRTD)"
        aid.startsWith("E80704007F00070302") -> " (eID)"
        aid.startsWith("A000000167455349474E") -> " (eSign – ψηφιακή υπογραφή)"
        aid.startsWith("A0000002480400") -> " (mDL)"
        aid.startsWith("A000000063") || aid.contains("504B43532D3135") -> " (PKCS#15 – πιστοποιητικά)"
        else -> ""
    }

    private fun dgTitle(n: Int): String = when (n) {
        1 -> "Ζώνη MRZ (βασικά στοιχεία)"
        2 -> "Φωτογραφία προσώπου"
        3 -> "Δακτυλικά αποτυπώματα"
        4 -> "Ίριδα"
        5 -> "Τυπωμένο πορτρέτο"
        6 -> "Δεσμευμένο"
        7 -> "Υπογραφή / σήμα"
        8 -> "Χαρακτηριστικά δεδομένων"
        9 -> "Χαρακτηριστικά δομής"
        10 -> "Χαρακτηριστικά ουσίας"
        11 -> "Πρόσθετα προσωπικά στοιχεία"
        12 -> "Πρόσθετα στοιχεία εγγράφου"
        13 -> "Προαιρετικά εθνικά στοιχεία"
        14 -> "Πληροφορίες ασφαλείας"
        15 -> "Κλειδί Active Authentication"
        16 -> "Πρόσωπα επικοινωνίας"
        else -> "Ομάδα δεδομένων $n"
    }

    private fun extraSections(
        raw: Map<Int, ByteArray>, com: ByteArray?, cardAccess: Collection<SecurityInfo>, cardSecurity: ByteArray?,
        sod: SODFile, csca: java.security.cert.X509Certificate?, iso: IsoDep, protocol: String,
    ): List<Section> {
        val out = mutableListOf<Section>()

        // DG16: πρόσωπα επικοινωνίας σε περίπτωση ανάγκης
        raw[16]?.let { b ->
            val names = mapOf(0x5F50 to "Ημερομηνία καταχώρισης", 0x5F51 to "Όνομα", 0x5F52 to "Τηλέφωνο", 0x5F53 to "Διεύθυνση")
            val f = Tlv.flatten(Tlv.parse(b)).filter { it.tag in names }.map { n ->
                Field(names.getValue(n.tag), (Tlv.printable(n.value) ?: Tlv.hex(n.value)).replace('<', ' '), "DG16")
            }
            if (f.isNotEmpty()) out += Section("Πρόσωπα επικοινωνίας (DG16)", f)
        }
        // DG13 και άλλα χωρίς δημοσιευμένη δομή: εμφανίζονται αυτούσια
        for (n in listOf(6, 8, 9, 10, 13)) {
            val b = raw[n] ?: continue
            out += Section(
                "DG$n – ${dgTitle(n)}", tlvFields(b, "DG$n"),
                "Τα δεδομένα εμφανίζονται όπως είναι γραμμένα στο chip (ελέγχονται με το SOD). Η σημασία των πεδίων ορίζεται από τη χώρα έκδοσης και δεν είναι δημοσιευμένη.",
            )
        }

        // Πρωτόκολλα ασφαλείας
        val sec = mutableListOf<Field>()
        sec += Field("Πρωτόκολλο πρόσβασης που χρησιμοποιήθηκε", protocol, "σύνδεση")
        cardAccess.forEach { sec += Field("Ασφάλεια (EF.CardAccess)", describe(it), "EF.CardAccess") }
        raw[14]?.let { b ->
            runCatching { DG14File(ByteArrayInputStream(b)).securityInfos.forEach { sec += Field("Ασφάλεια (DG14)", describe(it), "DG14") } }
        }
        raw[15]?.let { b ->
            runCatching { sec += Field("Κλειδί Active Authentication", Authenticity.keyDescription(DG15File(ByteArrayInputStream(b)).publicKey), "DG15") }
        }
        cardSecurity?.let { sec += Field("EF.CardSecurity", "${it.size} bytes (υπάρχει)", "EF.CardSecurity") }
        out += Section("Πρωτόκολλα ασφαλείας chip", sec)

        // SOD και πιστοποιητικά
        val sodF = mutableListOf<Field>()
        runCatching { sodF += Field("Αλγόριθμος αποτυπωμάτων", sod.digestAlgorithm, "SOD") }
        runCatching { sodF += Field("Αλγόριθμος υπογραφής", sod.digestEncryptionAlgorithm, "SOD") }
        com?.let { c ->
            runCatching {
                val cf = COMFile(ByteArrayInputStream(c))
                sodF += Field("Έκδοση LDS / Unicode", "${cf.getLDSVersion()} / ${cf.getUnicodeVersion()}", "EF.COM")
            }
        }
        sod.dataGroupHashes.toSortedMap().forEach { (n, h) -> sodF += Field("Αποτύπωμα DG$n", Tlv.hex(h, ""), "SOD") }
        out += Section("Υπογεγραμμένο αντικείμενο ασφαλείας (SOD)", sodF)
        runCatching { sod.docSigningCertificate }.getOrNull()?.let {
            out += Section("Πιστοποιητικό υπογραφής εγγράφου (Document Signer)", Authenticity.certFields(it, "SOD"))
        }
        if (csca != null) out += Section("Αρχή πιστοποίησης χώρας (CSCA)", Authenticity.certFields(csca, "Master List"))

        // Τεχνικά chip
        val t = mutableListOf<Field>()
        runCatching { t += Field("UID", Tlv.hex(iso.tag.id, ":") + if (iso.tag.id.firstOrNull() == 0x08.toByte()) " (τυχαίο σε κάθε ανάγνωση – προστασία ιδιωτικότητας)" else "", "NFC") }
        t += Field("Τεχνολογίες", Detector.techs(iso.tag).joinToString(", "), "NFC")
        iso.historicalBytes?.let { t += Field("Historical bytes (NFC-A)", Tlv.hex(it), "ISO-DEP") }
        iso.hiLayerResponse?.let { t += Field("Hi-layer response (NFC-B)", Tlv.hex(it), "ISO-DEP") }
        t += Field("Μέγιστο μήκος εντολής", "${iso.maxTransceiveLength} bytes", "ISO-DEP")
        t += Field("Extended length APDU", if (iso.isExtendedLengthApduSupported) "Ναι" else "Όχι", "ISO-DEP")
        out += Section("Τεχνικά στοιχεία chip", t)
        return out
    }

    /** Φύλλα TLV ως πεδία: κείμενο αν είναι εκτυπώσιμο, αλλιώς hex. */
    private fun tlvFields(b: ByteArray, source: String): List<Field> {
        val leaves = Tlv.flatten(Tlv.parse(b)).filter { !it.constructed }
        if (leaves.isEmpty()) return listOf(Field("Περιεχόμενο", "${b.size} bytes (δείτε «Ακατέργαστα δεδομένα»)", source))
        return leaves.take(60).map { n ->
            val v = Tlv.printable(n.value) ?: (Tlv.hex(n.value.copyOf(minOf(n.value.size, 64))) + if (n.value.size > 64) " …" else "")
            Field("Ετικέτα ${n.tagHex}", v, source)
        }
    }

    private fun describe(si: SecurityInfo): String {
        val oid = runCatching { si.protocolOIDString }.getOrNull() ?: si.objectIdentifier
        return when (si) {
            is PACEInfo -> "PACE v${si.version} · $oid · ${paceParam(si.parameterId)}"
            is ChipAuthenticationInfo -> "Chip Authentication v${si.version} · $oid" + (si.keyId?.let { " · κλειδί $it" } ?: "")
            is ChipAuthenticationPublicKeyInfo -> "Κλειδί Chip Authentication · ${Authenticity.keyDescription(si.subjectPublicKey)}" + (si.keyId?.let { " · κλειδί $it" } ?: "")
            is ActiveAuthenticationInfo -> "Active Authentication · υπογραφή ${si.signatureAlgorithmOID}"
            is TerminalAuthenticationInfo -> "Terminal Authentication (EAC) v${si.version} · $oid"
            else -> oid
        }
    }

    private fun paceParam(id: java.math.BigInteger?): String = when (id?.toInt()) {
        0 -> "1024-bit MODP"; 1 -> "2048-bit MODP/224"; 2 -> "2048-bit MODP/256"
        8 -> "NIST P-192"; 9 -> "BrainpoolP192r1"; 10 -> "NIST P-224"; 11 -> "BrainpoolP224r1"
        12 -> "NIST P-256"; 13 -> "BrainpoolP256r1"; 14 -> "BrainpoolP320r1"; 15 -> "NIST P-384"
        16 -> "BrainpoolP384r1"; 17 -> "BrainpoolP512r1"; 18 -> "NIST P-521"
        null -> "—"; else -> "παράμετροι $id"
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
