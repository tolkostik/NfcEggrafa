package gr.nfcreader.app.nfc

import android.graphics.Bitmap

/** Κλειδί πρόσβασης στο chip ταυτότητας/διαβατηρίου. */
sealed interface AccessKey {
    /** CAN: 6ψήφιος αριθμός τυπωμένος στην κάρτα (π.χ. νέα ελληνική ταυτότητα). Μόνο PACE. */
    data class Can(val can: String) : AccessKey

    /** Στοιχεία MRZ: αριθμός εγγράφου, γέννηση και λήξη σε μορφή yyMMdd. BAC ή PACE. */
    data class Mrz(val documentNumber: String, val birthDate: String, val expiryDate: String) : AccessKey
}

/** Αποτέλεσμα ενός ελέγχου αυθεντικότητας. */
enum class Check { PASSED, FAILED, NOT_AVAILABLE, NOT_CHECKED }

data class CheckResult(val status: Check, val detail: String = "")

/** Ένα πεδίο προς εμφάνιση: όνομα, τιμή και από πού διαβάστηκε (π.χ. «DG1»). */
data class Field(val label: String, val value: String, val source: String)

/** Ομάδα πεδίων με τίτλο (π.χ. «Πιστοποιητικό υπογραφής»). */
data class Section(val title: String, val fields: List<Field>, val note: String = "")

/** Ακατέργαστο αρχείο/απάντηση του chip, όπως ακριβώς διαβάστηκε. */
class RawFile(val name: String, val description: String, val bytes: ByteArray, val note: String = "")

/** Πρόσθετη εικόνα από το chip (π.χ. δεύτερη φωτογραφία, εικόνα όψης εγγράφου). */
class NamedImage(val title: String, val bitmap: Bitmap)

sealed interface ReadResult {
    /** Ηλεκτρονικό διαβατήριο / ταυτότητα (ICAO 9303). */
    data class Mrtd(
        val documentType: String,
        val fields: List<Field>,
        val photo: Bitmap?,
        val photoNote: String?,
        val signatureImage: Bitmap?,
        val accessProtocol: String,
        val dataGroups: List<String>,
        val integrity: CheckResult,
        val sodSignature: CheckResult,
        val cscaChain: CheckResult,
        val chipAuth: CheckResult,
        val activeAuth: CheckResult,
        val warnings: List<String>,
        val mrzText: String = "",
        val images: List<NamedImage> = emptyList(),
        val sections: List<Section> = emptyList(),
        val rawFiles: List<RawFile> = emptyList(),
    ) : ReadResult

    /** Κάρτα πληρωμών (EMV contactless). */
    data class PaymentCard(
        val scheme: String,
        val maskedPan: String,
        val expiry: String?,
        val holder: String?,
        val applications: List<String>,
        val transactions: List<String>,
        val pinTriesLeft: Int?,
        val notes: List<String>,
        val sections: List<Section> = emptyList(),
        /** Πλήρης αριθμός: μόνο στη μνήμη, εμφανίζεται μόνο αν το ζητήσει ο χρήστης, δεν εξάγεται σε PDF/κείμενο. */
        val fullPan: String? = null,
    ) : ReadResult

    /** Chip που δεν υποστηρίζεται: μόνο τεχνικά στοιχεία, ΚΑΝΕΝΑ μη επιβεβαιωμένο προσωπικό δεδομένο. */
    data class Unsupported(
        val techs: List<String>,
        val uid: String?,
        val technical: List<Field>,
        val reason: String,
        val title: String = "Άγνωστο chip",
        val sections: List<Section> = emptyList(),
        val rawFiles: List<RawFile> = emptyList(),
    ) : ReadResult
}

class NeedsKeyException : Exception("Χρειάζεται κλειδί πρόσβασης (CAN ή MRZ)")
