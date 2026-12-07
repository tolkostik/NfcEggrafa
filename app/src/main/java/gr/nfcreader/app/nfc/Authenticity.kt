package gr.nfcreader.app.nfc

import android.content.Context
import org.bouncycastle.asn1.ASN1InputStream
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.ASN1Set
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.cms.CMSSignedData
import org.bouncycastle.cms.SignerInformation
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder
import org.jmrtd.lds.SODFile
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.util.Date

/**
 * Έλεγχοι αυθεντικότητας, ΟΛΟΙ τοπικά στη συσκευή:
 *  - Υπογραφή του SOD (CMS) με το πιστοποιητικό υπογραφής εγγράφων (DS) που περιέχει το ίδιο το chip.
 *  - Αλυσίδα DS → CSCA της χώρας έκδοσης, με τη λίστα CSCA (Master List) που υπάρχει μέσα στην εφαρμογή.
 *  - Επαλήθευση της απάντησης Active Authentication (RSA ISO 9796-2 ή ECDSA).
 */
object Authenticity {
    private val bc = org.bouncycastle.jce.provider.BouncyCastleProvider()

    @Volatile private var cscas: List<X509Certificate>? = null

    /** Τα πιστοποιητικά CSCA από τη Master List στα assets (φορτώνονται μία φορά). */
    fun cscaList(context: Context): List<X509Certificate> = cscas ?: synchronized(this) {
        cscas ?: loadMasterList(context).also { cscas = it }
    }

    private fun loadMasterList(context: Context): List<X509Certificate> {
        val out = ArrayList<X509Certificate>()
        val cf = CertificateFactory.getInstance("X.509")
        runCatching {
            ASN1InputStream(context.assets.open("masterList")).use { input ->
                while (true) {
                    val p = input.readObject() ?: break
                    val seq = ASN1Sequence.getInstance(p)
                    if (seq.size() != 2) continue
                    val set = ASN1Set.getInstance(seq.getObjectAt(1))
                    for (i in 0 until set.size()) {
                        runCatching {
                            val c = Certificate.getInstance(set.getObjectAt(i))
                            out += cf.generateCertificate(ByteArrayInputStream(c.encoded)) as X509Certificate
                        }
                    }
                }
            }
        }
        return out
    }

    /** Αποτέλεσμα ελέγχου SOD: υπογραφή, αλυσίδα και (αν βρέθηκε) το πιστοποιητικό CSCA της χώρας. */
    data class SodCheck(val signature: CheckResult, val chain: CheckResult, val csca: X509Certificate?)

    fun verifySod(context: Context, sod: SODFile, sodBytes: ByteArray): SodCheck {
        var found: X509Certificate? = null
        val (a, b) = verifySodInner(context, sod, sodBytes) { found = it }
        return SodCheck(a, b, found)
    }

    private fun verifySodInner(
        context: Context, sod: SODFile, sodBytes: ByteArray, onCsca: (X509Certificate) -> Unit,
    ): Pair<CheckResult, CheckResult> {
        val ds: X509Certificate = try {
            sod.docSigningCertificate ?: return CheckResult(Check.NOT_AVAILABLE, "Το SOD δεν περιέχει πιστοποιητικό υπογραφής.") to
                CheckResult(Check.NOT_CHECKED, "Χωρίς πιστοποιητικό υπογραφής δεν ελέγχεται η αλυσίδα.")
        } catch (e: Exception) {
            return CheckResult(Check.FAILED, "Το πιστοποιητικό υπογραφής δεν αναλύθηκε: ${e.message}") to
                CheckResult(Check.NOT_CHECKED, "")
        }

        // 1. Υπογραφή CMS του SOD (με signed attributes και messageDigest)
        val sig: CheckResult = try {
            val signed = CMSSignedData(stripOuterTag(sodBytes))
            val signer: SignerInformation = signed.signerInfos.signers.first()
            val ok = signer.verify(JcaSimpleSignerInfoVerifierBuilder().setProvider(bc).build(ds))
            if (ok) CheckResult(Check.PASSED, "Η ψηφιακή υπογραφή των δεδομένων είναι έγκυρη (υπογράφων: ${shortName(ds)}).")
            else CheckResult(Check.FAILED, "Η ψηφιακή υπογραφή ΔΕΝ είναι έγκυρη.")
        } catch (e: Exception) {
            legacySodCheck(sod, ds, e)
        }

        // 2. Αλυσίδα έως την αρχή πιστοποίησης της χώρας (CSCA)
        val chain: CheckResult = try {
            val list = cscaList(context)
            if (list.isEmpty()) CheckResult(Check.NOT_CHECKED, "Η λίστα CSCA δεν είναι διαθέσιμη.")
            else {
                val candidates = list.filter { it.subjectX500Principal == ds.issuerX500Principal }
                val issuer = candidates.firstOrNull { c -> runCatching { ds.verify(c.publicKey, bc); true }.getOrDefault(false) }
                when {
                    issuer != null -> {
                        onCsca(issuer)
                        val dsValidity = runCatching { ds.checkValidity(Date()); "" }.getOrElse { " Το πιστοποιητικό υπογραφής έχει λήξει (φυσιολογικό για παλαιότερα έγγραφα)." }
                        CheckResult(Check.PASSED, "Πιστοποιήθηκε από την αρχή «${shortName(issuer)}».$dsValidity")
                    }
                    candidates.isNotEmpty() -> CheckResult(Check.FAILED, "Βρέθηκε η αρχή της χώρας, αλλά η υπογραφή του πιστοποιητικού δεν επαληθεύτηκε.")
                    else -> CheckResult(Check.NOT_CHECKED, "Η αρχή πιστοποίησης (${shortName(ds, issuer = true)}) δεν υπάρχει στη λίστα CSCA της εφαρμογής.")
                }
            }
        } catch (e: Exception) {
            CheckResult(Check.FAILED, "Σφάλμα ελέγχου αλυσίδας: ${e.message}")
        }
        return sig to chain
    }

    /** Εναλλακτικός έλεγχος (όπως σε πολλές εφαρμογές): υπογραφή πάνω στο eContent. */
    private fun legacySodCheck(sod: SODFile, ds: X509Certificate, first: Exception): CheckResult = try {
        val alg = sod.digestEncryptionAlgorithm
        val s = Signature.getInstance(alg, bc)
        s.initVerify(ds)
        s.update(sod.eContent)
        if (s.verify(sod.encryptedDigest)) CheckResult(Check.PASSED, "Η ψηφιακή υπογραφή των δεδομένων είναι έγκυρη.")
        else CheckResult(Check.FAILED, "Η ψηφιακή υπογραφή ΔΕΝ είναι έγκυρη.")
    } catch (e: Exception) {
        CheckResult(Check.NOT_CHECKED, "Ο αλγόριθμος υπογραφής δεν υποστηρίζεται (${first.message ?: e.message}).")
    }

    /** Το SOD είναι ContentInfo μέσα σε ετικέτα 0x77: αφαιρούμε την εξωτερική ετικέτα. */
    fun stripOuterTag(b: ByteArray): ByteArray {
        if (b.isEmpty() || (b[0].toInt() and 0xFF) != 0x77) return b
        var i = 1
        val first = b[i++].toInt() and 0xFF
        val len = if (first < 0x80) first else {
            val n = first and 0x7F
            var l = 0
            repeat(n) { l = (l shl 8) or (b[i++].toInt() and 0xFF) }
            l
        }
        return b.copyOfRange(i, minOf(b.size, i + len))
    }

    /** Τα στοιχεία ενός πιστοποιητικού X.509 σε αναγνώσιμη μορφή. */
    fun certFields(c: X509Certificate, source: String): List<Field> {
        val df = java.text.SimpleDateFormat("dd/MM/yyyy", java.util.Locale.ROOT)
        val f = ArrayList<Field>()
        f += Field("Κάτοχος πιστοποιητικού", c.subjectX500Principal.name, source)
        f += Field("Εκδότης", c.issuerX500Principal.name, source)
        f += Field("Σειριακός αριθμός", c.serialNumber.toString(16).uppercase(), source)
        f += Field("Ισχύει από – έως", df.format(c.notBefore) + " – " + df.format(c.notAfter) +
            (if (runCatching { c.checkValidity(Date()); true }.getOrDefault(false)) " (σε ισχύ)" else " (εκτός ισχύος σήμερα)"), source)
        f += Field("Αλγόριθμος υπογραφής", c.sigAlgName, source)
        f += Field("Δημόσιο κλειδί", keyDescription(c.publicKey), source)
        f += Field("Έκδοση X.509", "v${c.version}", source)
        runCatching {
            f += Field("Αποτύπωμα SHA-256", Tlv.hex(java.security.MessageDigest.getInstance("SHA-256").digest(c.encoded), ":"), source)
        }
        return f
    }

    fun keyDescription(k: PublicKey): String = when (k) {
        is RSAPublicKey -> "RSA ${k.modulus.bitLength()} bit"
        is ECPublicKey -> "ECDSA ${k.params.curve.field.fieldSize} bit"
        else -> "${k.algorithm} (${k.format})"
    }

    private fun shortName(c: X509Certificate, issuer: Boolean = false): String {
        val dn = (if (issuer) c.issuerX500Principal else c.subjectX500Principal).name
        val cn = Regex("CN=([^,]+)").find(dn)?.groupValues?.get(1)
        val country = Regex("C=([A-Z]{2})").find(dn)?.groupValues?.get(1)
        return listOfNotNull(cn, country).joinToString(", ").ifEmpty { dn }
    }

    // ------------------------------------------------------------------------- Active Authentication

    fun verifyAA(key: PublicKey, challenge: ByteArray, response: ByteArray?, ecSigOid: String?): Boolean {
        if (response == null || response.isEmpty()) return false
        return when (key) {
            is RSAPublicKey -> verifyRsaIso9796(key, challenge, response)
            is ECPublicKey -> verifyEcdsa(key, challenge, response, ecSigOid)
            else -> false
        }
    }

    /** ISO/IEC 9796-2 scheme 1 (μερική ανάκτηση μηνύματος), όπως ορίζει η ICAO για RSA. */
    private fun verifyRsaIso9796(key: RSAPublicKey, challenge: ByteArray, response: ByteArray): Boolean {
        val digests = listOf<() -> org.spongycastle.crypto.Digest>(
            { org.spongycastle.crypto.digests.SHA1Digest() }, { org.spongycastle.crypto.digests.SHA224Digest() },
            { org.spongycastle.crypto.digests.SHA256Digest() }, { org.spongycastle.crypto.digests.SHA384Digest() },
            { org.spongycastle.crypto.digests.SHA512Digest() },
        )
        val params = org.spongycastle.crypto.params.RSAKeyParameters(false, key.modulus, key.publicExponent)
        for (implicit in listOf(true, false)) for (d in digests) {
            val ok = runCatching {
                val signer = org.spongycastle.crypto.signers.ISO9796d2Signer(org.spongycastle.crypto.engines.RSAEngine(), d(), implicit)
                signer.init(false, params)
                signer.update(challenge, 0, challenge.size)
                signer.verifySignature(response)
            }.getOrDefault(false)
            if (ok) return true
        }
        return false
    }

    private fun verifyEcdsa(key: ECPublicKey, challenge: ByteArray, response: ByteArray, oid: String?): Boolean {
        val byOid = mapOf(
            "1.2.840.10045.4.1" to "SHA1withECDSA", "1.2.840.10045.4.3.1" to "SHA224withECDSA",
            "1.2.840.10045.4.3.2" to "SHA256withECDSA", "1.2.840.10045.4.3.3" to "SHA384withECDSA",
            "1.2.840.10045.4.3.4" to "SHA512withECDSA",
        )
        val algs = listOfNotNull(oid?.let { byOid[it] }) + byOid.values
        val der = plainToDer(response)
        return algs.distinct().any { alg ->
            runCatching {
                val s = Signature.getInstance(alg, bc)
                s.initVerify(key)
                s.update(challenge)
                s.verify(der)
            }.getOrDefault(false)
        }
    }

    /** Υπογραφή ECDSA «plain» (r‖s) → DER SEQUENCE { r, s }. */
    fun plainToDer(sig: ByteArray): ByteArray {
        if (sig.isNotEmpty() && sig[0] == 0x30.toByte()) return sig
        val half = sig.size / 2
        val r = BigInteger(1, sig.copyOfRange(0, half)).toByteArray()
        val s = BigInteger(1, sig.copyOfRange(half, sig.size)).toByteArray()
        fun len(n: Int): ByteArray = if (n < 0x80) byteArrayOf(n.toByte()) else byteArrayOf(0x81.toByte(), n.toByte())
        fun intTlv(v: ByteArray) = byteArrayOf(0x02) + len(v.size) + v
        val body = intTlv(r) + intTlv(s)
        return byteArrayOf(0x30) + len(body.size) + body
    }
}
