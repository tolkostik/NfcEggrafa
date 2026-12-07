package gr.nfcreader.app

import gr.nfcreader.app.mrz.MrzParser
import gr.nfcreader.app.nfc.DateUtil
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class MrzParserTest {
    @Test
    fun td3_icaoSpecimen() {
        val m = MrzParser.parse(
            "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F1204159ZE184226B<<<<<10"
        )
        assertNotNull(m)
        assertEquals("L898902C3", m!!.documentNumber)
        assertEquals("740812", m.birthDate)
        assertEquals("120415", m.expiryDate)
        assertEquals("UTO", m.nationality)
    }

    @Test
    fun td1_icaoSpecimen_withOcrNoise() {
        val m = MrzParser.parse(
            "ΔΕΛΤΙΟ ΤΑΥΤΟΤΗΤΑΣ\nI<UTOD231458907<<<<<<<<<<<<<<<\n74O8122F12O4159UTO<<<<<<<<<<<6\nERIKSSON<<ANNA<MARIA<<<<<<<<<<"
        )
        assertNotNull(m)
        assertEquals("D23145890", m!!.documentNumber)
        assertEquals("740812", m.birthDate)
        assertEquals("120415", m.expiryDate)
    }

    @Test
    fun td1_longDocumentNumber() {
        // Αριθμός 12 χαρακτήρων: συνεχίζει στα προαιρετικά δεδομένα
        val doc = "D23145890123"
        val check = MrzParser.checkDigit(doc)
        val l1 = ("I<UTO" + doc.take(9) + "<" + doc.drop(9) + check).padEnd(30, '<')
        val m = MrzParser.parse(l1 + "\n7408122F1204159UTO<<<<<<<<<<<6\nERIKSSON<<ANNA<<<<<<<<<<<<<<<<")
        assertNotNull(m)
        assertEquals(doc, m!!.documentNumber)
    }

    @Test
    fun wrongCheckDigitRejected() {
        assertNull(MrzParser.parse("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408125F1204159ZE184226B<<<<<10"))
    }

    @Test
    fun dates() {
        assertEquals("12/08/1974", DateUtil.yyMMddToDisplay("740812", isExpiry = false, nowYear = 2026))
        assertEquals("15/04/2032", DateUtil.yyMMddToDisplay("320415", isExpiry = true, nowYear = 2026))
        assertEquals("05/01/2001", DateUtil.yyMMddToDisplay("010105", isExpiry = false, nowYear = 2026))
        assertEquals("740812", DateUtil.displayToYyMMdd("12/08/1974"))
        assertEquals("740812", DateUtil.displayToYyMMdd("12.8.1974"))
        assertNull(DateUtil.displayToYyMMdd("31/02/1974"))
    }
}
