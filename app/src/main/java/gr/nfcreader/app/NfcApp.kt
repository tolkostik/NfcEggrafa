package gr.nfcreader.app

import android.app.Application
import org.spongycastle.jce.provider.BouncyCastleProvider
import java.security.Security

class NfcApp : Application() {
    override fun onCreate() {
        super.onCreate()
        // Πλήρης πάροχος κρυπτογραφίας (το Android έχει περιορισμένο «BC»): απαραίτητο για PACE/ECDH/ελέγχους.
        Security.insertProviderAt(BouncyCastleProvider(), 1)
    }
}
