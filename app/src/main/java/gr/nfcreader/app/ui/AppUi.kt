package gr.nfcreader.app.ui

import android.Manifest
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Contactless
import androidx.compose.material.icons.filled.CreditCard
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.DocumentScanner
import androidx.compose.material.icons.filled.ErrorOutline
import androidx.compose.material.icons.filled.HelpOutline
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Nfc
import androidx.compose.material.icons.filled.RemoveCircleOutline
import androidx.compose.material.icons.filled.WifiOff
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import gr.nfcreader.app.MainActivity.NfcStatus
import gr.nfcreader.app.nfc.AccessKey
import gr.nfcreader.app.nfc.Check
import gr.nfcreader.app.nfc.CheckResult
import gr.nfcreader.app.nfc.DateUtil
import gr.nfcreader.app.nfc.Field
import gr.nfcreader.app.nfc.ReadResult
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.ExpandLess
import androidx.compose.material.icons.filled.ExpandMore
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.sp
import android.widget.Toast
import gr.nfcreader.app.nfc.NamedImage
import gr.nfcreader.app.nfc.RawFile
import gr.nfcreader.app.nfc.Section
import gr.nfcreader.app.nfc.Tlv
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// ------------------------------------------------------------------------------------------- θέμα
@Composable
private fun AppTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val ctx = LocalContext.current
    val scheme = when {
        Build.VERSION.SDK_INT >= 31 -> if (dark) dynamicDarkColorScheme(ctx) else dynamicLightColorScheme(ctx)
        dark -> darkColorScheme(primary = Color(0xFF9EC2FF), secondary = Color(0xFF8BD3C7))
        else -> lightColorScheme(primary = Color(0xFF0D47A1), secondary = Color(0xFF00796B))
    }
    MaterialTheme(colorScheme = scheme, content = content)
}

@Composable
fun AppUi(vm: ReaderViewModel, nfc: NfcStatus, onOpenNfcSettings: () -> Unit) {
    val st by vm.state.collectAsStateWithLifecycle()
    var scanning by rememberSaveable { mutableStateOf(false) }
    AppTheme {
        // Surface: δίνει σωστό χρώμα κειμένου σε φωτεινό και σκοτεινό θέμα (πριν ο τίτλος έβγαινε μαύρος σε μαύρο)
        androidx.compose.material3.Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        Box(Modifier.fillMaxSize()) {
            if (scanning) {
                MrzScannerScreen(
                    onResult = { m ->
                        vm.setKey(AccessKey.Mrz(m.documentNumber, m.birthDate, m.expiryDate))
                        scanning = false
                    },
                    onClose = { scanning = false },
                )
                return@Box
            }
            Column(
                Modifier.fillMaxSize().safeDrawingPadding().verticalScroll(rememberScrollState()).padding(16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Header()
                when (val s = st.screen) {
                    Screen.Home -> {
                        NfcStatusCard(nfc, onOpenNfcSettings)
                        KeyCard(st.key, vm::setKey) { scanning = true }
                        TapCard(st.key)
                        PrivacyCard()
                    }
                    is Screen.Reading -> ReadingCard(s)
                    is Screen.Error -> {
                        MessageCard(Icons.Filled.ErrorOutline, s.message, MaterialTheme.colorScheme.errorContainer)
                        if (s.needsKey) {
                            KeyCard(st.key, vm::setKey) { scanning = true }
                            TapCard(st.key)
                        }
                        if (s.diagnostics.isNotBlank()) DiagnosticsCard(s.diagnostics)
                        OutlinedButton(onClick = vm::home, modifier = Modifier.fillMaxWidth()) { Text("Επιστροφή") }
                    }
                    is Screen.Result -> {
                        when (val r = s.result) {
                            is ReadResult.Mrtd -> MrtdResult(r)
                            is ReadResult.PaymentCard -> PaymentResult(r)
                            is ReadResult.Unsupported -> UnsupportedResult(r)
                        }
                        ExportRow(s.result)
                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            Button(onClick = vm::home, modifier = Modifier.weight(1f)) { Text("Νέα ανάγνωση") }
                            OutlinedButton(onClick = vm::wipe, modifier = Modifier.weight(1f)) {
                                Icon(Icons.Filled.DeleteForever, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Σβήσιμο")
                            }
                        }
                        Text(
                            "Τα στοιχεία υπάρχουν μόνο στη μνήμη της εφαρμογής και χάνονται με το «Σβήσιμο» ή το κλείσιμό της. Αν αποθηκεύσετε PDF ή αντιγράψετε κείμενο, φυλάξτε το με προσοχή: περιέχει προσωπικά δεδομένα.",
                            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
        }
    }
}

@Composable
private fun Header() {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Icon(Icons.Filled.Contactless, null, Modifier.size(32.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.width(10.dp))
        Column {
            Text("Έγγραφα NFC", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.SemiBold)
            Text("Ταυτότητες · Διαβατήρια · Κάρτες με chip", style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

@Composable
private fun MessageCard(icon: ImageVector, text: String, color: Color) {
    Card(colors = CardDefaults.cardColors(containerColor = color), modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.Top) {
            Icon(icon, null)
            Spacer(Modifier.width(12.dp))
            Text(text, style = MaterialTheme.typography.bodyMedium)
        }
    }
}

@Composable
private fun NfcStatusCard(nfc: NfcStatus, onOpenSettings: () -> Unit) {
    when (nfc) {
        NfcStatus.MISSING -> MessageCard(Icons.Filled.ErrorOutline, "Αυτή η συσκευή δεν έχει NFC. Χρειάζεται κινητό με NFC για ανάγνωση chip.",
            MaterialTheme.colorScheme.errorContainer)
        NfcStatus.OFF -> Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
            Column(Modifier.padding(16.dp)) {
                Text("Το NFC είναι κλειστό.", fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.height(8.dp))
                Button(onClick = onOpenSettings) { Text("Άνοιγμα ρυθμίσεων NFC") }
            }
        }
        else -> Unit
    }
}

// ------------------------------------------------------------------------------------------- κλειδί πρόσβασης
@Composable
private fun KeyCard(key: AccessKey?, onKey: (AccessKey?) -> Unit, onScan: () -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(if (key is AccessKey.Mrz) 1 else 0) }
    var can by rememberSaveable { mutableStateOf((key as? AccessKey.Can)?.can ?: "") }
    var doc by rememberSaveable { mutableStateOf((key as? AccessKey.Mrz)?.documentNumber ?: "") }
    var dob by rememberSaveable { mutableStateOf((key as? AccessKey.Mrz)?.birthDate?.let { DateUtil.yyMMddToDisplay(it, false) } ?: "") }
    var exp by rememberSaveable { mutableStateOf((key as? AccessKey.Mrz)?.expiryDate?.let { DateUtil.yyMMddToDisplay(it, true) } ?: "") }

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.Lock, null, tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(8.dp))
                Text("Κλειδί για ταυτότητα / διαβατήριο", style = MaterialTheme.typography.titleMedium)
            }
            Text(
                "Το chip των εγγράφων ανοίγει μόνο με στοιχεία τυπωμένα πάνω τους (προστασία από κρυφή ανάγνωση). " +
                    "Για κάρτες πληρωμών δεν χρειάζεται.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            TabRow(selectedTabIndex = tab) {
                Tab(tab == 0, { tab = 0 }, text = { Text("CAN (ταυτότητα)") })
                Tab(tab == 1, { tab = 1 }, text = { Text("MRZ (διαβατήριο)") })
            }
            Spacer(Modifier.height(8.dp))
            if (tab == 0) {
                OutlinedTextField(
                    value = can, onValueChange = { v -> can = v.filter { it.isDigit() }.take(6) },
                    label = { Text("Αριθμός CAN (6 ψηφία)") },
                    supportingText = { Text("Τυπωμένος στην κάρτα, συνήθως στην μπροστινή όψη.") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                    singleLine = true, modifier = Modifier.fillMaxWidth(),
                )
                Button(onClick = { onKey(AccessKey.Can(can)) }, enabled = can.length == 6) { Text("Χρήση CAN") }
            } else {
                OutlinedTextField(doc, { v -> doc = v.uppercase().filter { it.isLetterOrDigit() }.take(14) },
                    label = { Text("Αριθμός εγγράφου") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(dob, { dob = it.take(10) }, label = { Text("Ημερομηνία γέννησης (ΗΗ/ΜΜ/ΕΕΕΕ)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    isError = dob.length >= 8 && DateUtil.displayToYyMMdd(dob) == null, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(exp, { exp = it.take(10) }, label = { Text("Ημερομηνία λήξης (ΗΗ/ΜΜ/ΕΕΕΕ)") },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    isError = exp.length >= 8 && DateUtil.displayToYyMMdd(exp) == null, singleLine = true, modifier = Modifier.fillMaxWidth())
                val b = DateUtil.displayToYyMMdd(dob)
                val e = DateUtil.displayToYyMMdd(exp)
                Spacer(Modifier.height(6.dp))
                Button(onClick = { onKey(AccessKey.Mrz(doc, b!!, e!!)) }, enabled = doc.length >= 5 && b != null && e != null) {
                    Text("Χρήση στοιχείων MRZ")
                }
            }
            Spacer(Modifier.height(4.dp))
            OutlinedButton(onClick = onScan, modifier = Modifier.fillMaxWidth()) {
                Icon(Icons.Filled.DocumentScanner, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp))
                Text("Σάρωση ζώνης MRZ με την κάμερα")
            }
            if (key != null) {
                HorizontalDivider(Modifier.padding(vertical = 8.dp))
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Filled.CheckCircle, null, tint = MaterialTheme.colorScheme.secondary)
                    Spacer(Modifier.width(8.dp))
                    Text(
                        when (key) {
                            is AccessKey.Can -> "Έτοιμο: CAN ••••" + key.can.takeLast(2)
                            is AccessKey.Mrz -> "Έτοιμο: MRZ για έγγραφο " + key.documentNumber
                        },
                        modifier = Modifier.weight(1f),
                    )
                    TextButton(onClick = { onKey(null) }) { Text("Αφαίρεση") }
                }
            }
        }
    }
}

@Composable
private fun TapCard(key: AccessKey?) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(Modifier.padding(20.dp).fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(Icons.Filled.Nfc, null, Modifier.size(56.dp), tint = MaterialTheme.colorScheme.onPrimaryContainer)
            Spacer(Modifier.height(8.dp))
            Text("Ακουμπήστε το έγγραφο ή την κάρτα στο πίσω μέρος του κινητού",
                style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
            Spacer(Modifier.height(4.dp))
            Text(
                (if (key == null) "Κάρτες πληρωμών διαβάζονται αμέσως. Για ταυτότητα/διαβατήριο συμπληρώστε πρώτα το κλειδί. " else "") +
                    "Διαβατήριο: ακουμπήστε το εξώφυλλο με τη σελίδα δεδομένων. Κρατήστε το ακίνητο 5-15 δευτερόλεπτα, χωρίς θήκη.",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onPrimaryContainer,
            )
        }
    }
}

@Composable
private fun PrivacyCard() {
    Row(Modifier.fillMaxWidth().padding(horizontal = 4.dp), verticalAlignment = Alignment.Top) {
        Icon(Icons.Filled.WifiOff, null, Modifier.size(18.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
        Spacer(Modifier.width(8.dp))
        Text(
            "Τοπική επεξεργασία: η εφαρμογή δεν έχει καν άδεια πρόσβασης στο internet. Τίποτα δεν αποστέλλεται και τίποτα δεν αποθηκεύεται, εκτός αν πατήσετε εσείς «Αποθήκευση PDF».",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

@Composable
private fun ReadingCard(s: Screen.Reading) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(24.dp).fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
            CircularProgressIndicator()
            Spacer(Modifier.height(16.dp))
            Text(s.step, style = MaterialTheme.typography.titleMedium)
            Spacer(Modifier.height(12.dp))
            LinearProgressIndicator(progress = { s.progress.coerceIn(0f, 1f) }, modifier = Modifier.fillMaxWidth())
            Spacer(Modifier.height(12.dp))
            Text("Μην απομακρύνετε το έγγραφο.", style = MaterialTheme.typography.bodySmall)
        }
    }
}

// ------------------------------------------------------------------------------------------- αποτελέσματα
@Composable
private fun SectionTitle(t: String) = Text(t, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold,
    modifier = Modifier.padding(top = 4.dp))

@Composable
private fun FieldRow(f: Field) {
    Column(Modifier.fillMaxWidth().padding(vertical = 5.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(f.label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.weight(1f))
            Text(f.source, style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
        }
        val mono = f.source == "APDU" || f.source == "TLV"
        SelectionContainer {
            if (mono) Text(f.value, fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.sp,
                modifier = Modifier.horizontalScroll(rememberScrollState()))
            else Text(f.value, style = MaterialTheme.typography.bodyLarge)
        }
    }
}

@Composable
private fun CheckRow(title: String, c: CheckResult) {
    val (icon, color, word) = when (c.status) {
        Check.PASSED -> Triple(Icons.Filled.CheckCircle, Color(0xFF2E7D32), "Επιτυχία")
        Check.FAILED -> Triple(Icons.Filled.ErrorOutline, MaterialTheme.colorScheme.error, "Αποτυχία")
        Check.NOT_AVAILABLE -> Triple(Icons.Filled.RemoveCircleOutline, MaterialTheme.colorScheme.onSurfaceVariant, "Δεν υποστηρίζεται από το έγγραφο")
        Check.NOT_CHECKED -> Triple(Icons.Filled.HelpOutline, Color(0xFFB26A00), "Δεν ελέγχθηκε")
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.Top) {
        Icon(icon, null, tint = color)
        Spacer(Modifier.width(10.dp))
        Column {
            Text("$title: $word", fontWeight = FontWeight.SemiBold, color = color)
            if (c.detail.isNotBlank()) Text(c.detail, style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun MrtdResult(r: ReadResult.Mrtd) {
    val overall = when {
        r.integrity.status == Check.FAILED || r.sodSignature.status == Check.FAILED || r.cscaChain.status == Check.FAILED ||
            r.chipAuth.status == Check.FAILED || r.activeAuth.status == Check.FAILED ->
            Triple("Προσοχή: απέτυχε τουλάχιστον ένας έλεγχος αυθεντικότητας", MaterialTheme.colorScheme.errorContainer, Icons.Filled.ErrorOutline)
        r.integrity.status == Check.PASSED && r.sodSignature.status == Check.PASSED && r.cscaChain.status == Check.PASSED ->
            Triple("Γνήσιο chip: τα δεδομένα είναι υπογεγραμμένα από την αρχή έκδοσης", Color(0xFFC8E6C9), Icons.Filled.CheckCircle)
        else -> Triple("Τα δεδομένα διαβάστηκαν· κάποιοι έλεγχοι δεν ολοκληρώθηκαν (δείτε παρακάτω)", MaterialTheme.colorScheme.tertiaryContainer, Icons.Filled.HelpOutline)
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Text(r.documentType, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            Text("Πρόσβαση: ${r.accessProtocol}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Spacer(Modifier.height(12.dp))
            Row(verticalAlignment = Alignment.Top) {
                val photo = r.photo
                if (photo != null) {
                    Image(
                        photo.asImageBitmap(), "Φωτογραφία κατόχου", contentScale = ContentScale.Fit,
                        modifier = Modifier.width(120.dp).heightIn(max = 170.dp).clip(RoundedCornerShape(8.dp)),
                    )
                    Spacer(Modifier.width(12.dp))
                }
                Column(Modifier.weight(1f)) {
                    val name = r.fields.firstOrNull { it.label == "Όνομα" }?.value.orEmpty()
                    val surname = r.fields.firstOrNull { it.label == "Επώνυμο" }?.value.orEmpty()
                    Text("$name $surname".trim(), style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    r.fields.firstOrNull { it.label == "Αριθμός εγγράφου" }?.let { Text("Αρ. ${it.value}") }
                    r.fields.firstOrNull { it.label == "Ημερομηνία λήξης" }?.let { Text("Λήξη ${it.value}") }
                    r.photoNote?.let { Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error) }
                }
            }
        }
    }
    MessageCard(overall.third, overall.first, overall.second)

    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            SectionTitle("Στοιχεία από το chip")
            r.fields.forEach { FieldRow(it) }
            r.signatureImage?.let {
                Spacer(Modifier.height(8.dp))
                Text("Υπογραφή κατόχου (DG7)", style = MaterialTheme.typography.labelMedium)
                Image(it.asImageBitmap(), "Υπογραφή", Modifier.fillMaxWidth().heightIn(max = 90.dp).background(Color.White))
            }
        }
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            SectionTitle("Αυθεντικότητα")
            CheckRow("Ακεραιότητα δεδομένων", r.integrity)
            CheckRow("Ψηφιακή υπογραφή (SOD)", r.sodSignature)
            CheckRow("Αρχή πιστοποίησης χώρας (CSCA)", r.cscaChain)
            CheckRow("Chip Authentication", r.chipAuth)
            CheckRow("Active Authentication", r.activeAuth)
        }
    }
    if (r.images.isNotEmpty()) ImagesCard(r.images)
    if (r.mrzText.isNotBlank()) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                SectionTitle("Ζώνη MRZ (όπως είναι γραμμένη στο chip)")
                SelectionContainer {
                    Text(r.mrzText, fontFamily = FontFamily.Monospace, fontSize = 12.sp,
                        modifier = Modifier.horizontalScroll(rememberScrollState()))
                }
            }
        }
    }
    r.sections.forEach { SectionCard(it) }
    Expandable("Ομάδες δεδομένων του chip (${r.dataGroups.size})", initiallyOpen = true) {
        r.dataGroups.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall) }
        r.warnings.forEach { Text("• $it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant) }
    }
    RawFilesCard(r.rawFiles)
}

@Composable
private fun PaymentResult(r: ReadResult.PaymentCard) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Filled.CreditCard, null, Modifier.size(32.dp), tint = MaterialTheme.colorScheme.primary)
                Spacer(Modifier.width(10.dp))
                Text(r.scheme, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            }
            Spacer(Modifier.height(8.dp))
            var reveal by remember(r) { mutableStateOf(false) }
            FieldRow(Field(if (reveal) "Αριθμός κάρτας" else "Αριθμός κάρτας (καλυμμένος)", if (reveal) r.fullPan ?: r.maskedPan else r.maskedPan, "EMV"))
            if (r.fullPan != null) TextButton(onClick = { reveal = !reveal }) {
                Text(if (reveal) "Απόκρυψη αριθμού" else "Εμφάνιση πλήρους αριθμού")
            }
            FieldRow(Field("Λήξη", r.expiry ?: "Δεν δόθηκε", "EMV"))
            FieldRow(Field("Κάτοχος", r.holder ?: "Δεν είναι αποθηκευμένος στο chip", "EMV"))
            if (r.applications.isNotEmpty()) FieldRow(Field("Εφαρμογές", r.applications.joinToString("\n"), "EMV"))
            r.pinTriesLeft?.let { FieldRow(Field("Υπόλοιπες προσπάθειες PIN", it.toString(), "EMV")) }
        }
    }
    if (r.transactions.isNotEmpty()) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                SectionTitle("Τελευταίες συναλλαγές (από το chip)")
                r.transactions.forEach { Text(it, style = MaterialTheme.typography.bodyMedium) }
            }
        }
    }
    r.sections.forEach { SectionCard(it) }
    r.notes.forEach { MessageCard(Icons.Filled.HelpOutline, it, MaterialTheme.colorScheme.surfaceVariant) }
}

@Composable
private fun UnsupportedResult(r: ReadResult.Unsupported) {
    Text(r.title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
    MessageCard(Icons.Filled.HelpOutline, r.reason, MaterialTheme.colorScheme.tertiaryContainer)
    r.sections.forEach { SectionCard(it, initiallyOpen = true) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            SectionTitle("Τεχνικά στοιχεία chip (όχι προσωπικά δεδομένα)")
            FieldRow(Field("Τεχνολογίες", r.techs.joinToString(", "), "NFC"))
            r.uid?.let { FieldRow(Field("UID (συχνά τυχαίο σε κάθε ανάγνωση)", it, "NFC")) }
            r.technical.forEach { FieldRow(it) }
        }
    }
    RawFilesCard(r.rawFiles)
}

// ------------------------------------------------------------------------------------------- επιπλέον ενότητες
@Composable
private fun Expandable(title: String, initiallyOpen: Boolean = false, content: @Composable () -> Unit) {
    var open by rememberSaveable(title) { mutableStateOf(initiallyOpen) }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp)) {
            Row(Modifier.fillMaxWidth().clickable { open = !open }.padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                Icon(if (open) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, if (open) "Σύμπτυξη" else "Ανάπτυξη")
            }
            if (open) {
                content()
                Spacer(Modifier.height(8.dp))
            }
        }
    }
}

@Composable
private fun SectionCard(sec: Section, initiallyOpen: Boolean = false) {
    Expandable("${sec.title} (${sec.fields.size})", initiallyOpen) {
        if (sec.note.isNotBlank()) Text(sec.note, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        sec.fields.forEach { FieldRow(it) }
        if (sec.fields.isEmpty()) Text("Κανένα στοιχείο.", style = MaterialTheme.typography.bodySmall)
    }
}

@Composable
private fun ImagesCard(images: List<NamedImage>) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp)) {
            SectionTitle("Πρόσθετες εικόνες από το chip")
            images.forEach {
                Spacer(Modifier.height(8.dp))
                Text(it.title, style = MaterialTheme.typography.labelMedium)
                Image(it.bitmap.asImageBitmap(), it.title, contentScale = ContentScale.Fit,
                    modifier = Modifier.fillMaxWidth().heightIn(max = 260.dp).clip(RoundedCornerShape(8.dp)))
            }
        }
    }
}

@Composable
private fun RawFilesCard(files: List<RawFile>) {
    if (files.isEmpty()) return
    Expandable("Όλα τα δεδομένα του chip αναλυτικά (${files.size} αρχεία)") {
        Text("Τα bytes ακριβώς όπως τα έδωσε το chip (hex). Χρήσιμα για τεχνικό έλεγχο.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        files.forEach { f -> RawFileItem(f) }
    }
}

@Composable
private fun RawFileItem(f: RawFile) {
    var open by remember { mutableStateOf(false) }
    val clip = LocalClipboardManager.current
    Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
        Row(Modifier.fillMaxWidth().clickable { open = !open }.padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text(f.name, fontWeight = FontWeight.SemiBold)
                Text("${f.description} · ${f.bytes.size} bytes", style = MaterialTheme.typography.bodySmall)
            }
            Icon(if (open) Icons.Filled.ExpandLess else Icons.Filled.ExpandMore, null)
        }
        if (open) {
            val tlv = remember(f) { gr.nfcreader.app.nfc.TagNames.isTlv(f.bytes) }
            var analysed by remember(f) { mutableStateOf(tlv) }
            if (tlv) Row {
                TextButton(onClick = { analysed = true }, enabled = !analysed) { Text("Ανάλυση") }
                TextButton(onClick = { analysed = false }, enabled = analysed) { Text("Hex") }
            }
            if (analysed) {
                val tree = remember(f) { gr.nfcreader.app.nfc.TagNames.tree(f.bytes) }
                SelectionContainer {
                    Text(tree, fontFamily = FontFamily.Monospace, fontSize = 10.sp, lineHeight = 13.sp,
                        modifier = Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(6.dp))
                            .horizontalScroll(rememberScrollState()).padding(8.dp))
                }
            } else Text(Tlv.dump(f.bytes, 4096), fontFamily = FontFamily.Monospace, fontSize = 9.sp, lineHeight = 11.sp,
                modifier = Modifier.fillMaxWidth().background(MaterialTheme.colorScheme.surfaceVariant, RoundedCornerShape(6.dp))
                    .horizontalScroll(rememberScrollState()).padding(8.dp))
            TextButton(onClick = { clip.setText(AnnotatedString(Tlv.hex(f.bytes, ""))) }) {
                Icon(Icons.Filled.ContentCopy, null, Modifier.size(16.dp)); Spacer(Modifier.width(6.dp)); Text("Αντιγραφή hex")
            }
        }
        HorizontalDivider()
    }
}

@Composable
private fun ExportRow(r: ReadResult) {
    val ctx = LocalContext.current
    val scope = rememberCoroutineScope()
    val clip = LocalClipboardManager.current
    val pdf = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/pdf")) { uri ->
        if (uri != null) scope.launch {
            val ok = withContext(Dispatchers.IO) { runCatching { Export.writePdf(ctx, uri, r) } }
            Toast.makeText(ctx, if (ok.isSuccess) "Το PDF αποθηκεύτηκε." else "Σφάλμα PDF: ${ok.exceptionOrNull()?.message}", Toast.LENGTH_LONG).show()
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = {
            val stamp = java.text.SimpleDateFormat("yyyyMMdd_HHmm", java.util.Locale.ROOT).format(java.util.Date())
            pdf.launch("NFC_$stamp.pdf")
        }, modifier = Modifier.weight(1f)) {
            Icon(Icons.Filled.PictureAsPdf, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Αποθήκευση PDF")
        }
        OutlinedButton(onClick = {
            clip.setText(AnnotatedString(Export.toText(r)))
            Toast.makeText(ctx, "Αντιγράφηκε ως κείμενο.", Toast.LENGTH_SHORT).show()
        }, modifier = Modifier.weight(1f)) {
            Icon(Icons.Filled.ContentCopy, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("Αντιγραφή")
        }
    }
}

@Composable
private fun DiagnosticsCard(text: String) {
    val clip = LocalClipboardManager.current
    val ctx = LocalContext.current
    Expandable("Διαγνωστικά (για αποστολή στον προγραμματιστή)") {
        Text("Δεν περιέχουν προσωπικά δεδομένα – μόνο το μοντέλο κινητού, τον τύπο chip και το σημείο όπου κόπηκε η ανάγνωση.",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        SelectionContainer { Text(text, fontFamily = FontFamily.Monospace, fontSize = 11.sp, lineHeight = 14.sp) }
        TextButton(onClick = {
            clip.setText(AnnotatedString(text))
            Toast.makeText(ctx, "Αντιγράφηκαν τα διαγνωστικά", Toast.LENGTH_SHORT).show()
        }) { Icon(Icons.Filled.ContentCopy, null, Modifier.size(16.dp)); Spacer(Modifier.width(6.dp)); Text("Αντιγραφή διαγνωστικών") }
    }
}
