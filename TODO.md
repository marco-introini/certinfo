# TODO – Revisione del codice

Lista dei problemi emersi dalla revisione del 2026-12-19 e non ancora risolti.

## Già fatto (modifiche non ancora committate)

- [x] Ed448, X25519 e X448 indicati come quantum-safe (`pkg/privatekey/parser.go`)
- [x] File che non sono chiavi elencati in `keydir` come chiavi di tipo `<nil>` (`pkg/privatekey/parser.go`)
- [x] Firma della CRL non verificata; URL LDAP fanno fallire la verifica (`pkg/certificate/verify.go`)
- [x] Risposta OCSP non legata al certificato, nessun controllo di validità temporale, OCSP saltato senza avviso sulle root (`pkg/certificate/verify.go`)
- [x] Wildcard che copre più livelli; CN usato anche in presenza di SAN (`pkg/certificate/parser.go`)
- [x] Certificato scaduto da meno di 24h indicato come "expiring soon" (`pkg/certificate/analyzer.go`)
- [x] Test aggiunti: `pkg/certificate/verify_test.go`, `pkg/certificate/hostname_test.go`, nuovi casi in `analyzer_test.go` e `privatekey/parser_test.go`

> Prima di tutto: rivedere il diff (`git diff`) e fare commit delle modifiche qui sopra.

## Da fare

### 🔴 Priorità alta

- [x] **4 – `verify` non supporta gli intermedi** (`pkg/certificate/verify.go`)
  - Il pool `Intermediates` è sempre vuoto e `ParseCertificate` legge solo il primo blocco PEM.
  - Idea: aggiungere un flag `--intermediate` e/o leggere tutti i blocchi del file del certificato (il primo è la foglia, gli altri vanno negli intermedi).
  - Le CA passate con `--ca` sono accettate solo in PEM: supportare anche DER.
  - **Dati di test:** `test_certs/chain/intermediate-ca.crt` non ha estensioni (niente `basicConstraints CA:TRUE` né `keyUsage keyCertSign`). Va rigenerato (`generate_certs.sh`) per poter provare una catena vera.

- [x] **6 – Conversione BER dei PKCS#12 tramite openssl** (`pkg/pkcs12/parser.go`, `convertBERToDERWithOpenSSL`)
  - La password passa in chiaro come argomento (`-passin pass:<pwd>`) ed è visibile con `ps`: usare `-passin env:VAR` oppure `-passin stdin`.
  - La chiave privata viene scritta in chiaro (`-nodes`) in un file temporaneo.
  - `-clcerts` scarta i certificati CA del file originale.
  - Gli algoritmi MAC/KDF/cifratura mostrati sono quelli del file riconvertito, non dell'originale.
  - `-legacy` non esiste in LibreSSL (l'openssl di default su macOS), quindi la conversione fallisce.
  - Valutare se leggere gli algoritmi dal file originale e usare openssl solo per estrarre il contenuto.

### 🟠 Bug funzionali

- [x] **8 – `dir -r` / `keydir -r` su directory inesistente terminano con exit 0** (`pkg/certificate/analyzer.go`, `pkg/privatekey/parser.go`, `SummarizeDirectoryRecursive`)
  - Il callback di `filepath.Walk` ignora tutti gli errori, anche quello sulla radice. Propagare almeno l'errore della radice; valutare `filepath.WalkDir`.

- [x] **10 – Errori PKCS#12/JKS classificati male**
  - `pkg/pkcs12/parser.go`: `strings.Contains(err.Error(), "pkcs12:")` fa sembrare ogni errore un "password required".
  - `pkg/jks/parser.go`: con password vuota, qualsiasi errore (anche un file corrotto) diventa `ErrPasswordRequired`.
  - `pkg/jks/parser.go`: le chiavi con password diversa da quella dello store vengono saltate senza avviso (`continue`); segnalarlo nell'output.

- [x] **11 – Tipo chiave Ed25519/Ed448 nei certificati** (`pkg/certificate/parser.go`, `getKeyBitsAndType`)
  - Manca `case ed25519.PublicKey`: il KeyType risulta `ed25519.PublicKey` con Bits 0. Ed448 non viene riconosciuto (si può usare l'OID dalla `SubjectPublicKeyInfo`).

- [x] **12 – Colori ANSI anche quando l'output va in una pipe o in un file** (`pkg/utils/output.go`, `init()`)
  - Si attivano se `TERM` è impostata senza verificare che stdout sia un TTY. Usare `EnableColors()` di `pkg/utils/colors.go`, che fa già il controllo giusto.

### 🟡 Minori / UX

- [x] `--format` con valore non valido (es. `xml`) passa silenziosamente a `table`; `csv` sui comandi non di riepilogo è ignorato. Validare il valore in `PersistentPreRunE`. Il testo di aiuto in `cmd/root.go` non cita `csv`.
- [x] `match` in modalità JSON termina con exit 0 anche se chiave e certificato non corrispondono (`cmd/match.go`).
- [x] `promptPassword` mostra la password mentre la si digita: usare `term.ReadPassword` (`golang.org/x/term` è già tra le dipendenze). Togliere anche `\r` su Windows (`cmd/key.go`).
- [x] Euristica PQC fragile: OID SLH-DSA sfasati e OID 3.29/3.30 indicati come FALCON (sono SLH-DSA-SHAKE); chiavi SLH-DSA-SHA2-128s/128f/192s e SHAKE-256f non riconosciute; certificati SLH-DSA riconosciuti solo se il CN conteneva "SLH-DSA". Ora c'è un registro unico di OID verificati in `pkg/oid`.
- [ ] **Da decidere:** significato di "Bits" per le chiavi PQC. Oggi ML-DSA-44 mostra 44, ML-KEM-768 mostra 768 (numeri del set di parametri), SLH-DSA mostra il livello di sicurezza (128/192/256) e i certificati PQC mostrano 0. I test esistenti codificano questa convenzione.
- [x] `Execute()` stampa gli errori su stdout, e due volte (`cmd/root.go`).
- [ ] I comandi usano `Run` + `os.Exit` invece di `RunE`, il che li rende difficili da testare (refactoring, non un bug).
- [ ] `cmd/cmd_test.go` lancia `go run .` per ogni caso (circa 5 s): valutare di eseguire i comandi Cobra in-process.
- [x] La scansione delle directory legge ogni file per intero in memoria, e si blocca per sempre su una named pipe (FIFO). Ora vengono letti solo file regolari fino a 16 MiB (symlink seguiti).
- [x] Mancano test per `pkg/publickey`: scrivendoli sono emersi bug reali (chiavi Ed448, ML-KEM e SLH-DSA non lette, con un errore fuorviante del fallback PKCS#1; ML-DSA con algoritmo "Unknown").
