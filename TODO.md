# TODO – Revisione del codice

Problemi emersi dalla revisione del 2026-12-19. Ogni correzione ha il suo commit su `main`.

## Aperto

- [ ] **Da decidere:** significato di "Bits" per le chiavi PQC (`pkg/privatekey/parser.go`, `getPQCBits`).
  Oggi ML-DSA-44 mostra 44 e ML-KEM-768 mostra 768 (numeri del set di parametri), SLH-DSA mostra il
  livello di sicurezza (128/192/256), mentre certificati e chiavi pubbliche PQC mostrano 0.
  "44 bit" accanto a "2048 bit" di una chiave RSA può far pensare a una chiave debolissima.
  I test esistenti (`TestParsePQCPrivateKeys`, `TestGetPQCBits`) codificano la convenzione attuale.

## Valutati, non sono bug

- I comandi usano `Run` + `os.Exit` invece di `RunE`: scelta di struttura; cambiarla è un refactoring
  (codici di uscita 2 di `dir` da gestire), utile solo per testare i comandi in-process.
- `cmd/cmd_test.go` lancia `go run .` per ogni caso (circa 4 s in tutto): eventuale ottimizzazione
  compilando il binario una volta in `TestMain`.

## Risolti

### Revisione iniziale
- [x] Ed448, X25519 e X448 indicati come quantum-safe
- [x] File che non sono chiavi elencati in `keydir` come chiavi di tipo `<nil>`
- [x] Firma della CRL non verificata; URL LDAP facevano fallire la verifica
- [x] Risposta OCSP non legata al certificato, senza controllo di validità temporale; OCSP saltato senza avviso sulle root
- [x] Wildcard che copriva più livelli; CN usato anche in presenza di SAN
- [x] Certificato scaduto da meno di 24h indicato come "expiring soon"

### Priorità alta
- [x] **4** – `verify` non supportava gli intermedi né le CA in DER; l'intermedio di test non era una CA (`generate_certs.sh`)
- [x] **6** – PKCS#12 BER convertiti con openssl (password visibile con `ps`, chiave in chiaro su disco, CA persi,
  algoritmi riportati quelli del file riconvertito: un file debole appariva moderno). Ora normalizzati in Go.

### Bug funzionali
- [x] **8** – `dir -r` / `keydir -r` su un percorso inesistente o su un file terminavano con exit 0
- [x] **10** – Errori PKCS#12/JKS classificati come "password required"; chiavi JKS con password diversa scartate in silenzio insieme ai certificati
- [x] **11** – Tipo chiave Ed25519/Ed448 nei certificati (`ed25519.PublicKey`, `<nil>`, algoritmo `"0"`)
- [x] **12** – Colori ANSI anche con output in pipe o file

### Minori
- [x] `--format` non valido o `csv` su comandi senza CSV ignorati in silenzio
- [x] `Execute()` stampava gli errori due volte, la seconda su stdout
- [x] `match` in JSON terminava con exit 0 anche senza corrispondenza
- [x] Password richiesta a terminale mostrata mentre la si digita; `\r` non rimosso
- [x] OID PQC sbagliati (SLH-DSA sfasati, SLH-DSA-SHAKE indicati come FALCON), alcune chiavi SLH-DSA non riconosciute,
  certificati SLH-DSA riconosciuti solo se il CN conteneva "SLH-DSA". Registro unico di OID verificati in `pkg/oid`.
- [x] Scansione directory bloccata per sempre da una named pipe; file letti per intero senza limite
- [x] `pkg/publickey` senza test; scrivendoli: chiavi pubbliche Ed448, ML-KEM, SLH-DSA non lette, con errore fuorviante
- [x] `pkg/jks` senza test
- [x] `generate_certs.sh` si interrompeva al passo 4 con OpenSSL ≥ 3.4 (`-days 0` rifiutato), lasciando
  `test_certs/` incompleto su un clone nuovo

## Note

- I certificati di test (`test_certs/`) sono in `.gitignore`: dopo un clone vanno rigenerati con
  `generate_certs.sh` e `generate_pqc_certs.sh`, che ora producono anche la catena con un intermedio valido
  e i certificati SLH-DSA usati dai nuovi test.
