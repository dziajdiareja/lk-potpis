# QES potpisivanje

[Srpski](#srpski) · [English](#english)

---

## Srpski

**QES potpisivanje** je besplatna macOS aplikacija za kvalifikovano elektronsko
potpisivanje PDF fajlova ličnom kartom sa čipom. Više fajlova se potpisuje
odjednom, uz jedan unos PIN-a. Radi bez interneta.

Inspirisano projektom [srb-id-pkcs11](https://github.com/ubavic/srb-id-pkcs11)
autora [Nikole Ubavića (@ubavic)](https://github.com/ubavic), na kome se
aplikacija i zasniva za čitanje lične karte.

### Šta radi

- Potpisuje više PDF fajlova (ili ceo folder) jednim unosom PIN-a, kvalifikovanim
  sertifikatom sa lične karte.
- Potpis je **PAdES B-B**: u fajl se ugrađuje ceo lanac sertifikata, ali **bez
  vremenskog žiga** (vreme potpisa je vreme sa vašeg računara).
- Postavlja vidljivi potpis (ime, latinica ili ćirilica) na mesto koje izaberete,
  isto za sve fajlove ako želite. Pozicije se mogu sačuvati kao šabloni.
- Pre potpisivanja proverava svaki fajl: da li je već potpisan, da li su
  postojeći potpisi ispravni i da li je dokument zaključan ili šifrovan. Ta
  provera radi **bez interneta i ne proverava opoziv sertifikata** (CRL/OCSP).
- Original se nikad ne menja: potpisani fajl se čuva pored njega, sa nastavkom
  `_potpisan`.
- Aplikacija ne otvara nijednu mrežnu vezu. Podaci o potpisivanju ostaju na
  vašem računaru.

### Podržani uređaji

| Uređaj | Stanje |
|---|---|
| Lična karta građana (MUP, „MUP Gradjani CA 4“) | **testirano** sa pravom karticom |
| Lična karta za strance (MUP, „MUP Stranci CA 4“) | podržano, **nije testirano** na pravoj kartici |
| USB token Pošte („Pošta Srbije CA 1“ / „CA 2“), uz SafeSign upravljački program | **testirano** sa pravim tokenom (CA 1) |
| Ostali (npr. Halcom, drugi tokeni) | još nisu podržani |

### Šta vam treba

- Mac sa Apple čipom (M1 ili noviji). Intel Mac nije podržan.
- **macOS 26 (Tahoe) ili noviji.**
- Čitač pametnih kartica (USB).
- Lična karta sa čipom na kojoj je izdat sertifikat za elektronsko potpisivanje,
  i njen PIN.

### Preuzimanje i instalacija

1. Preuzmite `QES-potpisivanje-<verzija>.dmg` sa stranice
   [Releases](../../releases).
2. (Preporučeno) Proverite da fajl nije izmenjen, kao u odeljku
   [Provera preuzetog fajla](#provera-preuzetog-fajla).
3. Otvorite DMG i prevucite **QES potpisivanje** u fasciklu **Applications**.

### Prvo pokretanje: „Open Anyway“

Aplikacija nije potpisana Apple Developer ID sertifikatom, pa je macOS pri prvom
pokretanju blokira. To se radi **samo jednom** na svakom računaru. macOS nema
srpski jezik, pa su nazivi dugmića ispod na engleskom, kako ih vidite na ekranu.

1. Pokrenite **QES potpisivanje** iz fascikle Applications. macOS javlja da ne
   može da proveri aplikaciju. Kliknite **Done** (ne *Move to Trash*).
2. Otvorite meni  → **System Settings**, pa u levoj koloni **Privacy &
   Security** (možda ćete morati malo da se spustite).
3. Spustite se do odeljka **Security**, gde piše da je „QES potpisivanje“
   blokirana, i kliknite **Open Anyway**. Dugme je tu oko sat vremena posle
   pokušaja pokretanja. Ako ga ne vidite, ponovite korak 1.
4. Potvrdite lozinkom za prijavu na Mac (ili Touch ID-jem). Ako macOS još
   jednom pita, kliknite **Open**.

Posle toga se aplikacija otvara normalno, duplim klikom.
*Desni klik → Open više ne radi: od macOS 15 jedini put je **Open Anyway** u
podešavanjima.* Applovo uputstvo:
https://support.apple.com/guide/mac-help/mh40616/26/mac/26

Ako macOS kaže da je aplikacija „oštećena“ (*damaged*), fajl je izmenjen ili
nepotpuno preuzet. Nemojte je pokretati, nego je preuzmite ponovo i proverite
kontrolni zbir.

### Provera preuzetog fajla

Uz svako izdanje na stranici Releases objavljen je SHA-256 kontrolni zbir DMG
fajla. U aplikaciji Terminal:

```bash
shasum -a 256 ~/Downloads/QES-potpisivanje-2.0.2.dmg
```

Ispisani niz mora biti potpuno isti kao objavljeni. Ako nije, nemojte otvarati
fajl.

### Korišćenje

1. Ubacite ličnu kartu u čitač. Gore u prozoru, pod „Potpisujem kao“, pojavljuje
   se vaš sertifikat. Ako ga nema, kliknite **Osveži**.
2. Kliknite **+ Dodaj fajlove** ili prevucite PDF fajlove (ili ceo folder) u
   prozor. Uz svaki fajl piše da li može da se potpiše.
3. Kliknite na stranu da postavite vidljivi potpis.
4. Kliknite **Potpiši**, proverite pregled, unesite PIN i potvrdite.

**PIN: posle tri pogrešna unosa kartica se blokira.** Aplikacija zato nikad
sama ne pokušava ponovo. PIN se nigde ne čuva i, dok ga kucate, macOS ga štiti
od drugih programa (*secure keyboard entry*). Kada zaključate ekran, kada Mac zaspi ili
posle 15 minuta bez potpisivanja, aplikacija se odjavljuje sa kartice.

Podešavanja i dnevnik potpisivanja su u
`~/Library/Application Support/QESSigner/`.

**[Detaljno uputstvo (na srpskom)](docs/UPUTSTVO.md)**: statusi fajlova,
PIN, šta raditi kad nešto ne radi i česta pitanja.

### Bez garancije

Aplikacija je besplatna i daje se **„takva kakva jeste“ (as is), bez ikakve
garancije**, na vaš rizik (MIT licenca, fajl `LICENSE`). Pre slanja proverite
potpisane dokumente, na primer u Adobe Acrobat Readeru.

QES potpisivanje **nije proizvod MUP-a** niti bilo kog sertifikacionog tela i
nije povezano sa njima.

### Podrška za firme i organizacije

Podrška, obuka i usluge za firme i organizacije: **hello@nemalena.com**
([nemalena.com](https://nemalena.com)).

Prijave grešaka i predlozi: [CONTRIBUTING.md](CONTRIBUTING.md). Bezbednosni
problemi se prijavljuju privatno: [SECURITY.md](SECURITY.md).

### Zahvalnost

Hvala Nikoli Ubaviću ([@ubavic](https://github.com/ubavic)) na otvorenom
PKCS#11 modulu za srpske lične karte
([srb-id-pkcs11](https://github.com/ubavic/srb-id-pkcs11)). Bez njega ova
aplikacija ne bi postojala, a bio je i njena inspiracija.

---

## English

**QES potpisivanje** ("QES signing") is a free macOS app that signs PDF files
with the qualified electronic signature on the Serbian ID card. It signs many
files at once after a single PIN entry, and it works offline.

Inspired by and built on [srb-id-pkcs11](https://github.com/ubavic/srb-id-pkcs11)
by [Nikola Ubavić (@ubavic)](https://github.com/ubavic), which the app uses to
read the ID card.

### What it does

- Signs many PDFs (or a whole folder) after one PIN entry, with the qualified
  certificate on the ID card.
- Signatures are **PAdES B-B**: the full certificate chain is embedded, but
  there is **no timestamp** (the signing time comes from your computer's clock).
- Places a visible signature (the name, in Latin or Cyrillic script) where you
  click, optionally at the same spot in every file. Positions can be saved as
  templates.
- Checks every file before signing: whether it is already signed, whether the
  existing signatures are intact, and whether it is locked or encrypted. The
  check is **offline and does not look up revocation** (no CRL or OCSP).
- Never changes the original: the signed copy is saved next to it with the
  suffix `_potpisan`.
- Opens no network connections. Nothing about your signing leaves your Mac.

The interface is in Serbian (Latin script).

### Supported devices

| Device | Status |
|---|---|
| Serbian citizen ID card (MUP, "MUP Gradjani CA 4") | **tested** with a real card |
| Serbian foreigner ID card (MUP, "MUP Stranci CA 4") | supported, **not tested** on a real card |
| Pošta USB token ("Pošta Srbije CA 1" / "CA 2"), with the SafeSign driver | **tested** with a real token (CA 1) |
| Others (e.g. Halcom, other tokens) | not supported yet |

### Requirements

- A Mac with Apple silicon (M1 or later). Intel Macs are not supported.
- **macOS 26 (Tahoe) or later.**
- A USB smart card reader.
- An ID card with a chip, with a signing certificate issued on it, and its PIN.

### Download and install

1. Download `QES-potpisivanje-<version>.dmg` from [Releases](../../releases).
2. (Recommended) Check the file, as described under
   [Verify the download](#verify-the-download).
3. Open the DMG and drag **QES potpisivanje** into **Applications**.

### First launch: "Open Anyway"

The app is not signed with an Apple Developer ID, so macOS blocks it the first
time. You only do this **once** per Mac:

1. Open **QES potpisivanje** from Applications. macOS says it cannot verify
   the app. Click **Done** (not *Move to Trash*).
2. Choose Apple menu  → **System Settings**, then click **Privacy &
   Security** in the sidebar (you may need to scroll down).
3. Go to **Security**, where "QES potpisivanje" is listed as blocked, and
   click **Open Anyway**. The button is there for about an hour after you
   tried to open the app. If you don't see it, repeat step 1.
4. Confirm with your login password (or Touch ID). If macOS asks once more,
   click **Open**.

After that the app opens normally with a double-click.
*Right-click → Open no longer works: since macOS 15 the only way is **Open
Anyway** in System Settings.* Apple's instructions:
https://support.apple.com/guide/mac-help/mh40616/26/mac/26

If macOS says the app is *damaged*, the file was changed or the download is
incomplete. Don't run it: download it again and check the checksum.

### Verify the download

Each release on the Releases page lists the SHA-256 checksum of its DMG. In
Terminal:

```bash
shasum -a 256 ~/Downloads/QES-potpisivanje-2.0.2.dmg
```

The output must match the published value exactly. If it doesn't, don't open
the file.

### Using it

1. Insert the ID card into the reader. Your certificate appears at the top of
   the window, under "Potpisujem kao" (signing as). If it doesn't, click
   **Osveži** (refresh).
2. Click **+ Dodaj fajlove** (add files) or drop PDFs or a folder onto the
   window. Each file shows whether it can be signed.
3. Click on the page to place the visible signature.
4. Click **Potpiši** (sign), check the summary, enter the PIN and confirm.

**PIN: three wrong attempts block the card.** The app therefore never retries
on its own. The PIN is never stored, and macOS secure keyboard entry protects
it from other programs while you type. The app logs out of the card when the
screen locks, when the Mac sleeps, and after 15 minutes without signing.

Settings and the signing log are in
`~/Library/Application Support/QESSigner/`.

**[Full user guide (Serbian only)](docs/UPUTSTVO.md)**: file statuses, the
PIN, troubleshooting and FAQ.

### Build from source

You need an Apple silicon Mac with macOS 26, Python 3.12, and Xcode or the
Xcode Command Line Tools (for the macOS SDK used to build the card driver).
To also make the DMG you need [`create-dmg`](https://github.com/create-dmg/create-dmg).

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt -r requirements-build.txt
```

Run the tests (no card needed; they use a software key):

```bash
.venv/bin/python -m unittest discover -s tests -t .
```

The card driver ([srb-id-pkcs11](https://github.com/ubavic/srb-id-pkcs11)) is
built from pinned source with a checksum-verified Zig toolchain. It is
downloaded to `~/build/qessign-driver`, and the result goes to `vendor/`:

```bash
packaging/build_driver.sh
```

Run the app from source, or use the command line:

```bash
.venv/bin/python -m qessign gui
```

```bash
.venv/bin/python -m qessign --help
```

Build the app and the DMG into `packaging/dist/` (this builds the driver first
if `vendor/` is empty; `--no-dmg` builds the app only):

```bash
packaging/build.sh
```

### No warranty

The app is free and provided **"as is", without warranty of any kind**, at
your own risk (MIT licence, see `LICENSE`). Check the signed documents before
you send them, for example in Adobe Acrobat Reader.

QES potpisivanje is **not a product of the Ministry of Interior (MUP)** or of
any certification authority, and is not affiliated with them.

Third-party components and their licences: `THIRD_PARTY_NOTICES.md`.

### Support for organisations

Support, training and services for companies and organisations:
**hello@nemalena.com** ([nemalena.com](https://nemalena.com)).

Bug reports and proposals: [CONTRIBUTING.md](CONTRIBUTING.md). Security
problems are reported privately: [SECURITY.md](SECURITY.md).

### Acknowledgements

Thanks to Nikola Ubavić ([@ubavic](https://github.com/ubavic)) for the
open-source PKCS#11 module for Serbian ID cards
([srb-id-pkcs11](https://github.com/ubavic/srb-id-pkcs11)). This app would not
exist without it, and it was the app's inspiration.
