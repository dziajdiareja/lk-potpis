# QES potpisivanje: uputstvo za korisnike

Uputstvo važi za verziju 2.0.2. Nazivi dugmića, poruke i statusi navedeni su
tačno onako kako ih aplikacija prikazuje.

## Sadržaj

1. [Šta vam treba](#1-šta-vam-treba)
2. [Instalacija i prvo pokretanje](#2-instalacija-i-prvo-pokretanje)
3. [Prozor aplikacije](#3-prozor-aplikacije)
4. [Kartica i sertifikat](#4-kartica-i-sertifikat)
5. [Dodavanje fajlova](#5-dodavanje-fajlova)
6. [Provera fajlova: šta znači koji status](#6-provera-fajlova-šta-znači-koji-status)
7. [Vidljivi potpis: strana i pozicija](#7-vidljivi-potpis-strana-i-pozicija)
8. [Detalji potpisa](#8-detalji-potpisa)
9. [Potpisivanje](#9-potpisivanje)
10. [PIN](#10-pin)
11. [Kada nešto pođe naopako tokom potpisivanja](#11-kada-nešto-pođe-naopako-tokom-potpisivanja)
12. [Gde se čuvaju potpisani fajlovi](#12-gde-se-čuvaju-potpisani-fajlovi)
13. [Prijava na karticu i automatska odjava](#13-prijava-na-karticu-i-automatska-odjava)
14. [Dnevnik potpisivanja](#14-dnevnik-potpisivanja)
15. [Kakav je ovo potpis](#15-kakav-je-ovo-potpis)
16. [Rešavanje problema](#16-rešavanje-problema)
17. [Česta pitanja](#17-česta-pitanja)
18. [Podrška i odgovornost](#18-podrška-i-odgovornost)

---

## 1. Šta vam treba

- **Mac sa Apple čipom** (M1 ili noviji) i **macOS 26 (Tahoe) ili noviji**.
- **Čitač pametnih kartica** (USB).
- **Ličnu kartu sa čipom** na kojoj je izdat **kvalifikovani sertifikat za
  elektronsko potpisivanje**, i **PIN** za taj sertifikat.
  - Lična karta građana: testirano sa pravom karticom.
  - Lična karta za strance: podržana, ali još nije isprobana na pravoj kartici.
  - USB token Pošte: podržan od verzije 2.0.2 i isproban sa pravim tokenom.
    Na Macu mora biti instaliran njegov upravljački program (SafeSign); tada
    aplikacija prikazuje „Pošta CA (USB token)“.
  - Drugi uređaji (npr. Halcom) još nisu podržani.

Internet nije potreban. Aplikacija ne šalje dokumente ni podatke sa kartice
nikuda.

## 2. Instalacija i prvo pokretanje

1. Otvorite DMG fajl i prevucite **QES potpisivanje** u fasciklu
   **Applications**.
2. Pri prvom pokretanju macOS blokira aplikaciju, jer nije potpisana Apple
   Developer ID sertifikatom. Kako da je otvorite („Open Anyway“), korak po
   korak, piše u [README fajlu](../README.md#prvo-pokretanje-open-anyway).
   To se radi samo jednom na svakom računaru.

Pre instalacije možete proveriti da preuzeti fajl nije izmenjen (SHA-256
kontrolni zbir): pogledajte
[Provera preuzetog fajla](../README.md#provera-preuzetog-fajla).

## 3. Prozor aplikacije

- **Gore:** „Potpisujem kao:“, padajući meni sa karticom, dugme **Osveži** i
  ispod njih red sa sertifikatom.
- **Levo:** dugmad **+ Dodaj fajlove** i **Ukloni**, lista fajlova sa
  kolonama „Fajl“ i „Status“, a ispod nje „**Izabrani fajl:** status i
  postojeći potpisi“.
- **Desno:** stranica izabranog fajla, gde postavljate vidljivi potpis. Iznad
  nje su „Vidljiv potpis na strani“, „Ista pozicija potpisa za sve fajlove“,
  dugmad za listanje strana, šabloni, **Sačuvaj šablon…** i **Ukloni potpis**.
- **Dole:** veliko dugme **Potpiši** (sa brojem fajlova), pored njega
  objašnjenje kada dugme nije aktivno, zatim „Potpisani fajlovi: …“ sa
  dugmetom **Promeni…** i dugme **Detalji potpisa ▸**.
- **Meni:** „Fajl“ (Dodaj fajlove… ⌘O, Podešavanja… ⌘,) i „Pomoć“ (O
  aplikaciji QES potpisivanje). Link „O aplikaciji“ je i dole desno.

## 4. Kartica i sertifikat

Ubacite ličnu kartu u čitač pre ili posle pokretanja aplikacije. Aplikacija
sama traži karticu pri pokretanju. Ako je kartica ubačena kasnije, kliknite
**Osveži** („Ponovo potraži karticu ili token“).

Kada kartica bude pronađena, u padajućem meniju piše „MUP CA (lična karta) —
…“, a ispod se vidi sertifikat:

> Sertifikat: **Ime Prezime** — izdavalac …, važi do GGGG-MM-DD

Pronalaženje kartice nikad ne traži PIN i ne prijavljuje se na karticu.

Ako kartica nije pronađena, u meniju piše „Nije pronađen uređaj — ubacite
karticu i kliknite Osveži“, a ispod „Nije pronađena kartica ni token.“
(Pogledajte [Rešavanje problema](#16-rešavanje-problema).)

Ako sertifikat više ne važi, pored njega piše **SERTIFIKAT NE VAŽI** i
potpisivanje nije moguće (vidi
[Sertifikat je istekao](#sertifikat-je-istekao-ili-još-ne-važi)).

Stavka „Izaberi PKCS#11 modul…“ u meniju služi za napredne korisnike koji
žele da probaju upravljački program drugog uređaja. Takvi uređaji nisu
podržani.

## 5. Dodavanje fajlova

Fajlove dodajete na tri načina:

- dugmetom **+ Dodaj fajlove** (ili ⌘O) i izborom jednog ili više PDF fajlova;
- prevlačenjem PDF fajlova u prozor;
- prevlačenjem **celog foldera**: dodaju se svi PDF fajlovi iz njega.

Kada dodajete folder, fajlovi čije se ime završava nastavkom za potpisane
fajlove (podrazumevano `_potpisan`, npr. `ugovor_potpisan.pdf`) **ne
dodaju se**, jer su to verovatno već vaši potpisani fajlovi. Dole u prozoru
tada piše, na primer: „Iz foldera nije dodato: 2 fajla sa nastavkom
„_potpisan“ (već potpisani). Takav fajl dodajte pojedinačno.“ Ako zaista
želite da ga još jednom potpišete, dodajte ga sam, ne kroz folder.

Isti fajl se ne dodaje dva puta.

Fajl uklanjate sa liste tako što ga izaberete i kliknete **Ukloni** (ili
pritisnete Delete). Fajl pritom ostaje na disku.

## 6. Provera fajlova: šta znači koji status

Čim dodate fajl, aplikacija ga proverava (status „provera…“). Provera ne traži
PIN, ne koristi karticu i radi bez interneta. Kliknite na fajl u listi da
ispod vidite detalje: status, objašnjenje, savet i spisak postojećih potpisa.

### Statusi fajla

| Status | Šta znači | Šta da radite |
|---|---|---|
| **Spreman** | Fajl nema potpisa i može da se potpiše. Ispod piše „U fajlu nema postojećih potpisa.“ | Ništa, može se potpisati. |
| **Spreman ⚠** | Može da se potpiše, ali postoji napomena (npr. „dokument sadrži XFA obrazac; potpis se možda neće prikazati u svim čitačima“). | Pročitajte napomenu. |
| **1 potpis**, **2 potpisa** … | Fajl je već potpisan, a postojeći potpisi su u redu. Vaš potpis se dodaje posle njih. | Ništa. Ako stoji ⚠, pročitajte napomene uz potpise. |
| **Izmenjen posle potpisa** | Dokument je menjan posle nekog od postojećih potpisa. | Proverite sa pošiljaocem; potpisuje se samo uz potvrdu (vidi ispod). |
| **Neispravan potpis** | Neki postojeći potpis ne može da se potvrdi. | Proverite sa pošiljaocem; potpisuje se samo uz potvrdu. |
| **Potpisan AUTH ključem** | Neko je dokument potpisao ključem za autentifikaciju, a ne kvalifikovanim ključem za potpisivanje. Takav potpis nije kvalifikovani elektronski potpis. | Uobičajeno je da se dokument vrati tom potpisniku da ga ponovo potpiše sertifikatom za potpisivanje (Sign). Potpisuje se samo uz potvrdu. |
| **Zaključan** | Dokument je zaključan posle potpisivanja ili je sertifikovan tako da ne dozvoljava izmene. Novi potpis bi poništio postojeći. | Ne može se potpisati. Zatražite od potpisnika koji ga je zaključao da ponovo potpiše verziju bez zaključavanja (u Adobe Acrobat-u ne označavati „Lock document after signing“). |
| **Zaštićen lozinkom** | Dokument je zaštićen lozinkom ili je autor ograničio izmene. | Ne može se potpisati. Zatražite verziju bez lozinke, odnosno bez ograničenja, ili ga potpišite u Adobe Acrobat-u. |
| **Greška** | Fajl nije ispravan PDF, oštećen je ili ne može da se pročita. | Zatražite originalni fajl od pošiljaoca. Ako PDF „ima grešku u strukturi“ a nije potpisan, aplikacija savetuje da ga otvorite u Acrobat-u i sačuvate kao novi fajl (Save As). Ako je već potpisan, prikazuje postojeće potpise i savetuje da od pošiljaoca zatražite ispravno sačuvanu kopiju: **potpisan dokument nikad ne čuvajte ponovo**, jer se time gube postojeći potpisi. Ako je takav dokument zaključan, prikazuje se kao **Zaključan**. |

Posle potpisivanja status postaje **Potpisan**, a ako potpisivanje nije
uspelo, **Nije potpisan** (razlog je u detaljima, kao „Poslednji pokušaj: …“).
Ako je autor dokument sertifikovao (a dozvolio potpisivanje), vaš potpis se
dodaje bez prikaza na strani, a status glasi **Potpisan (bez vidljivog potpisa:
dokument je sertifikovan)**. Vidljivi potpis bi autorov potpis označio kao
izmenjen; nevidljivi potpis važi isto kao vidljivi.

### Kada je potrebna vaša potvrda

Fajlovi sa statusom **Izmenjen posle potpisa**, **Neispravan potpis** i
**Potpisan AUTH ključem** ne potpisuju se sami. Ispod detalja tada se
pojavljuje polje **Svejedno potpiši ovaj fajl**. Tek kada ga označite, fajl
ulazi u potpisivanje. Aplikacija uz to savetuje: „Pre potpisivanja proverite sa
pošiljaocem da li je ovo verzija koju je potpisao; ako niste sigurni, zatražite
originalni potpisani fajl.“

### Ocene postojećih potpisa

Uz svaki postojeći potpis piše jedna od četiri ocene i uvek razlog:

- **Ispravan**: potpis je netaknut i lanac sertifikata vodi do pouzdanog
  izdavaoca sa srpske liste.
- **Nije moguće proveriti**: potpis je netaknut, ali pouzdanost nije mogla da
  se utvrdi, na primer „izdavalac sertifikata nije na listi pouzdanih
  izdavalaca“, ili je sertifikat potpisnika istekao, a potpis nema vremenski
  žig. **To nije greška** i ne traži potvrdu.
- **Dokument je izmenjen nakon potpisivanja**: potpisani sadržaj je menjan.
- **Potpis je neispravan**: potpis ne može da se pročita ili se ne slaže sa
  sertifikatom.

Ispod spiska piše i „Lista pouzdanih izdavalaca: stanje GGGG-MM-DD. Opoziv
sertifikata nije proveren (bez mreže).“ Aplikacija proverava potpise prema
listi pouzdanih izdavalaca koju nosi sa sobom (sa datuma koji tu piše) i
**ne proverava da li je neki sertifikat opozvan**.

Napomene koje ne utiču na status, ali je dobro znati ih: „fajl je posle potpisa
ponovo sačuvan, bez izmena u sadržaju“, „posle potpisa su dodate napomene
(komentari)“, „posle potpisa su popunjavana polja obrasca“, „potpis koristi
SHA-1, algoritam koji se više ne smatra bezbednim“.

## 7. Vidljivi potpis: strana i pozicija

Vidljivi potpis je pravougaonik na strani sa tekstom:

```
Elektronski potpisao/la:
Ime Prezime
Datum i vreme: GGGG-MM-DD ČČ:MM:SS
Svrha / Razlog: …          (samo ako ste je uneli)
```

Ime se uvek uzima iz sertifikata. Ne kuca se, birate samo kako je napisano
(vidi [Potpisivanje](#9-potpisivanje)).

**Postavljanje:** prevucite pravougaonik na strani ili kliknite na stranu da
postavite potpis standardne veličine (140 × 71 pt). Postavljeni potpis možete
pomeriti. **Ukloni potpis** briše ga sa strane.

**Strane:** dugmad ⏮ ◀ ▶ ⏭ listaju strane (Prva, Prethodna, Sledeća,
Poslednja). Iznad strane piše npr. „Strana 3 od 3 (poslednja)“. Kada se fajl
otvori, prikazuje se poslednja strana.

**Ista pozicija potpisa za sve fajlove** (uključeno podrazumevano): jedno
postavljanje važi za sve fajlove. Ako potpis postavite na poslednju stranu,
on ide na poslednju stranu svakog fajla, bez obzira na to koliko strana ima.
Kada ovo isključite, potpis postavljate posebno za svaki fajl.

**Šabloni:** **Sačuvaj šablon…** pamti trenutnu poziciju pod imenom (npr.
„Ugovor – poslednja strana“). Šablon birate u meniju „Šablon: …“ iznad
strane. Šablone brišete u Podešavanjima („Obriši izabrani šablon“).

**Nevidljiv potpis:** ako isključite „Vidljiv potpis na strani“, potpis se ne
prikazuje na strani, ali važi isto kao vidljivi.

**Rotirane strane:** na strani koja je u PDF-u rotirana vidljivi potpis još
nije podržan („Strana je rotirana (90°); vidljiv potpis na rotiranoj strani
još nije podržan.“). Izaberite drugu stranu ili nevidljiv potpis.

Dugme **Potpiši** ostaje neaktivno, uz poruku „Postavite potpis na strani
(ili isključite vidljiv potpis).“, dok potpis nije postavljen.

## 8. Detalji potpisa

Dugme **Detalji potpisa ▸** otvara tri neobavezna polja. Ona se upisuju u
potpis, pa ih vidi svako ko proverava dokument:

| Polje | Gde se vidi | Da li se pamti |
|---|---|---|
| **Svrha / Razlog** | u potpisu i u vidljivom potpisu („Svrha / Razlog: …“) | **ne**: odnosi se samo na ovaj dokument |
| **Mesto** | u podacima potpisa | **da**, kao predlog za sledeći put |
| **Kontakt** | u podacima potpisa | **da**, kao predlog za sledeći put |

## 9. Potpisivanje

1. Proverite da su u listi fajlovi koje želite i da su spremni. Dugme
   pokazuje koliko će ih biti potpisano, npr. **Potpiši 5 fajlova**. Ono
   računa samo fajlove koji mogu da se potpišu (i one koje ste potvrdili sa
   „Svejedno potpiši ovaj fajl“).
2. Kliknite **Potpiši**. Otvara se prozor „Potpisivanje: 5 fajlova“ sa
   pregledom:
   - **Ime na potpisu**: ako je ime na ćirilici, ovde birate kako se piše
     (ćirilica ili latinica, velika ili mala slova). Ime je uvek iz
     sertifikata, a izbor se pamti.
   - **Potpis**: npr. „poslednja strana, ista pozicija za sve fajlove“, ili
     „nevidljiv: važi, ali se ne prikazuje na strani“.
   - **Svrha / Razlog**, ako je uneta.
   - **Potpisani fajlovi**: gde se čuvaju, npr. „pored originala
     (…_potpisan.pdf)“.
3. Unesite **PIN** i kliknite **Potpiši** (ili **Odustani**). Ako ste već
   prijavljeni na karticu, PIN se ne traži („Prijavljeni ste: PIN nije
   potreban.“).
4. Tokom potpisivanja prikazuje se napredak, npr. „Potpisujem 2 od 5:
   ugovor.pdf“. **Prekini posle ovog fajla** zaustavlja potpisivanje kada se
   završi fajl koji je u toku.
5. Na kraju se prikazuje „Potpisivanje završeno“, sa brojevima „Potpisano“,
   „Nije potpisano (greška)“, „Nije pokušano“ i „Preskočeno“, i dugme
   **Prikaži u Finder-u**.

**Ako potpisani fajl već postoji** (npr. isti fajl potpisujete drugi put),
aplikacija pita „Potpisana verzija već postoji“ i nudi: **Zameni postojeće**,
**Sačuvaj kao _2** (predloženo; npr. `ugovor_potpisan_2.pdf`), **Preskoči te
fajlove** ili **Odustani**. Izbor važi za sve takve fajlove u tom
potpisivanju.

**Ako je fajl promenjen posle provere** (npr. izmenili ste ga u drugom
programu dok je bio u listi), aplikacija ga ne potpisuje: „fajl je promenjen
posle provere, pa nije potpisan. Proveren je ponovo: pogledajte ga, pa ga
potpišite.“ Potpisuje se uvek tačno ona verzija koja je proverena.

Kada se dugme **Potpiši** ne može kliknuti, pored njega piše zašto: „Provera
fajlova…“, „Dodajte fajlove koji mogu da se potpišu.“, „Nema fajlova za
potpisivanje.“, „Uređaj nije spreman.“, „PIN je blokiran.“ ili „Postavite
potpis na strani (ili isključite vidljiv potpis).“

## 10. PIN

- **PIN se unosi jednom.** Dok ste prijavljeni, sledeća potpisivanja ga ne
  traže, sve do odjave (vidi
  [Prijava na karticu i automatska odjava](#13-prijava-na-karticu-i-automatska-odjava)).
- **PIN se nigde ne čuva.** Polje se briše čim se PIN pošalje kartici, a
  pri odustajanju odmah.
- **Dok kucate PIN, drugi programi ne mogu da čitaju tastaturu** (macOS
  „secure keyboard entry“).
- **Upozorenje o ciframa:** PIN se ne vidi dok ga kucate. Ako u njemu ima
  znakova koji nisu cifre, aplikacija piše: „U PIN-u ima i znakova koji nisu
  cifre. Ako je vaš PIN samo od cifara, proverite raspored tastature pre
  potpisivanja.“ Najčešći uzrok je druga tastatura (npr. srpska ćirilica)
  uključena umesto latinice.

### Pogrešan PIN

Posle **tri pogrešna unosa PIN-a kartica se blokira** (tako je kartica
napravljena; to nije pravilo aplikacije). Zato aplikacija **nikad sama ne pokušava ponovo**. Posle
pogrešnog PIN-a piše: „PIN nije prihvaćen. Aplikacija NE pokušava ponovo, da
kartica ne bi bila blokirana. Proverite PIN pre sledećeg pokušaja.“

Stanje PIN-a se vidi pored dugmeta Potpiši, kad nije uobičajeno:

| Poruka | Značenje |
|---|---|
| **PIN: već je bilo pogrešnih pokušaja** | Kartica javlja da je bilo pogrešnih unosa. Budite pažljivi. |
| **PIN: POSLEDNJI POKUŠAJ** | Još jedan pogrešan PIN blokira karticu. |
| **PIN: BLOKIRAN** | Kartica je blokirana i potpisivanje nije moguće. |

Kod **poslednjeg pokušaja** prozor za PIN pokazuje upozorenje „Kartica
prijavljuje POSLEDNJI pokušaj. Ako je PIN pogrešan, kartica će biti
blokirana i moraćete da je odblokirate (PUK kodom ili u MUP-u).“ Dugme
Potpiši se aktivira tek kada označite „Razumem: proverio/la sam PIN i
siguran/na sam da je tačan“.

Ako je PIN **blokiran**: „PIN je blokiran. Kartica mora da se odblokira pre
potpisivanja.“ Aplikacija ne može da odblokira karticu.

## 11. Kada nešto pođe naopako tokom potpisivanja

- **Greška u jednom fajlu** (npr. fajl ne može da se upiše): taj fajl dobija
  status **Nije potpisan**, a ostali se potpisuju dalje. Opis greške je u
  rezimeu i u detaljima fajla. Tehnički opis može biti na engleskom.
- **Kartica je izvađena ili je veza sa karticom prekinuta:** potpisivanje se
  zaustavlja. Fajl koji je bio u toku dobija **Nije potpisan**, a ostali
  ostaju **Nije pokušano**. U rezimeu piše „Zaustavljeno: kartica je izvađena
  ili je veza sa uređajem prekinuta“, a gore „Veza sa karticom je
  prekinuta. Proverite karticu i kliknite Osveži (biće potreban PIN).“
  - **Već potpisani fajlovi su ispravni**, a ostali nisu dirani.
  - **Nema „polovičnih“ fajlova:** potpisani fajl se pravi kao privremeni
    i dobija pravo ime tek kada je potpuno upisan, a privremeni fajlovi se
    brišu.
  - Vratite karticu, kliknite **Osveži** i potpišite preostale fajlove.
- **Uređaj ne odgovara:** ako upravljački program kartice duže vreme ne
  odgovara, aplikacija prekida potpisivanje kao da je kartica izvađena.
- **Prekid na vaš zahtev** (**Prekini posle ovog fajla**): fajl koji je u
  toku se završava, ostali ostaju **Nije pokušano**, a u rezimeu piše
  „Zaustavljeno: prekinuto na vaš zahtev“.

Dok potpisivanje traje, prozor ne može da se zatvori („Potpisivanje je u
toku. Sačekajte da se potpisivanje završi, ili ga prekinite.“).

## 12. Gde se čuvaju potpisani fajlovi

**Original se nikad ne menja.** Potpisani fajl je nova kopija.

- **Podrazumevano:** pored originala, sa nastavkom `_potpisan`:
  `ugovor.pdf` → `ugovor_potpisan.pdf`.
- Dole u prozoru piše gde se fajlovi čuvaju, npr. „Potpisani fajlovi: pored
  originala (…_potpisan.pdf)“. **Promeni…** otvara Podešavanja.

U **Podešavanjima** (⌘, ili meni aplikacije), u delu „Potpisani fajlovi“:

- **Pored originala** ili **U jedan folder:** (dugme **Izaberi…**). Ako
  izabrani folder kasnije nestane, aplikacija to javlja pre potpisivanja.
- **Nastavak imena:**, npr. `_potpisan` ili `_signed`. Pored se vidi primer
  („npr. ugovor.pdf → ugovor_potpisan.pdf“). Nastavak ne sme biti prazan
  (potpisani fajl bi dobio ime originala), može imati najviše 40 znakova i
  sme da sadrži samo slova, brojeve, crtice i donje crte.

U Podešavanjima su još „Šabloni pozicije potpisa“ i „Vremenski žig“. Opcija
„Dodaj vremenski žig“ zasad nije dostupna (vidi
[Kakav je ovo potpis](#15-kakav-je-ovo-potpis)).

## 13. Prijava na karticu i automatska odjava

Posle unosa PIN-a ostajete **prijavljeni na karticu**, pa sledeće
potpisivanje ne traži PIN. Pored dugmeta Potpiši tada piše „Prijavljeni ste:
sledeće potpisivanje ne traži PIN.“, i pojavljuje se dugme **Odjavi se**.

Prijava se završava, i sledeće potpisivanje ponovo traži PIN:

- kada kliknete **Odjavi se**;
- kada **zaključate ekran** („ekran je zaključan“);
- kada Mac **zaspi** („Mac je bio uspavan“);
- posle **15 minuta bez potpisivanja** („15 minuta bez potpisivanja“);
- kada kliknete **Osveži** (kartica se ponovo otvara, bez prijave).

Posle automatske odjave dole piše npr. „Odjavljeni ste (ekran je
zaključan). Sledeće potpisivanje traži PIN.“ Ako se to desi usred
potpisivanja, potpisivanje se završi, pa tek onda sledi odjava.

Ovo štiti od toga da neko drugi potpisuje vašom karticom dok niste za
računarom. Ipak, **ne ostavljajte karticu u čitaču** kada odlazite.

## 14. Dnevnik potpisivanja

Aplikacija za svaki fajl upisuje jedan red u dnevnik:

`~/Library/Application Support/QESSigner/log/signing.jsonl`

(U Finder-u: Go → Go to Folder…, pa nalepite putanju.)

Za svaki fajl dnevnik sadrži:

- vreme;
- putanju originala i potpisanog fajla;
- SHA-256 otisak potpisanog fajla;
- ime iz sertifikata, serijski broj i izdavaoca sertifikata;
- nivo potpisa (B-B);
- rezultat i opis greške, ako je bilo greške.

Dnevnik **ne sadrži PIN** ni ključeve. U imenu nema matičnog broja: on je deo
naziva u sertifikatu, a aplikacija ga u dnevnik ne upisuje. Fajl može da čita
samo vaš korisnički nalog na Macu.

Dnevnik je pomoć da znate šta ste i kada potpisali. **Nije pravni dokaz**:
dokaz je potpis u samom PDF-u.

Podešavanja (šabloni, folder, nastavak, Mesto, Kontakt, izbor pisanja
imena) čuvaju se u istoj fascikli,
`~/Library/Application Support/QESSigner/`.

## 15. Kakav je ovo potpis

- **Kvalifikovani elektronski potpis** napravljen kvalifikovanim
  sertifikatom sa lične karte. Aplikacija potpisuje samo sertifikatom
  namenjenim potpisivanju, nikad sertifikatom za autentifikaciju koji je
  takođe na kartici.
- Format je **PAdES B-B**. U fajl se ugrađuje ceo lanac sertifikata (vaš
  sertifikat i sertifikati MUP-a), da bi primalac mogao da proveri potpis.
- **Nema vremenskog žiga.** Vreme potpisa je vreme sa vašeg Maca, a ne
  vreme koje potvrđuje treća strana. Zato je važno da sat na Macu bude
  tačan. Vremenski žig (TSA) zasad nije podržan.
- **Provera pre potpisivanja radi bez interneta** i ne proverava opoziv
  sertifikata (CRL/OCSP). Program koji primalac koristi za proveru (npr.
  Adobe Acrobat) može da proveri opoziv preko interneta.

### Kako primalac proverava potpis

Primalac otvara potpisani PDF u **Adobe Acrobat Reader-u** (ili Acrobat-u) i
otvara panel sa potpisima (Signature Panel). Tamo vidi da li je potpis
ispravan, ko je potpisao i da li je dokument menjan posle potpisa.

Ako Acrobat kaže da je **valjanost potpisa nepoznata** (*validity unknown*),
to obično znači da Acrobat na tom računaru ne veruje sertifikatima MUP-a, a
ne da je potpis loš. Primalac tada treba da doda MUP-ov koreni sertifikat
(MUP Root CA 4) među pouzdane u Acrobat-u. Da li Acrobat MUP-u veruje sam od
sebe nije provereno na računaru koji nikad nije imao MUP-ove sertifikate.

Svoj potpisan dokument je dobro da otvorite u Acrobat-u pre slanja.

## 16. Rešavanje problema

### Kartica nije pronađena

„Nije pronađena kartica ni token.“ / „U čitaču nema kartice, ili je uređaj
izvađen.“

1. Proverite da je čitač priključen (probajte drugi USB port ili adapter).
2. Proverite da je kartica ubačena do kraja i pravilno okrenuta (čip prema
   kontaktima čitača).
3. Kliknite **Osveži**.
4. Ako i dalje ne radi, izvadite karticu i čitač, priključite ih ponovo i
   kliknite **Osveži**.

### Sertifikat je istekao ili još ne važi

„Sertifikat na kartici je istekao: njime više ne može da se potpisuje. Važio
je do GGGG-MM-DD.“ ili „Sertifikat na kartici još ne važi: njime još ne može
da se potpisuje.“ Aplikacija ne dozvoljava potpisivanje takvim sertifikatom.
Sertifikat se obnavlja u MUP-u. Ako se ovo javi neočekivano, proverite i
datum i vreme na Macu.

### Na kartici nema sertifikata za potpisivanje

„Na uređaju nema kvalifikovanog sertifikata za potpisivanje.“ Na kartici nije
izdat sertifikat za elektronsko potpisivanje. Izdaje ga MUP.

### Ostale poruke o kartici

| Poruka | Značenje |
|---|---|
| „Pronađeno je više kartica/tokena za ovaj modul.“ | Ostavite samo jednu karticu, pa kliknite **Osveži**. |
| „Na uređaju je više kvalifikovanih sertifikata.“ | Takav uređaj ova verzija još ne podržava. |
| „Na kartici nije pronađen privatni ključ za sertifikat za potpisivanje.“ | Kartica nema ključ za taj sertifikat. Proverite karticu u MUP-u. |
| „Lanac sertifikata nije potpun (nedostaje sertifikat izdavaoca).“ | Aplikacija nema sertifikat izdavaoca vašeg sertifikata, pa ne potpisuje. |
| „Upravljački program (PKCS#11 modul) ne može da se učita.“ | Instalacija aplikacije je oštećena. Instalirajte je ponovo. |
| „Proces za potpisivanje se neočekivano zaustavio.“ | Kliknite **Osveži** i pokušajte ponovo. |
| „Ova kartica ili token traži PIN pre svakog potpisa. Aplikacija takve uređaje još ne podržava.“ | Takav uređaj ova verzija ne podržava. |

### Potpis ne može da se postavi

Ako se pri kliku na **Potpiši** pojavi „Potpis ne može da se postavi“, piše i
šta treba ispraviti (npr. pozicija van strane). Ispravite poziciju ili
izaberite drugu stranu.

### „Folder za potpisane fajlove ne postoji“

Izabrani folder je obrisan, premešten ili na disku koji nije priključen.
Izaberite drugi folder u Podešavanjima.

### „Potpisani fajl bi zamenio original“

Sa trenutnim nastavkom i folderom, ime potpisanog fajla bilo bi isto kao ime
originala. Promenite nastavak ili folder u Podešavanjima.

### macOS kaže da je aplikacija „oštećena“

Fajl je izmenjen ili nepotpuno preuzet. Nemojte je pokretati: preuzmite je
ponovo i proverite kontrolni zbir (vidi README).

## 17. Česta pitanja

**Da li mi treba internet?**
Ne. Aplikacija radi bez interneta i ne otvara nijednu mrežnu vezu.

**Da li aplikacija čuva moj PIN?**
Ne. PIN se šalje kartici jednom i odmah briše iz polja. Nigde se ne zapisuje.

**Zašto pri drugom potpisivanju nije tražila PIN?**
Jer ste još prijavljeni na karticu. Prijava traje dok se ne odjavite, ne
zaključate ekran, Mac ne zaspi ili 15 minuta ne potpisujete.

**Mogu li da potpišem dokument koji je neko već potpisao?**
Da, ako nije zaključan. Vaš potpis se dodaje, a postojeći potpisi ostaju
ispravni.

**Šta ako Adobe Acrobat kaže da je potpis „nepoznat“?**
Vidi [Kako primalac proverava potpis](#kako-primalac-proverava-potpis).
Najčešće Acrobat samo ne veruje MUP-ovim sertifikatima na tom računaru.

**Mogu li da potpišem bez vidljivog potpisa na strani?**
Da: isključite „Vidljiv potpis na strani“. Potpis važi isto.

**Mogu li da upišem drugačije ime na potpisu?**
Ne. Ime je uvek iz sertifikata. Birate samo ćirilicu ili latinicu i velika
ili mala slova.

**Da li radi sa Pošta USB tokenom ili drugim karticama?**
Još ne. Podržane su lične karte (MUP), a karta za strance još nije
isprobana.

**Da li radi na Windows-u ili starijem macOS-u?**
Ne. Samo Mac sa Apple čipom i macOS 26 ili noviji.

**Gde je dnevnik potpisivanja?**
U `~/Library/Application Support/QESSigner/log/signing.jsonl` (vidi
[Dnevnik potpisivanja](#14-dnevnik-potpisivanja)).

## 18. Podrška i odgovornost

QES potpisivanje je **besplatno**. Aplikacija se daje **takva kakva jeste,
bez ikakve garancije**, i svako ko je koristi čini to na sopstvenu
odgovornost (MIT licenca). Pre slanja proverite potpisane dokumente.

Aplikacija **nije proizvod MUP-a Republike Srbije** niti bilo kog
sertifikacionog tela i nije povezana sa njima.

Firmama i organizacijama nudimo podršku, obuku i druge usluge. Pišite nam na
**hello@nemalena.com** ([nemalena.com](https://nemalena.com)).
