"""Serbian Latin UI text. No Qt."""


def plural(n: int, one: str, few: str, many: str) -> str:
    """Serbian count agreement: 1 fajl, 2 fajla, 5 fajlova, 21 fajl, 12 fajlova."""
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


def files(n: int) -> str:
    return f"{n} {plural(n, 'fajl', 'fajla', 'fajlova')}"


def sign_button(n: int) -> str:
    return f"Potpiši {files(n)}" if n else "Potpiši"


PIN_STATE = {
    "normal": ("PIN: u redu", ""),
    "low": ("PIN: već je bilo pogrešnih pokušaja", "warn"),
    "final_try": ("PIN: POSLEDNJI POKUŠAJ", "danger"),
    "locked": ("PIN: BLOKIRAN", "danger"),
}

FINAL_TRY_SHEET = (
    "Kartica prijavljuje POSLEDNJI pokušaj. Ako je PIN pogrešan, kartica će biti "
    "blokirana i moraćete da je odblokirate (PUK kodom ili u MUP-u).")
FINAL_TRY_ACK = "Razumem: proverio/la sam PIN i siguran/na sam da je tačan"

# ---- O aplikaciji ----------------------------------------------------------
MAKER = "Nemalena"
MAKER_SITE = "https://nemalena.com"
CONTACT = "hello@nemalena.com"
ABOUT_WHAT = ("Potpisivanje PDF dokumenata kvalifikovanim elektronskim potpisom "
              "sa lične karte.")
ABOUT_FREE = "Korišćenje aplikacije je besplatno."
ABOUT_AS_IS = ("Aplikacija se daje takva kakva jeste, bez ikakve garancije, i svako "
               "ko je koristi čini to na sopstvenu odgovornost.")
ABOUT_BUSINESS = ("Firmama i organizacijama nudimo podršku, obuku i druge usluge. "
                  "Pišite nam na {contact}.")
ABOUT_OFFLINE = ("Radi bez interneta: dokumenti i podaci sa kartice ne šalju se nigde.")
ABOUT_NOT_MUP = "Aplikacija nije proizvod MUP-a Republike Srbije."

FILE_CHANGED = ("fajl je promenjen posle provere, pa nije potpisan. Proveren je ponovo: "
                "pogledajte ga, pa ga potpišite.")

PIN_NOT_DIGITS = ("U PIN-u ima i znakova koji nisu cifre. Ako je vaš PIN samo od cifara, "
                  "proverite raspored tastature pre potpisivanja.")

WRONG_PIN = ("PIN nije prihvaćen. Aplikacija NE pokušava ponovo, da kartica ne bi bila "
             "blokirana. Proverite PIN pre sledećeg pokušaja.")

STATUS_SIGNED = "Potpisan"
STAMP_DROPPED = "bez vidljivog potpisa: dokument je sertifikovan"
STAMP_DROPPED_WHY = ("Autor je dokument sertifikovao, pa bi vidljivi potpis njegov potpis "
                     "označio kao izmenjen. Zato je vaš potpis dodat bez prikaza na strani; "
                     "važi isto kao vidljivi.")
STATUS_CHECKING = "provera…"
STATUS_FAILED = "Nije potpisan"

TSA_TOOLTIP = ("Vremenski žig nije dostupan: server za vremenski žig (TSA) nije podešen. "
               "Potpis se pravi bez vremenskog žiga (PAdES B-B), kao i do sada.")
