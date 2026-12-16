# Doprinos / Contributing

## Srpski

Hvala na interesovanju. Ovo je mali projekat koji jedna osoba održava u
slobodno vreme. Prijave se čitaju kad za to ima vremena, bez obećanog roka
za odgovor, i ne možemo da obećamo da će svaki predlog biti prihvaćen.

**Lični podaci.** Sve na GitHub-u je javno. Ne prilažite potpisane PDF-ove,
snimke ekrana, dnevnik potpisivanja (`signing.jsonl`) ni sertifikate na
kojima se vide ime, JMBG ili drugi lični podaci. Ako je ime ili broj deo
poruke, zamenite ga sa „XXX“.

**Bezbednosni problemi** se ne prijavljuju javno: pogledajte
[SECURITY.md](SECURITY.md).

**Prijava greške.** Otvorite „issue“ preko obrasca i navedite verziju
aplikacije, verziju macOS-a, vrstu kartice i tačnu poruku.

**Izmene koda (pull request).**

1. Za sve osim sitnih ispravki prvo otvorite „issue“ i opišite šta
   predlažete, da se dogovorimo pre nego što uložite vreme.
2. Jedna izmena po pull request-u, što manja. Pull request može biti
   zatvoren i bez spajanja.
3. Testovi moraju da prođu, a nova funkcija ili ispravka treba da ima svoj
   test. Za testove koristite samo generisane PDF-ove i test ključeve, nikad
   prave dokumente ili kartice:

   ```bash
   .venv/bin/python -m unittest discover -s tests -t .
   ```

4. Tekst koji korisnik vidi piše se na srpskom (latinica).
5. Kod koji šaljete objavljuje se pod MIT licencom, kao i ostatak projekta.

Izmene u potpisivanju, rukovanju PIN-om ili proveri dokumenata (preflight)
moraju imati testove, pregledaju se posebno pažljivo i mogu biti odbijene i
kad rade.

**Firme i organizacije** kojima treba zagarantovana podrška, obuka ili
izmene po meri: hello@nemalena.com

## English

Thank you for your interest. This is a small project one person maintains
in spare time. Issues are read when time allows, with no promised response
time, and not every proposal can be accepted.

**Personal data.** Everything on GitHub is public. Do not attach signed
PDFs, screenshots, the signing log (`signing.jsonl`) or certificates that
show names, ID numbers (JMBG) or other personal data. If a name or number is
part of a message, replace it with "XXX".

**Security problems** are not reported publicly: see
[SECURITY.md](SECURITY.md).

**Bug reports.** Open an issue using the form, with the app version, macOS
version, card type and the exact message.

**Pull requests.**

1. For anything beyond a small fix, open an issue first and describe what
   you propose, so we can agree before you spend time on it.
2. One change per pull request, as small as possible. A pull request may
   be closed without being merged.
3. The tests must pass, and a new feature or fix should come with its own
   test. Tests use generated PDFs and test keys only, never real documents
   or cards:

   ```bash
   .venv/bin/python -m unittest discover -s tests -t .
   ```

4. Text the user sees is written in Serbian (Latin script).
5. Code you contribute is published under the MIT licence, like the rest of
   the project.

Changes to signing, PIN handling or document checks (preflight) must come
with tests, are reviewed with extra care and may be declined even when they
work.

**Companies and organisations** that need guaranteed support, training or
custom work: hello@nemalena.com
