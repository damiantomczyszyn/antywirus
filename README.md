# Aegis AV

> **Ta gałąź zawiera sam symulator** — nieszkodliwą atrapę do sprawdzania
> antywirusa, który leży na gałęzi `claude/antivirus`. Oba razem są na
> `claude/keen-galileo-gkrnhj`.
>
> Zanim cokolwiek uruchomisz, przeczytaj [`docs/SAFETY.md`](docs/SAFETY.md)
> i [`malware-sim/README.md`](malware-sim/README.md).

Antywirus z analizą hybrydową oraz nieszkodliwy symulator złośliwego
oprogramowania, na którym widać, że ta analiza działa. Projekt edukacyjny:
pokazuje, jak działa wykrywanie, i nie udaje produktu komercyjnego.

```
┌─ sygnatury ──┐  ┌─ heurystyka ─┐  ┌─ baza sieci ──┐  ┌─ zachowanie ─┐
│ skrót + wzór │  │ budowa pliku │  │ adresy C2     │  │ co to ROBI   │
└──────┬───────┘  └──────┬───────┘  └──────┬────────┘  └──────┬───────┘
       └─────────────────┴─────────────────┴──────────────────┘
                                 ▼
                    łączenie głosów (premia za zgodność)
                                 ▼
              czysty / niski / średni / wysoki / krytyczny
```

Każda warstwa osobno ma lukę: sygnatura nie zna nowego wirusa, heurystyka myli
spakowany instalator ze szkodnikiem, a zachowanie widać dopiero, gdy coś się
dzieje. Aegis pyta wszystkie i **łączy ich głosy**. Wzór i uzasadnienie są
w [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Co potrafi

* **Skanowanie** plików, folderów i archiwów, z wyjaśnieniem każdego wykrycia.
* **Ochrona w czasie rzeczywistym** — każdy nowy lub zmieniony plik jest
  sprawdzany od razu.
* **Zatrzymywanie po zachowaniu.** Gdy jakiś program zaczyna niszczyć
  dokumenty, Aegis ustala, *który* to program, wstrzymuje go i pyta, co dalej.
  Nie potrzebuje do tego żadnej sygnatury.
* **Baza wirusów z internetu**, aktualizowana samoczynnie co dobę.
* **Kwarantanna**, z której plik można odzyskać co do bajtu.
* **Okno graficzne** oraz wiersz poleceń, które widzą ten sam stan.

![Okno z pytaniem o zatrzymany program](docs/img/zatrzymany-program.png)

![Wyniki skanowania](docs/img/skanowanie.png)

## ⚠️ Zanim uruchomisz

W katalogu `malware-sim/` leży **atrapa** złośliwego kodu. Wytwarza *sygnały*
(pliki EICAR, znaczniki, serie zapisów, połączenia z `127.0.0.1`), a nie
*skutki*: działa tylko na plikach, które sama utworzyła, w jednym oznaczonym
katalogu, nie łączy się z internetem i wszystko da się cofnąć jednym poleceniem.
Granice są wymuszone w kodzie — patrz [`docs/SAFETY.md`](docs/SAFETY.md).

Mimo to uruchamiaj ją na maszynie wirtualnej albo w kontenerze: Twój systemowy
antywirus zareaguje na pliki EICAR, i słusznie.

## Instalacja

Wymagany jest Python 3.10 lub nowszy. Projekt powstał i jest testowany **na
Linuksie**. Kod przewiduje Windows i macOS, ale nikt go tam jeszcze nie
uruchomił.

```bash
git clone -b claude/keen-galileo-gkrnhj https://github.com/damiantomczyszyn/antywirus
```

(Gałąź `main` zawiera na razie tylko licencję; [co jest w której](#gałęzie).)

```bash
cd antywirus/antivirus
```

Więcej nie trzeba, ale warto dodać dwie paczki. Z `watchdog` jądro samo zawiadamia
o zmianach, i to od razu; bez niej Aegis przegląda foldery w kółko i przy stu tysiącach
plików zauważa niektóre dopiero po kilkunastu sekundach. `psutil` daje dokładniejsze
dane o procesach. Okno potrzebuje Tkintera, który na Debianie i Ubuntu też jest osobną
paczką. Na Ubuntu 24.04 wystarczą paczki z systemu:

```bash
sudo apt install python3-tk python3-watchdog python3-psutil
```

Gdzie indziej zainstaluj paczki w środowisku wirtualnym. Poza nim nowsze systemy
odrzucają `pip install` (`externally-managed-environment`).

```bash
python3 -m venv .venv && source .venv/bin/activate
```

```bash
python3 -m pip install -r requirements.txt
```

Na Debianie i Ubuntu wymaga to paczki `python3-venv`, a okno nadal `python3-tk`.
Środowisko włącza się w każdym nowym terminalu od nowa: w tym samym katalogu,
poleceniem `source .venv/bin/activate`.

Kto chce uruchamiać Aegis z dowolnego katalogu, może go w tym środowisku
zainstalować: `python3 -m pip install .`. Okno otwiera wtedy `aegis-gui`, a zamiast
`python3 -m aegis` wystarczy `aegis`. Po każdym `git pull` trzeba to powtórzyć.

## Uruchomienie

```bash
python3 run_gui.py
```

Ochrona w czasie rzeczywistym włącza się razem z oknem i pilnuje folderów
z dokumentami, pulpitu i pobranych plików. Inne foldery dodasz w zakładce
*Ochrona w czasie rzeczywistym*. Kto doda `/media` (w Fedorze `/run/media`), temu Aegis
sprawdzi każdy podłączony pendrive. Pilnowany folder może być dowiązaniem, na przykład
na inny dysk. Za dowiązaniami, które leżą dopiero w jego środku, Aegis nie idzie:
miejsce, do którego prowadzą, trzeba dodać osobno.

To samo z terminala, w katalogu `antywirus/antivirus`:

| polecenie | co robi |
|---|---|
| `python3 -m aegis scan ŚCIEŻKA` | skanuje (`--quick`, `--full`, `--quarantine`, `--json`) |
| `python3 -m aegis realtime` | ochrona do przerwania Ctrl+C (`--paths KATALOG…`) |
| `python3 -m aegis suspended list` | programy wstrzymane za podejrzane zachowanie |
| `python3 -m aegis suspended end PID` | kończy program i zabiera jego plik do kwarantanny |
| `python3 -m aegis suspended resume PID` | wznawia program, któremu ufasz |
| `python3 -m aegis quarantine list` | zawartość kwarantanny (`restore ID`, `delete ID`, `purge`) |
| `python3 -m aegis update` | pobiera nową bazę wirusów |
| `python3 -m aegis db stats` | co jest w bazie (`export PLIK`, `import PLIK`, `remove ŹRÓDŁO`) |
| `python3 -m aegis db sources` | skąd pochodzi baza (`enable ŹRÓDŁO`, `disable ŹRÓDŁO`) |
| `python3 -m aegis status` | stan ochrony |

Kody wyjścia nadają się do skryptów i crona: `0` czysto, `1` znaleziono
zagrożenia lub ktoś czeka na decyzję, `2` błąd, przerwane skanowanie albo pliki
lub foldery, których nie dało się odczytać. Podsumowanie wymienia też pliki
zaledwie podejrzane (poziom niski), sprawdzone częściowo, na przykład archiwa
z hasłem, i pominięte, bo są większe niż limit z ustawień (64 MB). Kodu one nie
zmieniają, ale kto wskaże taki pominięty plik wprost, dostanie `2`, bo nikt go nie
sprawdził.
Nazwa, która nie jest poprawnym UTF-8, jest rozpisana: `\udcb3` to bajt `b3`.
Z wyniku `--json` odtworzy ją w Pythonie `os.fsencode`.

## Pokaz: antywirus kontra atrapa

Trzy terminale, po jednym na każdy krok, wszystkie w katalogu repozytorium
(`antywirus`). Polecenia wpisuj razem z nawiasami: dzięki nim terminal w tym
katalogu zostaje.

**1.** Przygotuj dokumenty, które będą celem ataku (piaskownica powstaje
w katalogu tymczasowym):

```bash
(cd malware-sim && python3 -m simulator prepare --sandbox /tmp/aegis-sim-lab)
```

**2.** Włącz ochronę tego katalogu — w terminalu albo w oknie, dodając folder
`/tmp/aegis-sim-lab`:

```bash
(cd antivirus && python3 -m aegis realtime --paths /tmp/aegis-sim-lab)
```

**3.** Zaatakuj:

```bash
(cd malware-sim && python3 -m simulator run ransomware --sandbox /tmp/aegis-sim-lab --confirm)
```

Po kilkunastu dokumentach atrapa stoi, a symulator pisze `ANTYWIRUS WSTRZYMAŁ
ATRAPĘ`. Zdecyduj w oknie albo w pierwszym terminalu, bo pozostałe są zajęte (`PID`
podaje pierwsze polecenie):

```bash
(cd antivirus && python3 -m aegis suspended list)
```

```bash
(cd antivirus && python3 -m aegis suspended end PID)
```

Część dokumentów zdążyła przepaść, bo antywirus musi najpierw *zobaczyć* atak.
Które to były, mówi `suspended list`, a wszystkie wymienia dziennik,
`~/.aegis/aegis.log`. Na koniec odzyskaj je i posprzątaj:

```bash
(cd malware-sim && python3 -m simulator restore --sandbox /tmp/aegis-sim-lab)
```

```bash
(cd malware-sim && python3 -m simulator clean --sandbox /tmp/aegis-sim-lab --confirm)
```

Pozostałe scenariusze i to, czego po każdym się spodziewać, opisuje
[`malware-sim/README.md`](malware-sim/README.md).

## Baza wirusów

Mała baza startowa jest w programie: plik testowy EICAR, znaczniki symulatora
i ogólne wzorce złośliwych skryptów. Reszta pochodzi z otwartych źródeł. Stan
sprawdzony na żywo **2026-12-24**:

| źródło | domyślnie | stan |
|---|---|---|
| baza wbudowana | ✅ | 18 wskaźników, działa bez sieci |
| `github_curated` | ✅ | ta sama baza, poprawiana w tym repozytorium |
| Feodo Tracker | ✅ | działa bez klucza; 5 aktywnych serwerów C2 |
| MalwareBazaar, URLhaus, ThreatFox | 🔑 | **najcenniejsze**: skróty i adresy z ostatnich dni; wymagają darmowego klucza |
| Feodo Tracker, lista agresywna | ⬜ | 7607 adresów, także dawno nieaktywnych — możliwe fałszywe alarmy |
| SSL Blacklist (certyfikaty) | ⬜ | działa, ale to odciski certyfikatów TLS, nie plików |
| SSL Blacklist (adresy IP) | ⬜ | wygaszona przez abuse.ch; odpowiada pustą listą |
| ClamAV (`daily.cvd`) | ⬜ | odmawia pobrania z naszej sieci (HTTP 403) |

**Warto zdobyć klucz.** Od kiedy abuse.ch zamknęło anonimowe pobieranie, bez
klucza przybywają tylko adresy z Feodo. Darmowy klucz z
[auth.abuse.ch](https://auth.abuse.ch/) wpisuje się raz, w zakładce *Ustawienia*.
Aegis włącza wtedy wszystkie trzy źródła i od razu je pobiera. Kto nie używa okna,
podaje klucz w zmiennej `AEGIS_ABUSE_CH_KEY`, a źródła włącza poleceniem:

```bash
python3 -m aegis db enable malwarebazaar_recent urlhaus_online threatfox_recent
```

Z tymi źródłami baza zajmuje kilkadziesiąt megabajtów, a podczas zapisu potrzebuje przez
chwilę jeszcze dwa razy tyle. Gdy na dysku brakuje miejsca, nowa lista nie jest
zapisywana, a poprzednia działa dalej.

Z czym porównywane są wskaźniki:

| wskaźnik | z czym |
|---|---|
| skrót pliku, wzorzec | z każdym sprawdzanym plikiem |
| adres IP | z połączeniami działających programów |
| adres URL | ze skryptami i programami, dokładnie co do znaku, oraz z poleceniami, którymi uruchamia się programy |
| domena | tylko z adresami w tych poleceniach |

Połączenie widać wyłącznie po numerze IP. O nazwy z listy Aegis nikogo nie pyta, bo
odpowiadałyby serwery przestępców, więc program, który sam łączy się z domeną
z listy, nie zostanie po tym rozpoznany. Listę programów przegląda co dwie sekundy,
więc krótsze polecenie też może mu umknąć.

Sama wzmianka nie wywołuje alarmu: lista adresów, historia przeglądarki, poczta
i dokumentacja mogą je wymieniać. W skrypcie i w programie liczy się natomiast każdy
adres URL z listy, nawet w komentarzu. Skrypt Aegis poznaje po nazwie (`.sh`, `.py`,
`.js`, `.desktop`, `Makefile`…) albo po `#!` na początku.

**Wyłączenie źródła**, w zakładce *Baza wirusów* albo poleceniem `db disable`, usuwa
z bazy to, co podawało tylko ono. Wyjątkiem są skróty zebrane z MalwareBazaar
i ClamAV. Nie da się ich pobrać drugi raz, więc zostają, dopóki nie usunie ich
polecenie `python3 -m aegis db remove malwarebazaar_recent`.

**Własną listę** dodaje `python3 -m aegis db import PLIK`, a cofa
`python3 -m aegis db remove import`. To plik JSON, taki jak z `db export`, w którym
wystarczy podać `[{"kind": "sha256", "value": "…", "name": "Moja.Nazwa"}]`. Poza
skrótami (`sha256`, `sha1`, `md5`) mogą to być adresy (`url`, `domain`, `ipv4`)
i wzorce (`pattern`): co najmniej cztery bajty zapisane szesnastkowo, gdzie `??` to
dowolny bajt, więc zamiast `WIRUS` trzeba podać `5749525553`. Wskaźniki, które
wywoływałyby fałszywe alarmy, jak adres domowego routera, `8.8.8.8`, `github.com` czy
skrót pustego pliku, są pomijane.

Czego nie udało się sprawdzić: źródeł z kluczem (nie mieliśmy go, adresy są
z dokumentacji abuse.ch) oraz odczytu prawdziwego pliku ClamAV (tylko plik
przygotowany w teście).

## Gałęzie

| gałąź | zawiera |
|---|---|
| `claude/antivirus` | sam antywirus |
| `claude/malware-simulator` | sam symulator |
| `claude/keen-galileo-gkrnhj` | wszystko razem, z testami jednego na drugim |

Antywirusa i próbki trzyma się osobno, żeby dało się sklonować sam produkt bez
ściągania czegokolwiek, co wygląda jak wirus.

```
antywirus/
├── antivirus/
│   ├── aegis/
│   │   ├── engine/        łączenie głosów warstw w jeden wynik
│   │   ├── core/          skaner, sygnatury, heurystyki, kwarantanna
│   │   ├── intel/         pobieranie bazy wirusów
│   │   ├── realtime/      ochrona, zachowanie, ustalanie sprawcy, reakcja
│   │   ├── gui/           okno i jego logika (testowalna bez ekranu)
│   │   └── cli.py         wiersz poleceń
│   ├── tests/
│   └── run_gui.py
├── malware-sim/simulator/  piaskownica, atrapy, scenariusze
└── docs/                   architektura, zasady bezpieczeństwa, interfejsy modułów
```

## Testy

Polecenia wpisuj w katalogu repozytorium. Potrzebny jest `pytest`: na Ubuntu
z paczki `python3-pytest`, a w środowisku wirtualnym razem z resztą:

```bash
python3 -m pip install -r antivirus/requirements-dev.txt
```

```bash
(cd antivirus && python3 -m pytest)
```

```bash
(cd malware-sim && python3 -m pytest)
```

Testy nie sięgają do internetu ani do prawdziwego `~/.aegis`. Część z nich
uruchamia prawdziwe programy, które szyfrują przygotowane pliki, i sprawdza, czy
zostały zatrzymane — oraz czy zwykła praca (kopiowanie zdjęć, `git clone`,
pakowanie) nie została. Testy okna potrzebują ekranu i Tkintera; bez nich są
pomijane.

## Czego to nie jest

**To nie zastępuje prawdziwego antywirusa.**

* **Reaguje po fakcie.** Nie ma sterownika w jądrze, więc nie zablokuje pliku
  przed otwarciem. Zanim atak zostanie rozpoznany i zatrzymany, część plików
  przepada: w naszych próbach zwykle 15–45, a w najgorszych około 110, gdy pliki
  niszczyło sześć procesów naraz, a brakowało paczki `watchdog`. Gdy obok
  rozpakowuje się archiwum z tysiącami plików, trwa to sekundę do trzech, a przez
  ten czas może ich przepaść i 300. Kto skończy wcześniej, tego Aegis już tylko
  nazwie, wymieni straty i zapyta, co zrobić z jego plikiem. Kopii zapasowej nic nie
  zastąpi.
* **Pilnuje, dopóki działa.** Wstrzymany program, którego nikt nie dogląda, może
  zostać obudzony, choćby przez zamknięcie terminala. Decyzję lepiej podjąć od
  razu.
* **Sprawcę ustala tylko na Linuksie**, i tylko wśród programów tego samego
  użytkownika (uruchomiony jako root — wszystkich). Gdzie indziej szkody zgłosi,
  ale może nie umieć wskazać winnego.
* **Baza sygnatur to ułamek** tego, co mają ClamAV i produkty komercyjne.
* Nie rozpakowuje programów, nie emuluje kodu i nie broni się przed kimś, kto ma
  prawa administratora.

## Licencja

Apache-2.0 — patrz [LICENSE](LICENSE).
