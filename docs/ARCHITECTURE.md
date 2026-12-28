# Architektura Aegis AV

## Dlaczego hybrydowo

Każda warstwa wykrywania ma wadę, której sama nie naprawi:

| warstwa | widzi | nie widzi |
|---|---|---|
| sygnatury (skrót) | dokładnie to, co ktoś już opisał | niczego nowego — wystarczy zmienić jeden bajt |
| wzorce bajtowe | rodziny, nie konkretne pliki | kodu spakowanego lub zaszyfrowanego |
| heurystyka | podejrzaną *budowę* pliku | zamiarów — instalatory też są spakowane |
| baza sieci | znane serwery C2 | kodu, który jeszcze nie zadzwonił do domu |
| zachowanie | nieznane szkodniki, po tym, co **robią** | niczego, dopóki się nie zacznie |

Aegis pyta wszystkie pięć i łączy ich głosy w jednej funkcji:
`aegis/engine/verdict.py::fuse()`.

## Punktacja

```
wkład warstwy = min(limit, najmocniejsze + 0,4 × suma pozostałych)

limit:  sygnatura 100 | zachowanie 85 | sieć 80 | heurystyka 55

wynik = min(100, Σ wkładów × (1 + 0,15 × (liczba_warstw − 1)))
                              └── premia za zgodność warstw

0–15 czysty | 15–40 niski | 40–70 średni | 70–100 wysoki | 100 krytyczny
```

Dwie konsekwencje są celowe:

1. **Sama heurystyka nie zabierze pliku.** Jej limit to 55 punktów, najwyżej
   poziom *średni*, a przy samych poszlakach Aegis tylko zgłasza. Spakowany
   instalator nie trafi do kwarantanny za to, że jest spakowany.
2. **Zgoda warstw znaczy więcej niż suma.** Program spakowany (heurystyka, 30),
   który *do tego* szyfruje dokumenty (zachowanie, 55), dostaje 97,8 punktu,
   choć żadna z warstw osobno nie przekroczyła progu reakcji.

Rozbicie punktów każdego wykrycia pokazuje okno i wiersz poleceń, żeby było
widać *dlaczego*, a nie samo „wykryto zagrożenie”.

## Przepływ

```
        okno (gui/app.py)            wiersz poleceń (cli.py)
                 └───────────┬───────────────┘
                 gui/controller.py — cała logika, bez Tkintera
      ┌──────────────────────┼─────────────────────────┐
      ▼                      ▼                         ▼
  SKANOWANIE          CZAS RZECZYWISTY             BAZA WIRUSÓW
  core/scanner        realtime/watcher             intel/feeds
  skrót → wzorce →    każda zmiana pliku idzie     pobieranie, parsery,
  heurystyka →        dwiema drogami:              synchronizacja źródeł
  archiwa             ├─ skan pliku ──► core           │
      │               └─ zdarzenie ──► behavior        │
      │                  ▲   kto to zrobił? attribution│
      │     procmon ─────┘   procesy i połączenia      │
      ▼                      ▼                         ▼
  engine/verdict.fuse()  ◄── dowody ──►  core/signatures (SQLite)
      ▼
  realtime/responder — kwarantanna pliku, wstrzymanie lub zakończenie programu
      ▲
  realtime/trial — sprawdza, czy wstrzymano właściwy program
```

## Skanowanie — `aegis/core/`

Plik jest czytany raz: powstają trzy skróty, dopasowywane są wzorce (szesnastkowe,
z maskami `??`), potem heurystyka, a archiwa (zip, tar, gzip, bzip2, xz i lzma) są
otwierane z limitami głębokości, liczby plików i rozmiaru, żeby bomba dekompresyjna
nie zapchała pamięci.

* **Adresy z listy zagrożeń** są szukane tylko w tym, co da się uruchomić: w skryptach
  i programach, także w archiwach. Zdradza to nazwa albo pierwsze bajty. Tekst bez
  rozszerzenia i bez `#!` uchodzi za notatkę, bo tak wyglądają też skrzynka pocztowa
  i historia przeglądarki. Liczy się dokładnie ten adres, a nie jego serwer,
  bo ten może należeć do szkoły, na której stronę ktoś się kiedyś włamał. Plik, który
  wymienia ponad 64 serwery, sam jest listą adresów i niczego z nich nie pobiera.
* **Czego nie sprawdzono, o tym jest mowa.** Plik nieczytelny, za duży albo
  sprawdzony częściowo jest tak opisany; nigdy nie uchodzi za czysty. To samo
  dotyczy folderu, którego nie da się otworzyć albo który wykluczono w ustawieniach,
  archiwum z hasłem i formatów, których Aegis nie otwiera: 7z, RAR, Zstandard, LZ4,
  lzip, CAB, deb i RPM.
* **Nazwa folderu nikogo nie zwalnia.** `venv`, `node_modules` czy `.git` może założyć
  każdy, a paczki to częsta droga na dysk. Kto mimo to chce coś pomijać po nazwie,
  wpisuje ją w `excluded_names` w pliku `config.json`.
* **Opis archiwum to tylko twierdzenie.** Wystarczy zmienić w nim kilka bajtów, a
  jeden program zobaczy pusty plik, inny wirusa. Dlatego skompresowane dane są czytane
  do rzeczywistego końca, a gdy dwa nagłówki sobie przeczą, sprawdzane są obie wersje.
  To samo spotyka pliki, o których milczy spis treści, i archiwa sklejone jedno za
  drugim, bo część programów otwiera ostatnie, a część pierwsze. Uszkodzony fragment nie
  zasłania tego, co leży za nim.
* **Kto wskazuje miejsce, wie, co robi.** Skan całego systemu omija `/proc`, `/sys`,
  `/dev`, `/run` i `/snap`, a z nich zagląda tylko do `/run/media`, gdzie wiele
  dystrybucji montuje pendrive'y. Folder podany wprost jest sprawdzany i pilnowany
  także tam, chyba że wykluczył go sam użytkownik. Widoku jądra (`/proc`, `/sys`)
  Aegis nie czyta nigdy, bo nie ma tam plików, a czytanie niektórych się nie kończy.
* **Zaufane pliki.** Plik przywrócony z kwarantanny jest zapamiętany po skrócie
  SHA-256, bo inaczej ochrona zabrałaby go sekundę później. Zmiana choćby
  jednego bajtu unieważnia zaufanie. Spakowany jest wciąż tym samym plikiem, więc
  archiwum nie trafia przez niego do kwarantanny. Zaufanie dotyczy zawartości, a nie
  zachowania: na program, który niszczy dokumenty, ochrona i tak zareaguje.
* **Własny program zostaje w całości.** Pliki działającego Aegis są pełne tego, czego
  szuka, więc poszlaki w ich budowie się nie liczą; sygnatury tak. Do kwarantanny ani do
  usunięcia i tak nie trafią, bo bez nich nie byłoby czym ich przywrócić.
* **Kwarantanna** trzyma każdy plik osobno, z własnym opisem i kluczem, więc
  uszkodzenie jednego wpisu nie szkodzi innym, a okno i terminal mogą odkładać
  pliki jednocześnie. Zawartość jest zaciemniona XOR-em: nie dla tajności (klucz
  leży obok), tylko żeby próbki nie dało się uruchomić dwuklikiem.
* **Tylko ten plik i tylko to miejsce.** Oryginał znika dopiero wtedy, gdy jego kopia
  leży w skarbcu; wersja zapisana w międzyczasie zostaje na miejscu. Jeśli treść zmieniła
  się od skanowania, jest sprawdzana jeszcze raz i liczy się nowa ocena: umowa odtworzona
  z kopii zapasowej nie zniknie za to, co było w niej przedtem. Przywrócony plik
  wraca tam, skąd go zabrano. Jeśli ktoś inny podstawił po drodze dowiązanie, Aegis
  odmawia, bo jako root mógłby usunąć lub utworzyć plik w cudzym katalogu.
  Niedokończone kopie po przerwanym programie znikają: ze skarbca po godzinie, a z folderu,
  do którego wracał plik, przy następnym przywracaniu.
* **Nikt nie dostaje przy okazji nowych praw.** Plik wraca z dawnym właścicielem
  i prawami, a na Linuksie także z listą dostępu (ACL) i atrybutami. Folder, którego już
  nie ma, powstaje z takimi prawami, jakie miał. Czego nie dało się odtworzyć, mówi
  komunikat; prawa są wtedy węższe, nigdy szersze.

## Baza wirusów — `aegis/intel/`

Każde źródło ma w bazie własny wpis o każdym swoim wskaźniku. Po pobraniu listy, która
jest pełnym obrazem stanu, wpisy z niej wycofane znikają też u nas — inaczej adres
oddany komuś uczciwemu zgłaszałby się w nieskończoność. Tylko lista całkiem pusta
niczego nie wycofuje, bo częściej świadczy o kłopotach serwera niż o końcu zagrożeń. Sam
wskaźnik zostaje, dopóki podaje go jeszcze ktoś inny. Jeśli źródła mówią o nim co
innego, liczy się ocena najsurowsza, a z równie surowych ta, która zna nazwę rodziny; o
tym, co jest w bazie wbudowanej, rozstrzyga zawsze ona. Prywatne adresy IP, publiczne
serwery DNS, wielkie wspólne hosty, strony, które wymienia co drugi program, zbyt ogólne
wzorce i skrót pustego pliku są odrzucane, skądkolwiek przyszły. Tak samo końcówki,
które należą do wszystkich, jak `com.pl` czy `github.io`, bo domena na liście obejmuje
wszystkie nazwy pod nią. Same te nazwy przechodzą: `zly.github.io` ma swojego
właściciela.

Zapis dużej listy trwa kilka sekund, ale nikt na niego nie czeka: każdy, kto o coś pyta
— ochrona przy każdym pliku i połączeniu — ma własne połączenie z bazą i do końca zapisu
widzi jej poprzedni stan.

Każde źródło ma własną datę. To, że jedno odpowiada, nic nie mówi o pozostałych: mogą od
miesiąca nie przyjmować klucza. Samoczynna aktualizacja pobiera więc te z włączonych,
których ostatnie udane pobranie jest starsze niż ustawiony odstęp, a te, z którymi się nie
udało, próbuje pobrać ponownie po godzinie. *Pulpit* wymienia z nazwy źródła
przestarzałe i nigdy niepobrane i mówi dlaczego. Jeśli serwer zawiódł dopiero dziś, a lista
z wczoraj nadal działa, jest to uwaga, a nie ostrzeżenie.

Źródła, które wymagają klucza, są wyłączone, dopóki go nie ma. Wpisanie go w oknie włącza
je i pobiera, z wyjątkiem tych, które użytkownik wyłączył mimo klucza (`feeds_declined`).

Wyłączenie źródła usuwa jego wpisy, bo nikt by ich już nie odświeżał. Skróty
z MalwareBazaar i ClamAV zbierają się z dnia na dzień i nie da się ich pobrać drugi
raz, dlatego zostają. Usuwa je dopiero polecenie `aegis db remove`.

Uszkodzony plik bazy jest odkładany jako `signatures.uszkodzona.db` i zaczyna się nowa
baza. Przechodzi do niej wszystko, co da się jeszcze odczytać, bo skrótów z MalwareBazaar
i ClamAV ani własnych list nikt nie pobierze drugi raz. Jedna zepsuta strona pliku
kosztuje zwykle najwyżej kilkadziesiąt wskaźników. Tylko bez pierwszej, z opisem całego
pliku, nie da się odczytać niczego. Listy z internetu pobiera od nowa najbliższa
aktualizacja. Co się stało, mówi *Pulpit* i każde polecenie, dopóki ktoś tego nie
przeczyta, bo pierwsze mogło się na to natknąć zadanie, którego wyniku nikt nie ogląda.
Wyniki `scan --json` i `update --json` mają to w polu `notices`. Baza zajęta, niedostępna
albo na pełnym dysku nie jest uszkodzona i zostaje na miejscu.

To, co się zapisuje, jest przez chwilę na dysku dwa razy: w dzienniku i w bazie. Dlatego
Aegis najpierw sprawdza, czy starczy miejsca, a jeśli nie, mówi o tym i zostawia listę,
która jest. Na dysku pełnym do ostatniego bajtu nie da się bazy nawet otworzyć do
odczytu, więc skanowanie i ochrona pracują wtedy na jej kopii w pamięci, dopóki nie
zwolni się miejsce. Jeśli jest przy tym uszkodzona, zostają im do tego czasu tylko
wskaźniki wbudowane.

Pobieranie idzie tylko po HTTPS, również po przekierowaniu, z limitem rozmiaru
(także po rozpakowaniu) i czasu. Lista urwana w połowie nie uchodzi za pełną:
pobieranie jest powtarzane, a gdy to nie pomoże, baza zostaje taka, jaka była.
Odpowiedź, która wcale nie jest listą (strona logowania, „zbyt wiele zapytań”), to
błąd źródła, a nie aktualizacja. Klucz API jest wycinany z komunikatów o błędach.

## Ochrona w czasie rzeczywistym — `aegis/realtime/`

### Czego pilnuje? (`watcher.py`)

O każdej zmianie w pilnowanych folderach i we wszystkim, co leży głębiej, zawiadamia
jądro, przez paczkę `watchdog`. Bez niej Aegis przegląda foldery sam (`rounds.py`).

* **Przeglądanie.** Porównuje rozmiary i daty wszystkich plików, na co wolno mu zużyć
  dziesiątą część jednego rdzenia. Przy 200 000 plików (ok. 80 MB pamięci) pełny obieg
  trwa przez to jakieś 20 sekund. Gdy giną dokumenty albo jakiś program stoi na próbie,
  wolno mu zużyć połowę rdzenia. Szybciej widać to, co zdradza data folderu — pliki
  dodane, usunięte i przemianowane. Razem z nią Aegis pyta o część plików z różnych
  folderów, za każdym razem inną: kto niszczy je po kolei, na tego trafi się, zanim
  porównane będą wszystkie. Gdy folderów są dziesiątki tysięcy, nawet na pytanie
  o wszystkie daty trzeba czekać, więc w przerwach Aegis pyta o niektóre foldery
  i pliki z całego drzewa. Tam, gdzie coś się właśnie działo, i w folderach obok
  zagląda co chwilę. Mały pilnowany folder nie czeka na duży, a dawne foldery nie
  czekają, aż obejrzane będą tysiące nowych plików z archiwum: Aegis zagląda do nich
  w przerwach. Jeśli ktoś zapisze w pliku coś równie długiego i cofnie jego datę, Aegis
  zauważy najwyżej, że dokument został zniszczony; wirusa w takim pliku znajdzie dopiero
  skanowanie. Pamiętany jest najwyżej milion plików; gdy jest ich więcej, każdy
  pilnowany folder ma swój przydział, a te, w których coś zostało pominięte, wymieniają
  pulpit i `aegis realtime`.
* **Obchód.** Jądro nie mówi wszystkiego. O pliku zapisanym przez inną jego nazwę
  (twarde dowiązanie poza pilnowanym folderem) milczy, a gdy dzieje się zbyt wiele
  naraz, część zawiadomień przepada. Dlatego obok nich Aegis też porównuje rozmiary
  i daty (`patrol.py`), tylko powoli: przy kilku tysiącach plików co 5 sekund, przy
  stu tysiącach mniej więcej co minutę, a gdy giną dokumenty i jądro o tym milczy,
  co parę sekund. To, czego nikt jeszcze nie oglądał, idzie tą samą drogą co każda
  inna zmiana. Bywa też, że zawiadomienia są, ale spóźnione: gdy rozpakowuje się
  30 000 małych plików, te o dokumentach stoją w kolejce za nowymi i przychodzą po
  kilku sekundach. Na ten czas Aegis co chwilę pyta o część plików, które już zna,
  i nie czeka, aż jądro o nich powie. O nowych plikach i o usuniętych wciąż dowiaduje
  się od jądra, chyba że jeden jest zaszyfrowaną kopią drugiego. Zdradza to nazwa
  (`umowa.txt.locked`) albo długość: szyfrowanie wydłuża każdy plik o tyle samo. Kto
  w tych kilku sekundach odkłada kopie do innego folderu pod obcymi nazwami albo
  wydłuża każdą inaczej, ten zdąży, a Aegis dopiero potem powie, co przepadło. Zanim
  jednak uzna dokument za usunięty, szuka go w folderach, w których coś się ostatnio
  zmieniło, najpierw w najbliższych i tam, gdzie znalazły się poprzednie: kto sam
  szyfruje swoje pliki, ten często odkłada oryginały gdzie indziej. Ma na to dwie
  sekundy, więc wśród dziesiątek tysięcy folderów może nie trafić na te odłożone
  daleko i głęboko.
* **Limit.** Linux pilnuje każdego folderu z osobna, a miejsca na to ma tyle, ile
  pozwala limit wspólny dla wszystkich programów użytkownika. Foldery, dla których go
  zabrakło, Aegis przegląda sam, jak bez `watchdog`, i pisze w dzienniku, który limit
  podnieść. Dokument przeniesiony z takiego folderu do pilnowanego przez jądro uchodzi
  wtedy za usunięty. To, co pomijane, na przykład `/proc`, miejsca nie zajmuje (`watches.py`).
* **Dyski.** O pendrivie podłączonym w pilnowanym folderze jądro nie zawiadamia, więc
  Aegis co dwie sekundy zagląda do listy dysków (`mounts.py`). Nowy jest odtąd
  pilnowany, a pliki na nim sprawdzane. Dysku sieciowego Aegis tylko pilnuje: zajrzeć
  do wszystkich plików to pobrać je wszystkie. Zmian zrobionych na nim z innego
  komputera jądro nie zgłasza, a obchód go omija, więc tych nie widać.
* **Dowiązania.** Pilnowany folder może być dowiązaniem; liczy się miejsce, do którego
  prowadzi. Za dowiązaniami napotkanymi po drodze Aegis nie idzie, bo mogą prowadzić
  dokądkolwiek, także z powrotem do góry.
* **Kolejność.** Zmianę dokumentu Aegis rozpatruje przed nowymi plikami, choćby
  rozpakowywały się ich właśnie tysiące: kto niszczy dokumenty, ten nie poczeka.
  Tak samo jest z kopią nazwaną od dokumentu i ze zniknięciem jego samego. Kopia może
  się jednak nazywać dowolnie. Gdy więc dokument znika, a nowe pliki stoją w kolejce,
  Aegis najpierw ogląda te, które przyszły tuż przed tym. Jeśli żaden z nich nie jest
  szumem, usunięcie czeka, aż obejrzane będą wszystkie starsze: osobno ani kopia, ani
  zniknięcie nic nie znaczą. Gdy szum się znajdzie, dalsze kopie i zniknięcia idą na
  zmianę. Nowe pliki, które nie zmieściły się w kolejce, są sprawdzane później; dla zmian
  dokumentów jest w niej osobne miejsce.
* **Nowa ścieżka.** W folderze, który dostał inną nazwę, leżą te same pliki, więc
  Aegis nie sprawdza ich od nowa. Wyjątkiem są te, które jeszcze na to czekały: wiele
  programów rozpakowuje archiwum pod nazwą tymczasową, a właściwą nadaje na końcu.
  Pojedynczy przemianowany plik do 64 KB też nie jest sprawdzany drugi raz, jeśli ma tę
  samą treść, chyba że nazwa mówi teraz co innego (`faktura.txt.bat`) albo baza wie
  więcej niż wtedy. Większy jest: ten sam rozmiar i ta sama data nie dowodzą, że nikt
  nic w nim nie zapisał, bo datę może cofnąć każdy program.

### Zachowanie (`behavior.py`)

Dwanaście reguł patrzy na zdarzenia każdego procesu osobno. Najważniejsza,
`encrypt_in_place`, pyta, czy **dokument zamienił się w szum**: treść przestała
pasować do rozszerzenia (`filetypes.py`), jej losowość gwałtownie wzrosła albo
zostały same zera. Sama wysoka losowość niczego nie dowodzi — tak wyglądają zdjęcia,
archiwa i pliki `.docx`. Niska też nie uspokaja: szum zapisany literami (base64,
base85, szesnastkowo) udaje tekst, a plik z nietkniętym początkiem zachowuje swoją
sygnaturę. Dlatego sygnatura liczy się tylko wtedy, gdy pasuje do niej to, co po niej
następuje (`formats.py`).

Nietknięte bywa nawet pierwsze 64 KB, bo tak szyfruje się szybciej, a pliku i tak nikt już
nie otworzy. Większość formatów mówi jednak, co ma być dalej, więc długi dokument sprawdzany
jest w kilkunastu miejscach (`structure.py`): czy tekst pozostaje tekstem, a wnętrze zdjęcia
JPEG wnętrzem zdjęcia; czy części archiwum (jest nim też `.docx`, `.xlsx` i `.odt`) oraz
pliku PDF są tam, gdzie mówi spis na końcu, i czy dają się rozpakować; czy zgadzają się
długości i sumy kontrolne w PNG. Zmienić mogą się naraz tysiące plików, więc z jednego
Aegis czyta najwyżej 1 MB, co trwa kilka milisekund. Same zera w środku to nie szkoda, tylko
miejsce na część, która jeszcze nie dotarła.

Zniszczyć dokument można też bez szumu. Stracony jest więc również ten,

* w którym jest coś, czego nikt nie trzyma pod taką nazwą: zdjęcie w umowie, tekst
  w zdjęciu. Zdjęcie w innym formacie albo strona skompresowana dla serwera to nie to,
  podobnie jak `raport.xls`, który od początku był stroną internetową;
* który stał się identyczny z co najmniej czterema innymi, choć dotąd miały różną
  długość. Teksty muszą być do tego trzech różnych typów, bo krótkie bywają takie same;
* którego nie da się już odczytać, bo ktoś go zapisał, a potem odebrał prawa do niego
  albo do jego folderu;
* po którym zostało tylko archiwum ZIP z hasłem, zrobione z niego jednego.

Dokument uaktualniany powoli, na przykład przez słabe łącze, przez chwilę wygląda jak
ucięty. Dopóki jakiś program ma go otwartego do zapisu, Aegis nie ocenia więc tego, czego
w nim jeszcze brakuje (`unfinished.py`): czeka, aż plik zostanie zamknięty albo przez
minutę nic w nim nie przybędzie. Szum liczy się od razu, a gdy takich plików jest naraz
więcej niż 50, nikt na nie nie czeka. Kto ma otwarty plik, wiadomo tylko w Linuksie; gdzie
indziej wystarczy 0,3 s bez zapisu.

Reguły ilościowe (dużo zapisów, dużo usunięć) same nie wywołują alarmu, bo tyle
samo robi rozpakowanie archiwum. Liczą się dopiero razem z czymś przekonującym;
kilka słabych poszlak nie poręcza za siebie nawzajem.

### Co jest do stracenia? (`documents.py`)

Nowy plik pełen szumu nikomu nie szkodzi: tak wygląda zaszyfrowana kopia pobierana
z serwera. Ten sam szum w miejscu umowy to umowa stracona. Rejestr pamięta więc,
które pliki są dokumentami:

* **zastane przy włączeniu ochrony**, jeśli ich rozszerzenie coś obiecuje. Ochrona nie
  może czekać, aż ktoś zajrzy do stu tysięcy plików, więc na początku liczy się nazwa;
* **nowsze**, gdy ich treść okazała się w porządku. Pobierany plik staje się
  dokumentem dopiero na końcu.

`baza.sql.gpg` niczego nie obiecuje, więc można ją nadpisywać co noc. Zaszyfrowana
kopia obok oryginału liczy się dopiero wtedy, gdy oryginał zniknie, a przestaje się
liczyć, gdy znika i ona, bo wtedy ktoś po prostu czyści folder. Dokument zabrany
z folderu i oddany jako szum to także strata.

Spis powstaje w tle, przy pierwszym obchodzie, i ochrona na niego nie czeka: sto
tysięcy plików to niecałe dwie sekundy i ok. 25 MB pamięci. Plik *utworzony*, zanim
spis dotarł do jego folderu, uchodzi za nowy, a *zmieniony* za zastany.

Nazwa potrafi jednak zwieść. Niektóre programy trzymają zaszyfrowane notatki w plikach
`.json`, a `vim -x` zostawia szum w `.txt`, więc każdy zapis wyglądał jak kolejny
zniszczony dokument. Gdy spis jest gotowy, Aegis przegląda więc bez pośpiechu to, co
zastał (`before.py`): najwyżej 20 tysięcy plików, zaczynając od najświeższego każdego typu
w każdym folderze. Co już wtedy było szumem, tego nie można stracić. Każdy plik odpowiada
tylko za siebie, a zmienionych po włączeniu ochrony to nie dotyczy: gdy połowa folderu
została właśnie zaszyfrowana, druga połowa nadal jest do stracenia. Kto zapisze co
najmniej trzy takie pliki w pierwszych sekundach, zanim ktoś do nich zajrzy, wywoła
fałszywy alarm. Podobnie ten, kto zapisze na nowo co najmniej trzy długie zdjęcia od dawna
uszkodzone w środku, na przykład przez zepsutą kartę pamięci, bo ten przegląd czyta tylko
początek i koniec każdego pliku.

### Kopia pod inną nazwą (`swaps.py`)

Wiele programów szyfrujących nie rusza oryginału, tylko zapisuje zaszyfrowaną kopię
i dopiero potem go kasuje. `umowa.docx.locked` widać od razu, ale kopia pod losową
nazwą wygląda tak samo jak kopia zapasowa pobrana z serwera. Dokumenty też kasuje się
co dzień, więc jedno po drugim nadal niczego nie dowodzi.

Zdradza ją długość. Szyfrowanie niczego nie pomija, a do każdego pliku dodaje tyle samo.
Rejestr pamięta więc, ile bajtów miał każdy dokument. Jeśli co najmniej trzem usuniętym
odpowiadają nowe pliki pełne szumu, wszystkie dłuższe dokładnie o tyle samo, i trudno
uznać to za przypadek, to są ich zaszyfrowane kopie. Kopia zapasowa ma natomiast nadal
swoje oryginały: dopóki większość z nich jest na miejscu, nic nie zginęło. Program, który
najpierw kopiuje wszystko, a potem kasuje, zdradza się dlatego dopiero po mniej więcej
dwóch piątych plików.

Kto spakuje wszystko do jednego zaszyfrowanego pliku, zostawia mniej śladów: tylko plik tak
długi jak wszystkie usunięte dokumenty razem. Aegis porównuje to dwie sekundy po ostatnim
usunięciu i tylko wtedy, gdy dokumentów jest co najmniej dziesięć i na tyle dużych, że trudno
o przypadek. Tak samo postępuje jednak ktoś, kto odkłada stare sprawy do zaszyfrowanego
archiwum, więc kończy się na ostrzeżeniu i nikt nie zostaje zatrzymany.

Tak nie da się zauważyć:

* zniszczenia pliku bez rozszerzenia albo z nieznanym, którego nikt nie zmieniał,
  odkąd włączono ochronę — nie wiadomo, co w nim było;
* szumu za nietkniętym początkiem tam, gdzie budowa pliku nic nie mówi albo Aegis jej nie
  sprawdza: w filmach, muzyce i bazach danych, w obrazach GIF, TIFF i WebP oraz w zdjęciach
  HEIC i RAW. W dawnych plikach Office'a (`.doc`, `.xls`, `.ppt`) sprawdzany jest tylko
  szkielet, a plik PDF wcale, jeśli jego spis części od początku był błędny. Niejeden program
  taki zapisuje, a przeglądarki to znoszą, więc nic z niego nie wynika;
* małego zniszczonego kawałka długiego dokumentu, jeśli leży między sprawdzanymi miejscami,
  oraz szumu w środku pliku, który i tak jest zaszyfrowany, bo chroni go hasło;
* kopii pod obcymi nazwami, jeśli każda jest dłuższa o co innego, bo dokumenty zostały
  najpierw skompresowane albo dopełnione losowo, oraz jednego archiwum ze wszystkim, jeśli
  jest skompresowane albo to zwykły ZIP, 7z czy RAR z hasłem;
* tekstu, w którym litery zamieniono na inne litery, bo to nadal jest tekst, oraz samych
  tekstów jednego albo dwóch typów, które zastąpiono jednym i tym samym;
* archiwum 7z albo RAR z hasłem w miejscu dokumentu, bo wygląda jak każde inne;
* mniej więcej co setnego zdjęcia JPEG z szumem za nietkniętym początkiem, bo szum potrafi
  przypadkiem zawierać znacznik końca zdjęcia;
* samego kasowania, bo niczym nie różni się od porządków. Za to samo uchodzi opróżnienie
  pliku oraz zamazanie go tuż przed usunięciem (`shred -u`).

### Kto to robi? (`attribution.py`)

System plików mówi *co* się zmieniło, nigdy *kto* to zrobił, a bez sprawcy nie ma
kogo zatrzymać. Zapytanie jądra wprost wymaga sterownika albo uprawnień roota,
więc Aegis wnioskuje z dwóch rzeczy dostępnych zwykłemu użytkownikowi:

* **otwarte pliki** — kto trzyma plik otwarty do zapisu, ten go zmienia (o ile
  uda się spojrzeć w tej właśnie milisekundzie);
* **liczniki zapisu** — kto zmienił 40 plików, musiał zapisać co najmniej tyle
  bajtów, ile one mają, i to dokładnie w chwilach, gdy się zmieniały.

**Winny jest program, a nie proces**, bo nic prostszego niż rozłożyć pracę na wiele
procesów. Za jeden program uchodzą:

* proces i jego robotnicy, także wtedy, gdy on sam już się zakończył;
* kopie tego samego programu, choćby nie były spokrewnione, a ich pliki nazywały się
  różnie;
* skrypt i narzędzie, którego używa raz za razem, jak `openssl` osobno dla każdego
  pliku. Za `find`, `xargs` i inne narzędzia systemowe skrypt odpowiada od pierwszego
  razu, bo robią dokładnie to, co w nim napisano;
* ktoś, kto co kilka plików pisze sobie następcę i od razu go uruchamia. Dwa takie
  programy mogą nie mieć ze sobą nic wspólnego poza tym, że jeden zrobił drugiego. Gdy
  zdarza się to drugi raz z rzędu, to już nie przypadek.

Kto natomiast uruchomił coś *raz*, nie odpowiada za to, co ten program zrobił — choć
system właśnie jemu dopisuje zapisy tych, którzy się zakończyli.

Gdy liczby pasują do kilku programów, rozstrzyga ruch: szkodnik otwiera plik za
plikiem, a pobieranie czy baza danych trzyma wciąż te same. Jeśli i to nie
wystarczy, nikt nie zostaje wskazany. Zainstalowane programy, które nie mają
powodu niszczyć plików (przeglądarka, serwer ekranu), są poza podejrzeniem.
Narzędzia w rodzaju `openssl` czy `7z` już nie, podobnie jak zainstalowane skrypty, bo
`pip` albo `pytest` wykonują cudzy kod. Nazwa nie znaczy nic: system nazywa proces tak,
jak nazywa się plik, więc każdy może uruchomić własny skrypt `pipewire` albo `make`.

Gdy liczby nie pasują do nikogo, podejrzany jest program, który ciągle rodzi się na
nowo. Kto po każdym pliku zmienia numer, znika, zanim uda się odczytać, ile zapisał —
odczytanie kilkuset procesów trwa dłużej niż jego życie. Aegis patrzy więc przez ułamek
sekundy tylko na to, kto się pojawia, a kto znika.

**Do niektórych programów nikt nie ma wglądu**, nawet ten, kto je uruchomił: wystarczy
plik, który wolno uruchomić, ale nie przeczytać (`chmod 111`), albo jedna linia kodu. Nie
widać wtedy ani liczników, ani otwartych plików. Widać jednak, ile czasu program spędza na
procesorze, i można go zatrzymać jak każdy inny. Podejrzany jest więc ten, kto pracował za
każdym razem, gdy ginął dokument, a przedtem nie, choć ustępuje pierwszeństwa tym, do
których pasują liczby. Rozstrzyga i tak próba. Co taki program mówi o sobie, nie ma
znaczenia: za część systemu uchodzi tylko wtedy, gdy ma prawa, które mógł mu dać jedynie
plik zainstalowany przez administratora (tak działa na przykład pulpit GNOME).

**Kto obsługuje dysk, pisze za innych** (`drives.py`). `rclone mount`, sshfs, Cryptomator czy
AppImage to zwykłe programy, które udają dysk. Cokolwiek ktoś na nim zapisze, zapisuje to
za niego taki program: tyle samo i w tej samej chwili, więc wygląda jak sprawca. Próba
niczego by nie rozstrzygnęła, bo razem z nim staje każdy, kto z tego dysku korzysta. Stanąłby
sprawca, a cisza świadczyłaby przeciw niewłaściwemu, i stanąłby sam Aegis, czekając na kogoś,
kogo sam zatrzymał. Podejrzani są więc ci, którzy z dysku korzystają. Jeśli nikogo takiego
nie widać, a dokumenty giną dalej, Aegis wskazuje program obsługujący dysk i mówi, jak go
zakończyć. Straty spisuje wtedy na konto nieznanego sprawcy. Taki, który nie pozwala do siebie zajrzeć, zdradza się w krótkiej próbie: Aegis
zatrzymuje go na ułamek sekundy i sprawdza, czy dysk wtedy milknie. Gdyby przy tym stanął
też cały Aegis, program wznowi osobny proces.

### Czy to na pewno on? (`trial.py`)

Wniosek z liczb może się pomylić, dlatego nikt nie jest kończony na podstawie
poszlak. Dowodem jest dopiero doświadczenie: **dokumenty są bezpieczne, gdy ten
program stoi, a giną, gdy działa.**

```
1. wstrzymaj naraz wszystkich, których liczby nie odróżniają (najwyżej 4)
        ├─ pliki dalej giną ──► to nikt z nich: dołączają następni
        ▼
2. zostaw najbardziej podejrzanego, resztę wznów
        ├─ cisza przez 1,5 s ──► to on
        ▼ niszczenie wróciło
3. wstrzymaj wypuszczonych i wypuszczaj ich pojedynczo
        └─ wróciło zaraz po wypuszczeniu jednego ──► to on
```

Wstrzymywanie po jednym byłoby prostsze, ale każdy zły strzał kosztował pół sekundy
i kilkadziesiąt dokumentów.

Najwięcej uwagi wymaga to, co *wygląda* na dowód, a nim nie jest:

* **Cisza sama z siebie.** Atak mógł się skończyć, bo nie było już czego niszczyć,
  albo tylko zrobić przerwę. Cisza liczy się wtedy, gdy nastała razem ze
  wstrzymaniem. Jeśli nastała wcześniej, to i powrót niszczenia zaraz po czyimś
  wypuszczeniu może być zwykłym końcem przerwy, więc musi się powtórzyć — a
  podejrzany stoi wtedy dłużej, niż trwała tamta przerwa.
* **Brak wieści.** O zmianie pliku dowiadujemy się z opóźnieniem, więc cisza jest
  liczona tylko do chwili, o której wszystko już wiadomo.
* **Spóźnione wieści** o plikach zniszczonych tuż przed wstrzymaniem sprawcy nie
  obciążają nikogo innego.
* **Ktoś inny właśnie się skończył.** Trzydzieści dokumentów można zniszczyć w pół sekundy.
  Jeśli najbardziej podejrzany skończył się sam, a od tej pory nic nie ginie, nikt nie jest
  zatrzymywany: strata idzie na jego konto. A gdy skończył się akurat w chwili wstrzymania
  kogoś innego, cisza nie świadczy przeciw temu drugiemu.
* **Niszczenie trwa mimo wstrzymania.** To alibi, chyba że wyraźnie zwolniło: wtedy
  sprawców jest kilku i brakuje jeszcze któregoś. Alibi dotyczy tylko tego jednego
  ataku; po minucie spokoju śledztwo zaczyna się z czystą kartą. Może też być pomyłką,
  więc pierwsze chroni przed podejrzeniem 5 sekund, a każde następne dwa razy dłużej.
* **Niszczenie wraca po wyroku.** Albo wyrok był pomyłką, albo sprawców jest dwóch.
  Skazany stoi dalej, dopóki nie wiadomo, kto teraz niszczy pliki. Jeśli ten drugi nie
  zapisał niczego, zanim pierwszego zatrzymano, to nie on zaczął: winni są obaj.
* **Kto stał razem z nim.** Podejrzany staje z tym, co uruchomił, więc cisza może być
  zasługą kogoś z nich: program, który rozpakował pliki i włączył szkodnika, zapisał
  przed chwilą równie dużo co on. Dlatego każdy program odpowiada za siebie, także
  pomocnik, który uporczywie budzi podejrzanego. Ten stoi, dopóki stoi ktoś, kogo by
  obudził, a na koniec dzieli los winnego.

Na samej ciszy nie opiera się nic nieodwracalnego. Przez minutę wyrok można cofnąć,
i dopiero potem program jest kończony — jeśli taką reakcję wybrano w ustawieniach. Okno
i `aegis suspended list` mówią, o której to nastąpi, a w oknie można to jeszcze odłożyć.
Bez takiej zapowiedzi nie jest kończony nikt, o kogo już zapytano.

Każde śledztwo kończy się najwyżej jednym wyrokiem, a wszyscy pozostali od razu
wracają do pracy. Jeśli sprawców było dwóch, drugi szybko sam się zdradzi. Niewinny
program stoi zwykle poniżej pół sekundy, w zawiłych przypadkach kilka sekund, a przy
atakach z długimi przerwami kilkanaście — i to tylko wtedy, gdy właśnie giną dokumenty.

Tę logikę sprawdza symulacja tysięcy losowych śledztw
(`tests/test_realtime_trial_simulated.py`): z sobowtórami, wieloma sprawcami naraz,
atakami zrywami i spóźnionymi wieściami. Większość powyższych zasad wzięła się z pomyłek,
które w niej wyszły.

### Reakcja (`responder.py`)

Domyślną reakcją jest **wstrzymanie**: szyfrowanie ustaje w tej samej chwili,
a jeśli alarm był fałszywy, program można wznowić bez żadnej straty. Decyduje
użytkownik, w oknie albo poleceniem `aegis suspended`.

* Nie da się wstrzymać ani zakończyć PID 1, samego Aegis, jego przodków, wątków
  jądra ani programów, na których opiera się pulpit.
* Numery procesów wracają do obiegu, więc każdy jest sprawdzany z czasem startu.
* Staje cały program: ze wszystkim, co uruchomił, i z każdą działającą kopią. Działa dalej
  tylko ten, kto obsługuje dysk: może na nim leżeć właśnie ten plik, który Aegis musi teraz
  przeczytać (tak jest z każdym AppImage). Kogo śledztwo oczyściło, tego „Zakończ” już nie
  rusza, choćby uruchomił go winny: edytor z tego samego terminala działa dalej. Co wstrzymał
  sam użytkownik (Ctrl+Z), zostaje wstrzymane.
* Gdy na próbę staje program z pierwszego planu terminala, na chwilę staje też jego
  powłoka. Inaczej zabrałaby mu terminal, a po wznowieniu nie umiałby już o nic zapytać.
* Kto zostanie obudzony przez kogoś innego (system robi to sam po zamknięciu
  terminala), jest zatrzymywany ponownie. Gdy ktoś budzi go uporczywie, Aegis
  przytrzymuje go siłą i doświadczeniem ustala, kto to: zatrzymuje na chwilę
  podejrzanych i patrzy, przy którym budzenie ustaje (`grip.py`). Pomocnik winnego
  dzieli jego los; pomocnik podejrzanego sam staje się podejrzanym. Bez pytania
  kończony jest tylko taki winny, którego ktoś budzi szybciej, niż da się pisać na
  klawiaturze: kilka razy wpisane `fg` to nie atak, tylko użytkownik, który jeszcze nie
  zdecydował.
* Do kwarantanny trafia **skrypt, a nie interpreter** (`programs.py`): przy
  `python3 zly.py` winny jest `zly.py`. Razem z nim trafiają tam jego kopie o tej
  samej treści: te, z których był uruchamiany, i te, które leżą obok, oraz jego własne
  narzędzia, na przykład `szyfruj.py`, którego używał w pętli. Skrypt jest szukany tam,
  gdzie go uruchomiono, a nie tam, dokąd się potem przeniósł. Jeśli pliku nie ma albo nie
  wiadomo, który to, bo program nie pozwala do siebie zajrzeć, Aegis o tym mówi. Kto pisze
  sobie następców, ten mógł zapisać jeszcze jednego i nie zdążyć go uruchomić. Taka kopia
  czasem zostaje na dysku.
* **AppImage trafia tam w całości**: jako pobrany plik, a nie program wewnątrz niego.
  Taki plik po uruchomieniu udaje dysk z własną zawartością, więc z tego dysku nie da się
  niczego usunąć, a chwilę później już go nie ma.
* Gdy ktoś zabije Aegisa w trakcie próby, podejrzani od razu działają dalej: pilnuje tego
  osobny proces powłoki (`lifeline.py`), który czeka na koniec Aegisa. Skazani stoją nadal.
* Winny, który skończył się przed decyzją (choćby przez wyłączenie komputera), zostaje
  na liście, dopóki jego plik jest na dysku: można go przecież uruchomić od nowa.
* **Kto skończył, zanim dało się go wstrzymać**, też tam trafia. Kilkanaście dokumentów
  można zniszczyć w pół sekundy, a cisza potem to żadna ochrona. Takiego nikt nie poddał
  próbie, więc Aegis mówi „prawdopodobnie” i sam nie rusza jego pliku, choćby ustawienia
  kazały kończyć od razu. Zostaje na liście do decyzji, także gdy pliku już nie ma, bo
  o stracie trzeba się dowiedzieć. Nie ma tam programów zainstalowanych, które nie mają
  powodu niszczyć plików (sprawca jest wtedy nieznany), ani tych, za które użytkownik
  ręczył. Program uruchamiany wiele razy to jeden wpis, a gdy działa znowu, wpis to mówi.
* **Kogo Aegis nie zatrzymał, choć go znalazł**, ten zostaje na liście z powodem i dopiskiem
  „nadal działa”. Tak jest, gdy ustawienia każą tylko zgłaszać, gdy zabrakło uprawnień albo
  gdy to powłoka, z której uruchomiono samego Aegisa. Użytkownik może go stąd zakończyć albo
  zostawić, a wpis nie znika po 10 minutach, jak poszlaki.
* **Gdy sprawcy nie udało się ustalić**, na liście zostaje „nieznany program” z numerem 0
  i spisem zniszczonych dokumentów, aż użytkownik przyjmie to do wiadomości. Poszlaki
  ważne są 10 minut, a strata nie mija. Jeśli winny znajdzie się później, jego dokumenty
  znikają z tego wpisu.
* **Zniszczone dokumenty są spisane.** Plik zaszyfrowany w miejscu zachowuje nazwę, więc
  bez listy nikt by nie wiedział, co odtworzyć z kopii. Wszystkie wymienia dziennik
  (`aegis.log`), gdy tylko zapadnie wyrok albo okaże się, że sprawcy nie widać. Pierwsze
  500 leży też w `suspended.json`, żeby zobaczyło je i okno, i terminal, także po
  ponownym uruchomieniu.

### Procesy i sieć (`procmon.py`)

Lista procesów jest porównywana co dwie sekundy, a tablica połączeń na Linuksie
cztery razy na sekundę, bo kontakt z serwerem C2 trwa krócej niż mgnienie. Dzięki
zegarom jądra znany jest moment zamknięcia każdego połączenia, a regularność tych
momentów to właśnie to, po czym poznaje się „beaconing”. Urządzenia w sieci domowej
nie są brane pod uwagę: regularne odpytywanie czujników to codzienność automatyki
domowej, a nie sygnał do serwera C2.

Połączenie widać po numerze IP, nigdy po nazwie, a sprawdzanie nazw z listy byłoby
pytaniem zadanym serwerom przestępców. Nazwy i adresy URL porównuje się więc
z poleceniem, którym uruchomiono program: `curl http://…` z adresem z listy liczy się
tak samo jak połączenie z nim. Osobno daje to poziom *średni*, czyli ostrzeżenie.
Nazwa w poleceniu i połączenie z numerem z listy to razem nadal jedna poszlaka, bo
najpewniej chodzi o to samo miejsce, a kto kliknął zły link, nie może stracić całej
przeglądarki. Programy, które tylko przeszukują albo pokazują tekst, jak `grep`, są
pomijane, a te, które skończą się między dwoma porównaniami listy, mogą umknąć.

Ostrzeżenie o programie uruchomionym z katalogu tymczasowego dotyczy też programów innych
użytkowników, choć bez praw administratora nic się z nimi nie da zrobić.

## Kilka procesów Aegis naraz

Okno, `aegis realtime` i ręczny skan mogą działać jednocześnie. Wspólny stan leży
w katalogu danych (`~/.aegis`): baza w SQLite, kwarantanna bez wspólnego indeksu,
decyzje o wstrzymanych programach w `suspended.json`, znaczniki działającej ochrony
w `realtime-PID.json`, po jednym na proces. Program wstrzymany przez terminal można
więc wznowić w oknie. Zapisane jest też, jaka zapadła decyzja, dlatego pytanie, które
wisi na ekranie, przestaje pytać i mówi, co się stało, ktokolwiek zdecydował. Pliki, które
ktoś czyta, zmienia i zapisuje z powrotem, są zmieniane na przemian (`locking.py`), żeby
nikt nie cofnął decyzji podjętej w tej samej chwili gdzie indziej.

W znaczniku stoi, których folderów proces pilnuje, co dotąd znalazł i które pliki
zostawił do decyzji. Ochrona jednego folderu w terminalu nie uchodzi więc za ochronę
wszystkich: foldery z ustawień, których nie pilnuje nikt, okno i `aegis status`
wymieniają po nazwie. Liczby i pliki w `aegis status` też są stamtąd, bo samo polecenie
niczego nie skanuje.

Śledztwo prowadzi zawsze jeden: ten, kto pierwszy kogoś wstrzymał. Gdyby każdy
wstrzymywał i wypuszczał po swojemu, żaden nie wiedziałby, co z czego wynika. Drugi
wkracza tylko wtedy, gdy u niego pliki giną dalej, bo tamten może patrzeć na inny folder.

To samo dotyczy decyzji o plikach: zaufania (*Przywróć*) i wykluczeń (*Ignoruj*),
które leżą w `config.json`. Każdy proces zagląda tam przed oceną kolejnego pliku,
więc to, co przywrócono w terminalu, nie wróci do kwarantanny za sprawą okna.
Zapisując ustawienia, proces dopisuje tylko to, co sam zmienił.

Od razu wszędzie obowiązują też ustawienia źródeł bazy wirusów: które są włączone, klucz
i jak często aktualizować. Bazę odświeża bowiem ten proces, który pierwszy zauważy, że
pora, a służy ona wszystkim. Listę usuwa tylko wtedy, gdy plik ustawień mówi wprost, że
jej źródło jest wyłączone. Gdy pliku nie da się odczytać, obowiązują ustawienia domyślne,
a te nic nie wiedzą o tym, co włączył użytkownik, więc nic nie jest kasowane.

## Okno — `aegis/gui/`

`controller.py` nie importuje Tkintera, dlatego całą logikę da się testować bez
ekranu. `app.py` tylko rysuje. Silnik pracuje na wątkach, a Tkinter wolno ruszać
wyłącznie z głównego, więc wątki *publikują* zdarzenia na `EventBus`, a okno
odbiera je z kolejki.

Plik, w którym coś znaleziono, a nikt nic z nim nie zrobił, czeka na pulpicie pod
nagłówkiem *Potrzebna Twoja decyzja*, obok wstrzymanych programów. Nieważne, czy
znalazło go skanowanie, czy ochrona, także ta w terminalu. Znika stamtąd po decyzji,
a także wtedy, gdy zniknie z dysku, zostanie wykluczony, trafi do zaufanych (choćby
jako inna kopia) albo następne skanowanie sprawdzi go w całości i uzna za czysty. Każdy
proces pamięta o swoich plikach do końca pracy, a `aegis realtime` wymienia je na
pożegnanie.

## Fałszywe alarmy

Kompilator, instalator, `git clone` i kopiowanie zdjęć też zapisują setki plików
w kilka sekund, a klient chmury pobiera zaszyfrowane kopie. Testy uruchamiają takie
prace naprawdę i sprawdzają, że nikt nie został wstrzymany. W symulatorze tę samą rolę
pełnią `benign_control` (szybkie, niewinne zapisy) i `entropia.bin` (losowe bajty bez
podejrzanego kontekstu).

## Symulator

Zasady bezpieczeństwa opisuje [`SAFETY.md`](SAFETY.md). W skrócie: wytwarza
*sygnały*, a nie skutki. Działa w jednym oznaczonym katalogu, na plikach, które
sam utworzył, „szyfrowanie” da się cofnąć, autostart jest podrobiony, a ruch
sieciowy nie wychodzi poza `127.0.0.1`.
