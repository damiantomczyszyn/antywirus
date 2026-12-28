# Interfejsy modułów

Czego moduły Aegis mogą oczekiwać od siebie nawzajem. Opis jest dla kogoś, kto
chce coś zmienić albo podłączyć własny moduł; użytkownik go nie potrzebuje.
Szczegóły i uzasadnienia są w docstringach, a całościowy obraz
w [`ARCHITECTURE.md`](ARCHITECTURE.md).

## Wspólny słownik

| plik | zawartość |
|---|---|
| `aegis/models.py` | `Indicator` (wiersz bazy), `Detection` (jedna przesłanka jednej warstwy), `FileVerdict` i `ProcessVerdict` (wynik), `BehaviorEvent`, `ActionResult`, `QuarantineEntry`, `FeedResult`, stałe punktacji |
| `aegis/events.py` | `EventBus` — silnik publikuje z dowolnego wątku, okno odbiera z kolejki |
| `aegis/config.py` | `Config` — ustawienia i wszystkie ścieżki; `is_internal(path)` mówi, czego skaner ma nie ruszać, `is_own_program(path)`, co należy do działającego programu, a `is_trusted(sha256)` i `is_excluded(path)`, co postanowił użytkownik, także w innym procesie; `says(name)`, czy ustawienie naprawdę stoi w pliku, czy tylko zastępuje je wartość domyślna |
| `aegis/engine/verdict.py` | `fuse(detections) -> (wynik, poziom)`, `explain(detections)`, polskie nazwy warstw i poziomów |

## `aegis/core/` — skanowanie

```python
Scanner(db, config, bus=None)
    .scan_file(path, *, data=None) -> FileVerdict      # nigdy nie rzuca; błąd jest w werdykcie
    .scan_bytes(data, name) -> FileVerdict
    .scan_paths(paths, *, token=None, recursive=True, keep_clean=True) -> ScanResult

SignatureDB(path=None, bus=None)                       # None = baza w pamięci
    .add_many(indicators) -> (nowe, zmienione)
    .sync_source(source, indicators) -> (nowe, zmienione, wycofane)
    .clear_source(source) -> int                       # ile wskaźników znikło całkiem
    .lookup_hash(sha256=, sha1=, md5=) / .lookup_network(host=, url=, ip=)
    .match_bytes(data) / .match_stream(stream) -> [(wskaźnik, pozycja)]
    .listed_addresses(blocks, *, hosts=False) -> [(adres, wskaźnik)]    # w treści programu
    .notice / .notice_seen()                           # co użytkownik ma wiedzieć o samym pliku

heuristics.analyze(path, data, *, config=None) -> list[Detection]

Quarantine(config, bus=None, scanner=None)             # skaner: do plików zmienionych od oceny
    .quarantine(path, verdict=None) / .restore(id) / .delete(id) -> ActionResult
    .list() -> list[QuarantineEntry]
```

* Wiersz bazy to `(rodzaj, wartość, źródło)`. Zapytania i liczby dotyczą
  wskaźników: to samo z dwóch źródeł liczy się raz i daje jedną odpowiedź.
* Wzorzec to zapis szesnastkowy, w którym `??` oznacza dowolny bajt.
* Adres musi być na liście zapisany tak samo jak tam, gdzie go szukamy, więc jedno
  i drugie przechodzi przez `addresses.normalise_url()`. Wszystko, co z zewnątrz,
  przechodzi też przez `signatures.acceptable()`.
* `FileVerdict.incomplete`, `.skipped` i `.error` odróżniają „czysty” od „nie
  sprawdzono”. Kto pokazuje wynik, musi pokazać i to.
* `quarantine()` zabiera tylko to, czego dotyczy werdykt. Inną treść skanuje ponownie,
  a jeśli nie jest groźna, zostawia plik i zwraca `REPORT` zamiast `QUARANTINE`.
* `ActionResult.note` mówi, o czym użytkownik powinien wiedzieć, choć się udało, na
  przykład że plik ma jeszcze inną nazwę (twarde dowiązanie).
* Zdarzenia skanera mają pole `job`: `False` oznacza plik sprawdzony przy okazji
  przez ochronę, którego nie należy liczyć do trwającego skanowania.

## `aegis/intel/` — baza wirusów

```python
IntelUpdater(db, config, bus=None)
    .update(feed_ids=None, *, force=False, by_name=True) -> list[FeedResult]
                                                                    # nigdy nie rzuca
    .due() -> list[str]                                             # co pora pobrać
    .forget(feed_id) -> int                                         # wskaźniki źródła precz
    .available() -> list[dict]
AVAILABLE_FEEDS: dict[str, FeedSpec]
parse_feed(spec, raw, limit=None) -> list[Indicator]
ensure_baseline(db) -> int                                          # można wołać wielokrotnie
```

Nowe źródło to wpis `FeedSpec` i parser. Domyślne `snapshot=True` oznacza, że
lista jest pełnym obrazem stanu, więc to, co z niej zniknęło, znika też z bazy,
a po wyłączeniu źródła znika wszystko, co podawało tylko ono.

## `aegis/realtime/` — ochrona

```python
RealtimeMonitor(scanner, config, bus, quarantine, behavior, responder, *, backend=None)
    .start(paths=None, *, background=True) / .stop()
    .drain_once() -> int                   # jeden przebieg; tak działają testy bez wątków
    .status() / .missing_paths             # status()["uncovered"]: gdzie plików jest za dużo,
                                           # ["unwatched"]: czego jądro nie ma jak pilnować

ProcessMonitor(config, bus, behavior, db=None)
    .poll_once() / .poll_connections() -> list[BehaviorEvent]

BehaviorEngine(config, bus=None, db=None)
    .observe(event) -> list[Detection]
    .verdicts(min_severity) / .verdict_for(pid)
    .is_circumstantial(verdict)            # czy wina sprawcy jest tylko wywnioskowana
    .lost_files(pid)                       # dokumenty zniszczone przez ten program
    .encrypted_copy(path)                  # plik uznany za zaszyfrowaną kopię tego
    .look_back(now)                        # raz po raz: czy wszystko, co właśnie usunięto, jest
                                           # w jednym zaszyfrowanym pliku?
    .losses() -> list[(path, when, pid, seen)]   # od ostatniego pytania: po których została
                                           # już tylko zaszyfrowana kopia albo to samo
                                           # zdjęcie co po wszystkich innych

Documents()                                # co jest do stracenia? prowadzi go RealtimeMonitor
    .created(path) / .changed(path) / .deleted(path) / .moved(old, new) -> bool
                                           # True: przed tą zmianą był tu dokument
    .seen(path, fine, length=0, odd=False) # ktoś obejrzał treść; odd: nie to, co mówi nazwa
    .length(path) -> int                   # ile ma bajtów, także krótko po usunięciu; 0: nie wiadomo
    .is_odd(path) -> bool                  # strona internetowa jako .xls, i to od początku

WriterTracker()                            # kto zmienił te pliki?
    .authors(changes, topic="") -> dict[ścieżka, ProcessInfo]
    .suspects(exclude, topic) -> list[ProcessInfo]   # kogo liczby nie odróżniają
    .members(pid) -> list[int]             # wszystkie procesy tego samego programu
    .files_of(pid) -> list[str]            # pliki, z których był uruchamiany

Trial(tracker, behavior, responder)        # czy wstrzymano właściwego?
    .harm(path, when, by=None) / .review(now) / .close(now)

Responder(config, bus, quarantine)
    .handle_file_threat(verdict, *, action=None) -> list[ActionResult]
                                           # action: czego użytkownik chce teraz, mimo ustawień
    .handle_process_threat(verdict) -> list[ActionResult]
    .suspended() -> list[SuspendedProcess] # przy okazji zatrzymuje ponownie obudzonych
    .ended() -> list[(SuspendedProcess, list[int])]   # winni, którzy już nie działają: został
                                           # plik albo nikt nie zdążył ich zatrzymać (got_away),
                                           # i procesy, jeśli ktoś uruchomił ich od nowa; także
                                           # ci, którzy działają dalej, bo nikt ich nie zatrzymał
                                           # (at_large mówi czemu)
    .end_suspended(pid) / .resume_process(pid)
    .postpone(pid) -> str | None           # nie kończ sam, choć tak mówią ustawienia;
                                           # napis mówi, czemu jest już na to za późno
    .unsolved() -> SuspendedProcess | None # co zniszczył ktoś, kogo nie udało się ustalić
                                           # (pid 0), dopóki użytkownik o tym nie wie
    .take_note() -> ActionResult           # już wie
    .take_stock(verdicts, others)          # spisuje, co zniszczono i kto uciekł; woła
                                           # RealtimeMonitor, gdy już ucichnie
    .what_became_of(pid, created) -> Outcome | None          # jak się skończyło
```

Trzy rzeczy, których nie wolno zepsuć:

1. **Proces to `(pid, czas startu)`**, nigdy sam numer, bo numery wracają do obiegu.
   Czas startu jest na Linuksie liczony od uruchomienia systemu, a nie według zegara,
   który ktoś może przestawić (`attribution.wall_clock` przelicza jedno na drugie).
2. **Poszlaka nie zabija.** Werdykt z `circumstantial=True` pozwala najwyżej
   wstrzymać program na próbę, a bez pytania kończony jest tylko ten, czyja wina jest
   dowiedziona (`SuspendedProcess.proven`).
3. **Najpierw zapis, potem działanie.** Zarówno wstrzymanie, jak i wznowienie trafia
   do `suspended.json`, zanim cokolwiek się stanie: Aegis może zostać zamknięty w każdej
   chwili, a na ten sam program patrzy też inny jego proces. Tak samo zaufanie trafia do
   `config.json`, zanim plik wróci z kwarantanny.

## `aegis/gui/` — okno

`AegisController` zawiera całą logikę okna i wiersza poleceń i **nie importuje
Tkintera**, więc testuje się go bez ekranu. Metody nie rzucają wyjątków; błąd
trafia na `EventBus` i do dziennika. Długie operacje (`start_scan`,
`update_database`, `run_background`) idą na osobnych wątkach.

`apply_settings(values, shown=...)` stosuje tylko to, co różni się od `shown`, czyli
od wartości, które formularz pokazał. Reszta mogła się w międzyczasie zmienić.

Kto włączył ochronę, co chwilę woła `keep_mark()`: znacznik `realtime-PID.json` mówi innym
procesom, których folderów ten pilnuje, co znalazł i których plików nikt nie ruszył.
`guards()` czyta takie znaczniki.

## Zasady

* Python 3.10+, w głównej ścieżce sama biblioteka standardowa. `watchdog`
  i `psutil` są opcjonalne, a ich brak nie może popsuć importu.
* Import modułu niczego nie robi: żadnych plików, katalogów ani sieci.
* Docstringi i komentarze po angielsku, teksty dla użytkownika po polsku.
* Nazwy zagrożeń: `Sim.*` symulator, `Heur.*` heurystyki, `Behav.*` zachowanie;
  pozostałe pochodzą ze źródeł.
* Testy nie sięgają do sieci ani do prawdziwego `~/.aegis` — służy do tego
  fixture `config` oparta na katalogu tymczasowym.
* Symulator musi pozostać nieszkodliwy: granice opisuje [`SAFETY.md`](SAFETY.md).
